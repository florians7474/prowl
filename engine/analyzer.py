"""
Prowl analysis engine (Phase 1).

Takes a target URL and produces a map of "doors worth trying", each attached to
an OWASP Top 10 (2025) category. This phase is deliberately low-noise: it fetches
a small number of pages the way an ordinary visitor would and inspects what comes
back. It never asserts a vulnerability is present; it reports where testing should
happen.

The baseline detection here runs on the Python standard library plus `requests`,
so it works with no external tools installed. Heavier open source tools (Katana,
Nuclei, Wappalyzer, WPScan) are designed to plug in later behind the same output
shape, enriching these findings rather than replacing them.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse, urljoin, parse_qs

import requests

from fingerprint import fingerprint
from tools import (
    webanalyze_fingerprint,
    katana_crawl,
    katana_headless,
    nuclei_scan,
    feroxbuster_scan,
    arjun_scan,
    subfinder_run,
    nmap_scan,
    modules_for_service,
    has_shell_exploit,
    has_login_scanner,
    available as tools_available,
)


def _service_attacks(cve_ids, product, version, service, port):
    """Compose the checklist for a service finding: the Metasploit exploit step only when a
    module can open a shell, and the credential test only when it is an authentication
    service, so a service is never offered an action Prowl cannot carry out on it."""
    wanted = set()
    if has_shell_exploit(cve_ids, product, version, service, port):
        wanted.add("cve_exploit")
    if has_login_scanner(service, port, product):
        wanted.add("cred_test")
    return [a for a in _attacks_for("service_cve") if a.get("id") in wanted]

CATALOG_DIR = Path(__file__).resolve().parent.parent / "catalog"
USER_AGENT = "Prowl/0.1 (+security-testing)"
TIMEOUT = 12
MAX_BODY = 1_500_000  # cap how much HTML we parse, in bytes

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS (forces HTTPS)",
    "content-security-policy": "Content-Security-Policy (limits script sources)",
    "x-frame-options": "X-Frame-Options (clickjacking protection)",
    "x-content-type-options": "X-Content-Type-Options (MIME sniffing protection)",
    "referrer-policy": "Referrer-Policy (controls referrer leakage)",
}


def _load_catalog():
    owasp = json.loads((CATALOG_DIR / "owasp.json").read_text(encoding="utf-8"))
    attacks = json.loads((CATALOG_DIR / "attacks.json").read_text(encoding="utf-8"))
    return owasp, attacks


OWASP, ATTACKS = _load_catalog()


@dataclass
class Finding:
    type: str                      # finding type, maps to an attack checklist
    owasp: str                     # OWASP category id, e.g. "A07"
    title: str
    entry_point: str               # the form / parameter / endpoint / header
    description: str               # plain-language "why this is worth testing"
    evidence: str = ""             # what was observed
    attacks: list = field(default_factory=list)
    probe: dict = None             # structured input a Phase 2 runner needs (forms)
    title_fr: str = None           # French title (UI picks by language); None -> fall back to title
    description_fr: str = None      # French description; None -> fall back to description


class _FormInput:
    def __init__(self, name, itype):
        self.name = name
        self.itype = itype


class _HTMLScraper(HTMLParser):
    """Collect forms, inputs, links, meta generators and script sources."""

    def __init__(self):
        super().__init__()
        self.forms = []            # list of dicts: {action, method, inputs:[_FormInput]}
        self._current_form = None
        self.links = []
        self.generators = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._current_form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "inputs": [],
            }
        elif tag in ("input", "textarea", "select"):
            name = a.get("name") or a.get("id") or ""
            itype = a.get("type", "text").lower() if tag == "input" else tag
            target = self._current_form["inputs"] if self._current_form is not None else None
            if target is not None:
                target.append(_FormInput(name, itype))
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generators.append(a.get("content", ""))
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])

    def handle_endtag(self, tag):
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


def _attacks_for(ftype):
    """Return a deep-ish copy of the catalog checklist for a finding type."""
    return [dict(a) for a in ATTACKS.get(ftype, [])]


def _session(auth=None):
    s = requests.Session()
    # Accept-Encoding: identity keeps the server from gzipping responses, so the
    # raw body we read is always plain HTML we can parse.
    s.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity"})
    auth = auth or {}
    cookie = (auth.get("cookie") or "").strip()
    if cookie:
        s.headers["Cookie"] = cookie
    for k, v in (auth.get("headers") or {}).items():
        if k and v and k.lower() != "cookie":
            s.headers[str(k)] = str(v)
    return s


def _get(sess, url, method="GET"):
    try:
        r = sess.request(method, url, timeout=TIMEOUT, allow_redirects=True, stream=True)
        body = ""
        if method == "GET":
            # iter_content lets requests handle any content-encoding for us, so a
            # gzipped page is decoded to real HTML instead of unreadable bytes.
            chunks, total = [], 0
            for chunk in r.iter_content(8192):
                if not chunk:
                    continue
                chunks.append(chunk)
                total += len(chunk)
                if total >= MAX_BODY:
                    break
            raw = b"".join(chunks)[:MAX_BODY]
            body = raw.decode(r.encoding or "utf-8", errors="replace")
        r.close()
        return r, body
    except requests.RequestException as exc:
        return None, str(exc)


def analyze(target_url: str, auth=None, discovery=None) -> dict:
    """Run Phase 1 analysis and return the structured map.

    When `auth` carries a session cookie, the crawl runs authenticated: the
    baseline requests, katana's crawl and nuclei's scan all send the cookie, so
    pages that sit behind a login are discovered and mapped too.

    `discovery` selects which page-discovery techniques run, ordered from quiet to
    loud (all default to the quiet pair when `discovery` is None):
      passive        - sitemap, robots and the Wayback Machine (silent, default on)
      jsparse        - endpoints parsed from the site's JavaScript (silent, default on)
      headless       - JS-rendered crawl for SPA routes, via katana + browser (moderate)
      subdomains     - subfinder discovery, then a shallow crawl of each (moderate)
      params         - hidden query parameters via arjun (noisy)
      bruteforce     - hidden paths via feroxbuster, short wordlist (noisy)
      bruteforce_ext - hidden paths via feroxbuster, large wordlist (noisy)
    The noisy techniques are bounded and best-effort, and run only once the heavy
    background tools have finished so they never compete for the host's resources."""
    if not re.match(r"^https?://", target_url, re.I):
        target_url = "http://" + target_url

    auth = auth or {}
    auth_cookie = (auth.get("cookie") or "").strip()

    # Discovery selection. None means the quiet defaults (passive + jsparse on).
    disc = discovery if isinstance(discovery, dict) else {}
    default_on = discovery is None
    do_passive = disc.get("passive", default_on)
    do_jsparse = disc.get("jsparse", default_on)
    do_subdomains = disc.get("subdomains", False)
    do_headless = disc.get("headless", False)
    do_params = disc.get("params", False)
    do_brute = disc.get("bruteforce", False)
    do_brute_ext = disc.get("bruteforce_ext", False)
    do_nmap = disc.get("nmap", False)
    nmap_mode = disc.get("nmap_mode", "rapide")

    sess = _session(auth)
    findings: list[Finding] = []
    technologies: list[dict] = []
    pages_fetched = 0

    resp, body = _get(sess, target_url)
    if resp is None:
        return {
            "ok": False,
            "error": f"Could not reach the target: {body}",
            "target": {"url": target_url},
        }
    pages_fetched += 1

    final_url = str(resp.url)
    parsed = urlparse(final_url)
    headers = {k.lower(): v for k, v in resp.headers.items()}

    scraper = _HTMLScraper()
    try:
        scraper.feed(body)
    except Exception:
        pass

    # ---- Technology fingerprinting (baseline now; real engine joined later) ----
    cookie_names = _cookie_names(resp)
    technologies = fingerprint(headers, body, cookie_names, scraper.generators, scraper.scripts)
    tech_engine = "baseline"

    # The three heavy tools (webanalyze, katana, nuclei) are independent and dominate
    # wall-clock time, so launch them together up front and build the baseline,
    # pure-Python findings while they run. nuclei works at host level, so it does not
    # need katana's crawl to choose its targets.
    avail = tools_available()
    base_domain = _base_domain(parsed.netloc)
    pool = ThreadPoolExecutor(max_workers=3)
    fut_web = pool.submit(webanalyze_fingerprint, final_url)
    fut_katana = pool.submit(katana_crawl, final_url, cookie=auth_cookie, jsparse=do_jsparse)
    fut_nuclei = pool.submit(nuclei_scan, _nuclei_targets(final_url, [], base_domain),
                             cookie=auth_cookie)

    # ---- A04: transport security ----
    if parsed.scheme != "https":
        findings.append(
            Finding(
                type="observation",
                owasp="A04",
                title="Target served over HTTP (not encrypted)",
                title_fr="Cible servie en HTTP (non chiffré)",
                entry_point=final_url,
                description="Traffic to this target is not encrypted, so credentials and data can be read in transit.",
                description_fr="Le trafic vers cette cible n'est pas chiffré, donc les identifiants et les données peuvent être lus en transit.",
                evidence=f"Final URL uses scheme '{parsed.scheme}'.",
                attacks=_attacks_for("observation"),
            )
        )
    elif "strict-transport-security" not in headers:
        findings.append(
            Finding(
                type="observation",
                owasp="A04",
                title="HTTPS without HSTS",
                title_fr="HTTPS sans HSTS",
                entry_point="Strict-Transport-Security header",
                description="The site uses HTTPS but does not tell browsers to require it, leaving room for downgrade to HTTP.",
                description_fr="Le site utilise HTTPS mais ne dit pas aux navigateurs de l'exiger, laissant la porte à un retour en HTTP.",
                evidence="No Strict-Transport-Security response header.",
                attacks=_attacks_for("observation"),
            )
        )

    # ---- A02: missing security headers ----
    missing = [desc for h, desc in SECURITY_HEADERS.items() if h not in headers]
    if missing:
        findings.append(
            Finding(
                type="observation",
                owasp="A02",
                title=f"{len(missing)} security header(s) missing",
                title_fr=f"{len(missing)} en-tête(s) de sécurité manquant(s)",
                entry_point="Response headers",
                description="Protective HTTP headers are absent, which weakens the browser-side defenses of the application.",
                description_fr="Des en-têtes HTTP de protection sont absents, ce qui affaiblit les défenses côté navigateur de l'application.",
                evidence="Missing: " + "; ".join(missing),
                attacks=_attacks_for("observation"),
            )
        )

    # ---- A02 / A04: cookie flags ----
    cookie_issues = _cookie_issues(resp)
    if cookie_issues:
        findings.append(
            Finding(
                type="observation",
                owasp="A02",
                title="Cookies set without protective flags",
                title_fr="Cookies définis sans drapeaux de protection",
                entry_point="Set-Cookie header",
                description="One or more cookies lack Secure, HttpOnly or SameSite, making them easier to steal or misuse.",
                description_fr="Un ou plusieurs cookies n'ont pas Secure, HttpOnly ou SameSite, ce qui les rend plus faciles à voler ou détourner.",
                evidence="; ".join(cookie_issues),
                attacks=_attacks_for("observation"),
            )
        )

    # ---- A07: session cookie quality ----
    sess_cookie = _session_cookie_name(resp)
    if sess_cookie:
        findings.append(
            Finding(
                type="session_cookie",
                owasp="A07",
                title="Session cookie: " + sess_cookie,
                title_fr="Cookie de session : " + sess_cookie,
                entry_point=final_url,
                description="How the session cookie is set and built decides whether a session can be stolen, forged or guessed.",
                description_fr="La façon dont le cookie de session est posé et construit décide si une session peut être volée, forgée ou devinée.",
                evidence="A session cookie (" + sess_cookie + ") is set by the target.",
                attacks=_attacks_for("session_cookie"),
                probe={"target": final_url, "cookie_name": sess_cookie},
            )
        )

    # ---- A02: permissive CORS ----
    try:
        cors_r = sess.get(final_url, headers={"Origin": "https://prowl-cors.example"}, timeout=12)
        acao = cors_r.headers.get("Access-Control-Allow-Origin", "").strip()
        acac = cors_r.headers.get("Access-Control-Allow-Credentials", "").strip().lower()
        if acao in ("https://prowl-cors.example", "*"):
            findings.append(
                Finding(
                    type="cors",
                    owasp="A02",
                    title="Permissive CORS policy",
                    title_fr="Politique CORS permissive",
                    entry_point=final_url,
                    description="The server shares its responses across origins. If it reflects any origin, another website can read this site's responses in a victim's browser.",
                    description_fr="Le serveur partage ses réponses entre origines. S'il reflète n'importe quelle origine, un autre site peut lire les réponses de ce site dans le navigateur d'une victime.",
                    evidence="Access-Control-Allow-Origin: " + (acao or "*") + ("; credentials allowed" if acac == "true" else ""),
                    attacks=_attacks_for("cors"),
                    probe={"url": final_url},
                )
            )
    except requests.RequestException:
        pass

    # ---- A07: JSON Web Token ----
    jwt_found = _find_jwt(resp, auth_cookie, body)
    if jwt_found:
        findings.append(
            Finding(
                type="jwt",
                owasp="A07",
                title="JSON Web Token in use",
                title_fr="Jeton JWT en usage",
                entry_point=final_url,
                description="The site authenticates with a JSON Web Token. If it is signed with a weak key or accepts an unsigned token, an attacker can forge one and log in as anyone.",
                description_fr="Le site s'authentifie avec un jeton JWT. S'il est signé avec une clé faible ou accepte un jeton non signé, un attaquant peut en forger un et se connecter en tant que n'importe qui.",
                evidence="A JWT was found in " + jwt_found[1] + ".",
                attacks=_attacks_for("jwt"),
                probe={"token": jwt_found[0]},
            )
        )

    # ---- A05: XML endpoints (XXE candidates) ----
    # XXE only applies where the server parses XML, so flag the endpoints that do:
    # a response that is itself XML, and the classic XML-RPC endpoint. The OOB test
    # then confirms whether external entities are actually resolved.
    xxe_seen = set()
    main_ctype = headers.get("content-type", "").lower()
    if "xml" in main_ctype:
        xxe_seen.add(final_url)
        findings.append(
            Finding(
                type="xxe",
                owasp="A05",
                title="XML endpoint (XXE candidate)",
                title_fr="Endpoint XML (candidat XXE)",
                entry_point=final_url,
                description="This endpoint speaks XML. If its parser resolves external entities, a submitted document can make the server read local files or call internal URLs.",
                description_fr="Cet endpoint parle XML. Si son parseur résout les entités externes, un document soumis peut forcer le serveur à lire des fichiers locaux ou à appeler des URL internes.",
                evidence="Content-Type: " + main_ctype,
                attacks=_attacks_for("xxe"),
                probe={"endpoint": final_url},
            )
        )
    try:
        origin = parsed.scheme + "://" + parsed.netloc
        xr = sess.get(origin + "/xmlrpc.php", timeout=8)
        xr_ctype = xr.headers.get("Content-Type", "").lower()
        xr_txt = (xr.text or "")[:400].lower()
        if (origin + "/xmlrpc.php") not in xxe_seen and xr.status_code in (200, 405) \
                and ("xml-rpc" in xr_txt or "xmlrpc" in xr_txt or "xml" in xr_ctype):
            findings.append(
                Finding(
                    type="xxe",
                    owasp="A05",
                    title="XML-RPC endpoint (XXE candidate)",
                    title_fr="Endpoint XML-RPC (candidat XXE)",
                    entry_point=origin + "/xmlrpc.php",
                    description="An XML-RPC endpoint is exposed. It parses XML request bodies, a classic place for XXE when external entities are not disabled.",
                    description_fr="Un endpoint XML-RPC est exposé. Il parse des corps de requête XML, un endroit classique pour le XXE quand les entités externes ne sont pas désactivées.",
                    evidence="/xmlrpc.php responded " + str(xr.status_code),
                    attacks=_attacks_for("xxe"),
                    probe={"endpoint": origin + "/xmlrpc.php"},
                )
            )
    except requests.RequestException:
        pass

    # ---- A05 / A07 / A08: forms on the homepage ----
    findings.extend(_extract_forms(scraper.forms, final_url))

    # ---- A05 / A01: URL query parameters ----
    params = parse_qs(parsed.query)
    if params:
        findings.append(
            Finding(
                type="query_param",
                owasp="A05",
                title=f"{len(params)} URL parameter(s)",
                title_fr=f"{len(params)} paramètre(s) d'URL",
                entry_point=f"{final_url}",
                description="Parameters carried in the URL are a prime target for injection and for broken access control when they hold identifiers.",
                description_fr="Les paramètres portés dans l'URL sont une cible de choix pour l'injection et pour le contrôle d'accès défaillant quand ils contiennent des identifiants.",
                evidence="Parameters: " + ", ".join(params.keys()),
                attacks=_attacks_for("query_param"),
            )
        )

    # ---- A01 / A02: robots.txt disclosure ----
    robots_url = urljoin(f"{parsed.scheme}://{parsed.netloc}", "/robots.txt")
    rr, rbody = _get(sess, robots_url)
    pages_fetched += 1
    if rr is not None and rr.status_code == 200 and "Disallow" in rbody:
        disallowed = re.findall(r"(?im)^\s*Disallow:\s*(\S+)", rbody)
        interesting = [d for d in disallowed if d not in ("", "/")]
        if interesting:
            findings.append(
                Finding(
                    type="observation",
                    owasp="A01",
                    title="robots.txt reveals hidden paths",
                    title_fr="robots.txt révèle des chemins cachés",
                    entry_point=robots_url,
                    description="robots.txt lists paths the owner wants hidden from search engines, which often points straight at sensitive areas.",
                    description_fr="robots.txt liste des chemins que le propriétaire veut cacher des moteurs de recherche, ce qui pointe souvent droit vers des zones sensibles.",
                    evidence="Disallowed: " + ", ".join(interesting[:12]),
                    attacks=_attacks_for("observation"),
                )
            )

    # ---- Join the fingerprint engine and add technology-dependent findings ----
    real_techs = fut_web.result()
    if real_techs:
        technologies = _merge_techs(real_techs, technologies)
        tech_engine = "webanalyze"
    tech_names = {t["name"].lower() for t in technologies}
    is_wordpress = "wordpress" in tech_names

    # ---- A02 / A03: server / technology version disclosure ----
    disclosed = [t for t in technologies if t["version"]]
    if disclosed:
        label = ", ".join(f"{t['name']} {t['version']}" for t in disclosed)
        findings.append(
            Finding(
                type="version_disclosure",
                owasp="A03",
                title="Software versions disclosed",
                title_fr="Versions de logiciels divulguées",
                entry_point="Response headers / HTML",
                description="The target reveals the exact version of software it runs, which can be matched against known vulnerabilities.",
                description_fr="La cible révèle la version exacte des logiciels qu'elle utilise, que l'on peut recouper avec des vulnérabilités connues.",
                evidence=label,
                attacks=_attacks_for("version_disclosure"),
                probe={"target": final_url,
                       "techs": [{"name": t["name"], "version": t["version"]} for t in disclosed]},
            )
        )

    # ---- A03 / A07 / A02: WordPress ----
    if is_wordpress:
        wp_version = _wordpress_version(body)
        if wp_version:
            for t in technologies:
                if t["name"] == "WordPress" and not t["version"]:
                    t["version"] = wp_version
        findings.append(
            Finding(
                type="wordpress",
                owasp="A03",
                title="WordPress detected" + (f" (version {wp_version})" if wp_version else ""),
                title_fr="WordPress détecté" + (f" (version {wp_version})" if wp_version else ""),
                entry_point=final_url,
                description="WordPress carries its own family of weaknesses: vulnerable plugins and themes, user enumeration and a known login page.",
                description_fr="WordPress porte sa propre famille de faiblesses : extensions et thèmes vulnérables, énumération d'utilisateurs et une page de connexion connue.",
                evidence="WordPress markers found in the page." + (f" Version {wp_version}." if wp_version else ""),
                attacks=_attacks_for("wordpress"),
                probe={"base": final_url, "version": wp_version or ""},
            )
        )
        # Light, targeted probe for the well-known admin login.
        wp_login = urljoin(final_url, "/wp-login.php")
        lr, _ = _get(sess, wp_login, method="HEAD")
        pages_fetched += 1
        if lr is not None and lr.status_code < 400:
            findings.append(
                Finding(
                    type="admin_endpoint",
                    owasp="A07",
                    title="WordPress admin login exposed",
                    title_fr="Connexion admin WordPress exposée",
                    entry_point=wp_login,
                    description="The WordPress login page is reachable from the outside, the entry point for credential attacks.",
                    description_fr="La page de connexion WordPress est accessible depuis l'extérieur, le point d'entrée des attaques d'identifiants.",
                    evidence=f"HEAD {wp_login} returned {lr.status_code}.",
                    attacks=_attacks_for("admin_endpoint"),
                )
            )

    # ---- Join the crawl (katana) and derive findings from it ----
    endpoints = fut_katana.result() or []
    if endpoints:
        # Never fetch a logout link with the session cookie: it would end the
        # session mid-analysis and make every later authenticated test bounce to login.
        endpoints = [u for u in endpoints if not _LOGOUT_RE.search(u)]
    # Widen the surface with passive sources (sitemap, robots, Wayback Machine),
    # merged into the same pool so they feed findings and the site map.
    passive = []
    if do_passive:
        try:
            passive = [u for u in _passive_urls(sess, final_url, base_domain) if not _LOGOUT_RE.search(u)]
        except Exception:
            passive = []
    endpoints = list(dict.fromkeys(list(endpoints or []) + passive)) or None
    if endpoints:
        pages_fetched += len(endpoints)
        _add_katana_findings(findings, endpoints, base_domain)
        pages_fetched += _add_forms_from_crawl(sess, endpoints, base_domain, findings)

    # ---- Join nuclei detections ----
    nuclei_results = fut_nuclei.result()
    if nuclei_results:
        for n in nuclei_results:
            findings.append(_nuclei_finding(n))

    # The heavy background tools are done; the pool is free. Only now run the noisy
    # tier, so feroxbuster and arjun never fight nuclei for the host's resources.
    pool.shutdown(wait=False)
    if do_headless or do_subdomains or do_params or do_brute or do_brute_ext:
        new_eps = _deep_discovery(final_url, auth_cookie, endpoints or [], base_domain,
                                  parsed.scheme, do_headless=do_headless,
                                  do_subdomains=do_subdomains, do_params=do_params,
                                  do_brute=do_brute, do_brute_ext=do_brute_ext)
        new_eps = [u for u in new_eps if u not in set(endpoints or [])]
        if new_eps:
            endpoints = list(dict.fromkeys(list(endpoints or []) + new_eps))
            pages_fetched += len(new_eps)
            _add_katana_findings(findings, new_eps, base_domain)
            pages_fetched += _add_forms_from_crawl(sess, new_eps, base_domain, findings)

    # The in-scope pages discovered, de-duplicated: the backbone for the site-tree view.
    site_pages, _seen_pages = [], set()
    for u in [final_url] + list(endpoints or []):
        if not u or not u.startswith("http") or not _in_scope(u, base_domain):
            continue
        key = u.split("#", 1)[0]
        if key not in _seen_pages:
            _seen_pages.add(key)
            site_pages.append(key)

    # ---- Server-side surface (nmap): a peer of the web analysis ----
    server = None
    if do_nmap:
        host = parsed.netloc.split(":")[0]
        services = []
        try:
            services = _nmap_services(host, nmap_mode, parsed.scheme, findings)
        except Exception:
            services = []
        server = {"host": host, "mode": nmap_mode, "scanned": True, "services": services or []}

    findings = _dedupe_findings(findings)

    # Which tools actually ran this analysis (binary present = it was invoked).
    tools_used = [n for n in ("webanalyze", "katana", "nuclei") if avail.get(n)]

    # Attach category metadata and group.
    grouped = {
        cid: {"category": meta, "findings": []} for cid, meta in OWASP.items()
    }
    for f in findings:
        grouped[f.owasp]["findings"].append(asdict(f))

    # nuclei actively probes; without it the rest of Phase 1 stays near-silent.
    # The chosen discovery techniques raise the floor: brute force / parameter mining
    # are the loudest of all.
    nmap_on = do_nmap and avail.get("nmap")
    if (((do_brute or do_brute_ext) and avail.get("feroxbuster")) or (do_params and avail.get("arjun"))
            or (nmap_on and nmap_mode in ("standard", "complet"))):
        noisiest = "noisy"
    elif ((do_headless and avail.get("katana")) or (do_subdomains and avail.get("subfinder"))
            or nmap_on or avail.get("nuclei")):
        noisiest = "moderate"
    else:
        noisiest = "silent"
    return {
        "ok": True,
        "target": {
            "url": target_url,
            "final_url": final_url,
            "status": resp.status_code,
            "scheme": parsed.scheme,
            "host": parsed.netloc,
            "authenticated": bool(auth_cookie),
        },
        "technologies": _dedupe_tech(technologies),
        "findings_by_category": grouped,
        "pages": site_pages,
        "server": server,
        "stats": {
            "findings": len(findings),
            "pages_fetched": pages_fetched,
            "analysis_noise": noisiest,
            "tech_engine": tech_engine,
            "tools": avail,
            "tools_used": tools_used,
        },
    }


# ---- small helpers ----

def _version_from(text):
    if not text:
        return None
    m = re.search(r"(\d+\.[\d.]+)", text)
    return m.group(1) if m else None


def _wordpress_version(body):
    m = re.search(r'name="generator"\s+content="WordPress\s+([\d.]+)"', body, re.I)
    if m:
        return m.group(1)
    m = re.search(r"wp-(?:includes|content)[^\"']*?[?&]ver=([\d.]+)", body, re.I)
    return m.group(1) if m else None


_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")


def _find_jwt(resp, auth_cookie, body):
    """Look for a JSON Web Token in the auth cookie, a Set-Cookie header, an
    Authorization header, or the response body. Returns (token, source) or None."""
    if auth_cookie:
        m = _JWT_RE.search(auth_cookie)
        if m:
            return (m.group(0), "the session cookie you provided")
    for sc in _raw_set_cookies(resp):
        m = _JWT_RE.search(sc)
        if m:
            return (m.group(0), "a Set-Cookie header")
    m = _JWT_RE.search(resp.headers.get("Authorization", "") if resp is not None else "")
    if m:
        return (m.group(0), "an Authorization header")
    m = _JWT_RE.search(body or "")
    if m:
        return (m.group(0), "the response body")
    return None


def _raw_set_cookies(resp):
    raw_headers = getattr(getattr(resp, "raw", None), "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        return raw_headers.getlist("Set-Cookie")
    if resp.headers.get("set-cookie"):
        return [resp.headers["set-cookie"]]
    return []


def _cookie_names(resp):
    return [raw.split("=", 1)[0].strip() for raw in _raw_set_cookies(resp)]


_SESSION_COOKIE_RE = re.compile(
    r"^(phpsessid|jsessionid|asp\.net_sessionid|aspsessionid|cfid|cftoken|"
    r"sessionid|session_id|sessid|ci_session|laravel_session|symfony|"
    r"connect\.sid|express:sess|_session_id|sid|session)$", re.I)


def _session_cookie_name(resp):
    """The name of a session-like cookie the response sets, or ''."""
    for raw in _raw_set_cookies(resp):
        name = raw.split("=", 1)[0].strip()
        if _SESSION_COOKIE_RE.match(name):
            return name
    return ""


def _cookie_issues(resp):
    issues = []
    for raw in _raw_set_cookies(resp):
        name = raw.split("=", 1)[0].strip()
        low = raw.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in low]
        if missing:
            issues.append(f"{name} missing {', '.join(missing)}")
    return issues


def _base_domain(host):
    """Registrable domain, best-effort (last two labels). IPs match exactly."""
    host = (host or "").split(":")[0].lower()
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return host
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _in_scope(url, base_domain):
    """True only for the target's own domain and its subdomains."""
    h = urlparse(url).netloc.split(":")[0].lower()
    return bool(h) and (h == base_domain or h.endswith("." + base_domain))


_WEB_SERVICE_RE = re.compile(r"http|^ssl/http|https|http-proxy|http-alt|webcache", re.I)
# Services that normally should not face the internet. note/note_fr explain why in plain words.
_SENSITIVE_SERVICES = {
    "ssh": ("Remote shell access", "Accès shell distant"),
    "telnet": ("Unencrypted remote shell — obsolete and unsafe", "Shell distant non chiffré — obsolète et dangereux"),
    "ftp": ("File transfer, often with weak or anonymous access", "Transfert de fichiers, souvent en accès faible ou anonyme"),
    "mysql": ("Database — should not be reachable from outside", "Base de données — ne devrait pas être joignable de l'extérieur"),
    "postgresql": ("Database — should not be reachable from outside", "Base de données — ne devrait pas être joignable de l'extérieur"),
    "ms-sql-s": ("Database — should not be reachable from outside", "Base de données — ne devrait pas être joignable de l'extérieur"),
    "mongodb": ("Database — should not be reachable from outside", "Base de données — ne devrait pas être joignable de l'extérieur"),
    "redis": ("In-memory store, often unauthenticated", "Stockage en mémoire, souvent sans authentification"),
    "elasticsearch": ("Search engine, often unauthenticated", "Moteur de recherche, souvent sans authentification"),
    "memcached": ("Cache, often unauthenticated", "Cache, souvent sans authentification"),
    "ms-wbt-server": ("Remote desktop (RDP)", "Bureau à distance (RDP)"),
    "vnc": ("Remote desktop", "Bureau à distance"),
    "microsoft-ds": ("Windows file sharing (SMB)", "Partage de fichiers Windows (SMB)"),
    "netbios-ssn": ("Windows networking (NetBIOS)", "Réseau Windows (NetBIOS)"),
    "ldap": ("Directory service", "Service d'annuaire"),
    "smtp": ("Mail server", "Serveur de messagerie"),
}


# nmap product names → NVD CPE (vendor, product), matched as a substring of the product.
_SERVICE_CPE = [
    ("openssh", ("openbsd", "openssh")),
    ("jenkins", ("jenkins", "jenkins")),
    ("apache tomcat", ("apache", "tomcat")),
    ("apache httpd", ("apache", "http_server")),
    ("nginx", ("nginx", "nginx")),
    ("lighttpd", ("lighttpd", "lighttpd")),
    ("microsoft iis", ("microsoft", "internet_information_services")),
    ("mariadb", ("mariadb", "mariadb")),
    ("mysql", ("oracle", "mysql")),
    ("postgresql", ("postgresql", "postgresql")),
    ("mongodb", ("mongodb", "mongodb")),
    ("redis", ("redis", "redis")),
    ("proftpd", ("proftpd", "proftpd")),
    ("vsftpd", ("vsftpd", "vsftpd")),
    ("pure-ftpd", ("pureftpd", "pure-ftpd")),
    ("postfix", ("postfix", "postfix")),
    ("exim", ("exim", "exim")),
    ("dovecot", ("dovecot", "dovecot")),
    ("openssl", ("openssl", "openssl")),
    ("elasticsearch", ("elastic", "elasticsearch")),
]


def _service_cpe(product):
    p = (product or "").lower()
    for key, cpe in _SERVICE_CPE:
        if key in p:
            return cpe
    return None


def _service_cve_finding(service, product, version, host, port, target, findings):
    """Look up known CVEs for a service's product+version against NVD and, if any
    match, file an A06 finding automatically. Best-effort: failures are silent."""
    cpe = _service_cpe(product)
    m = re.match(r"[0-9][0-9.]*", version or "")
    vnum = m.group(0) if m else ""
    if not cpe or not vnum:
        return None
    try:
        from runners import _cve_lookup
        res = _cve_lookup(cpe[0], cpe[1], vnum, limit=5)
    except Exception:
        res = None
    if not res or not res.get("total"):
        return None
    top = res.get("top") or []
    worst = top[0].get("severity", "") if top else ""
    listing = "\n".join(
        f"{c.get('id')} ({c.get('severity','?')} {c.get('score','')}) {c.get('summary','')}"
        for c in top)
    cve_ids = [c.get("id") for c in top if c.get("id")]
    # Offer only the actions Prowl can carry out on this service: the exploit step when a
    # module opens a shell, the credential test when it is an authentication service. A
    # service with neither stays an informational finding (known CVEs to review).
    exploit_attacks = _service_attacks(cve_ids, product, version, service, port)
    findings.append(Finding(
        type="service_cve", owasp="A06",
        title=f"{service} {vnum}: {res['total']} known CVE(s)",
        title_fr=f"{service} {vnum} : {res['total']} CVE connue(s)",
        entry_point=f"{host}:{port}",
        description=f"{product} {vnum} on port {port} has known vulnerabilities in NVD. Review the CVEs and patch or restrict access.",
        description_fr=f"{product} {vnum} sur le port {port} a des vulnérabilités connues dans NVD. Examine les CVE et corrige ou restreins l'accès.",
        evidence=listing,
        probe={
            "target": target,
            "host": host,
            "port": port,
            "service": service,
            "product": product,
            "version": vnum,
            "cve_ids": cve_ids,
        },
        attacks=exploit_attacks,
    ))
    return {"total": res["total"], "severity": worst, "top": top}


def _nmap_services(host, mode, scheme, findings):
    """Scan the host with nmap, classify each open service, file a finding under A05
    for sensitive services that face the internet, and automatically cross-reference
    each identified version against NVD, filing matching CVEs under A06. Returns the
    enriched service list for the Server view."""
    raw = nmap_scan(host, mode=mode) or []
    out = []
    for s in raw:
        name = (s.get("service") or "").lower()
        port = s.get("port")
        is_web = bool(_WEB_SERVICE_RE.search(name)) or port in (80, 443, 8080, 8443, 8000, 8888, 3000, 5000)
        sens = _SENSITIVE_SERVICES.get(name)
        item = dict(s)
        item["web"] = is_web
        if is_web:
            # Derive the scheme from the service itself, not from the main target:
            # a service on another port (e.g. Jenkins on 50000) is often plain HTTP
            # even when the main site is HTTPS. nmap's tunnel="ssl" / name tells us.
            is_tls = (s.get("tunnel") == "ssl" or "ssl" in name or "https" in name
                      or port in (443, 8443))
            sch = "https" if is_tls else "http"
            item["url"] = f"{sch}://{host}:{port}/"
        # The target a confirm/exploit step will aim at: the URL for a web service,
        # otherwise host:port for a network service.
        cve_target = item.get("url") or f"{host}:{port}"
        # Automatic CVE cross-reference on the identified version.
        cve = _service_cve_finding(s.get("service", "service"), s.get("product", ""),
                                   s.get("version", ""), host, port, cve_target, findings)
        if cve:
            item["cve_total"] = cve["total"]
            item["cve_severity"] = cve["severity"]
            item["cves"] = cve["top"]
        # Fallback: when the version yields no CVE finding but the open service can still be
        # acted on, file an A06 finding keyed by the service itself. "Acted on" means Prowl
        # has a shell exploit for it, or it is an authentication service it can test
        # credentials on, so the finding always carries at least one real action.
        else:
            svc_attacks = _service_attacks([], s.get("product", ""), s.get("version", ""), name, port)
            if not is_web and svc_attacks:
                svc = s.get("service", "service")
                ver = (" ".join(x for x in (s.get("product"), s.get("version")) if x)).strip()
                has_exploit = any(a.get("id") == "cve_exploit" for a in svc_attacks)
                kind_en = "a known exploit module exists" if has_exploit else "an authentication service to test"
                kind_fr = "un module d'exploit connu existe" if has_exploit else "un service d'authentification à tester"
                findings.append(Finding(
                    type="service_cve", owasp="A06",
                    title=f"{svc} on port {port}: {kind_en}",
                    title_fr=f"{svc} sur le port {port} : {kind_fr}",
                    entry_point=f"{host}:{port}",
                    description=f"{ver or svc} on port {port} can be tested directly. No CVE was matched on the version, but the service is still a real target.",
                    description_fr=f"{ver or svc} sur le port {port} peut être testé directement. Aucune CVE n'a été associée à la version, mais le service reste une vraie cible.",
                    evidence=ver,
                    probe={
                        "target": cve_target,
                        "host": host,
                        "port": port,
                        "service": name,
                        "product": s.get("product", ""),
                        "version": s.get("version", ""),
                        "cve_ids": [],
                    },
                    attacks=svc_attacks,
                ))
        if sens and not is_web:
            item["sensitive"] = True
            item["note"], item["note_fr"] = sens
            ver = (" ".join(x for x in (s.get("product"), s.get("version")) if x)).strip()
            findings.append(Finding(
                type="exposed_service", owasp="A05",
                title=f"{s.get('service','service')} exposed on port {port}",
                title_fr=f"{s.get('service','service')} exposé sur le port {port}",
                entry_point=f"{host}:{port}",
                description=f"{sens[0]}. Reachable from the network; confirm it is meant to be public and properly secured.",
                description_fr=f"{sens[1]}. Joignable depuis le réseau ; vérifie que c'est voulu et correctement sécurisé.",
                evidence=ver,
                attacks=_attacks_for("exposed_service"),
            ))
        out.append(item)
    return out


def _deep_discovery(final_url, cookie, known, base_domain, scheme,
                    do_headless=False, do_subdomains=False,
                    do_params=False, do_brute=False, do_brute_ext=False):
    """The heavier discovery tier, run after the background tools so it never competes
    with them. Each technique is bounded and best-effort: any failure just yields
    fewer URLs. Returns new, in-scope URLs (logout links filtered out).
      headless     - JS-rendered crawl (SPA routes)
      subdomains   - subfinder, then a shallow crawl of a few discovered hosts
      brute/ext    - feroxbuster hidden paths (short / large wordlist)
      params       - arjun hidden parameters, appended as synthetic URLs"""
    found = []

    def _keep(urls):
        return [u for u in (urls or [])
                if _in_scope(u, base_domain) and not _LOGOUT_RE.search(u)]

    # 1. Headless (JS-rendered) crawl for SPA routes.
    if do_headless:
        try:
            found += _keep(katana_headless(final_url, cookie=cookie))
        except Exception:
            pass

    # 2. Subdomains: discover with subfinder, then shallow-crawl a few of them.
    if do_subdomains and not re.match(r"^\d+\.\d+\.\d+\.\d+$", base_domain):
        try:
            subs = subfinder_run(base_domain) or []
        except Exception:
            subs = []
        for s in subs[:6]:
            root = f"{scheme}://{s}/"
            found.append(root)
            try:
                found += _keep(katana_crawl(root, depth=1, timeout=60, cookie=cookie))
            except Exception:
                pass

    # 3. Hidden directories and files: short list, then the large one.
    if do_brute:
        try:
            found += _keep(feroxbuster_scan(final_url, cookie=cookie))
        except Exception:
            pass
    if do_brute_ext:
        try:
            found += _keep(feroxbuster_scan(final_url, cookie=cookie, timeout=380, extended=True))
        except Exception:
            pass

    # 4. Hidden parameters, on up to 3 quiet in-scope HTML pages that have none yet.
    if do_params:
        candidates = []
        for u in [final_url] + list(known):
            if (u and u.startswith("http") and _in_scope(u, base_domain)
                    and not urlparse(u).query and not STATIC_EXT.search(urlparse(u).path)):
                if u not in candidates:
                    candidates.append(u)
            if len(candidates) >= 3:
                break
        for u in candidates:
            try:
                params = arjun_scan(u, cookie=cookie) or []
            except Exception:
                params = []
            for p in params[:8]:
                found.append(f"{u}?{p}=1")

    return list(dict.fromkeys(found))


def _passive_urls(sess, final_url, base_domain, limit=400):
    """Widen page discovery without hammering the target: read sitemap.xml and any
    Sitemap: entries in robots.txt, and pull historically known URLs from the Wayback
    Machine (which queries the archive, not the target). Returns in-scope URLs."""
    found = set()
    parsed = urlparse(final_url)
    origin = parsed.scheme + "://" + parsed.netloc

    # Sitemaps (the one at the root, plus any declared in robots.txt), following a
    # sitemap index one level down.
    sitemaps = [origin + "/sitemap.xml"]
    _r, rbody = _get(sess, origin + "/robots.txt")
    if isinstance(rbody, str):
        for line in rbody.splitlines():
            if line.lower().startswith("sitemap:"):
                sm = line.split(":", 1)[1].strip()
                if sm:
                    sitemaps.append(sm)
    seen, queue = set(), list(dict.fromkeys(sitemaps))
    while queue and len(seen) < 12:
        sm = queue.pop(0)
        if sm in seen:
            continue
        seen.add(sm)
        _r, body = _get(sess, sm)
        if not isinstance(body, str):
            continue
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body, re.I)
        if "<sitemapindex" in body.lower():
            for u in locs:
                if u not in seen:
                    queue.append(u)
        else:
            for u in locs:
                if _in_scope(u, base_domain):
                    found.add(u.split("#", 1)[0])

    # Wayback Machine: URLs the archive has ever seen for this domain. Passive — it
    # hits the archive, not the target. (Empty for a bare IP, which is fine.)
    try:
        cdx = ("http://web.archive.org/cdx/search/cdx?url=" + base_domain +
               "*&output=text&fl=original&collapse=urlkey&limit=" + str(limit) +
               "&filter=statuscode:200")
        wr = sess.get(cdx, timeout=20)
        if wr.status_code < 400:
            for line in wr.text.splitlines():
                u = line.strip()
                if u and _in_scope(u, base_domain):
                    found.add(u.split("#", 1)[0])
    except requests.RequestException:
        pass

    return list(found)[:limit]


STATIC_EXT = re.compile(
    r"\.(css|js|mjs|json|xml|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|map|mp4|webm|mp3|pdf|zip|gz)$",
    re.I,
)
# URLs that would end the session if fetched while authenticated.
_LOGOUT_RE = re.compile(
    r"logout|log-out|logoff|signout|sign-out|deconnexion|disconnect|destroy_session", re.I)

CACHE_BUST_PARAMS = {"ver", "v", "cache", "cb", "t", "rev", "r", "_"}
TRACKING_PARAMS = {
    "gclid", "fbclid", "msclkid", "yclid", "gbraid", "wbraid", "igshid",
    "mc_cid", "mc_eid", "_ga", "ref", "source", "gad_source",
}


def _meaningful_params(params):
    """Parameter names worth testing, dropping cache-busting and marketing trackers."""
    out = []
    for k in params:
        kl = k.lower()
        if kl in CACHE_BUST_PARAMS or kl in TRACKING_PARAMS or kl.startswith("utm_"):
            continue
        out.append(k)
    return out


def _extract_forms(forms, page_url):
    """Turn parsed forms on a page into findings, each carrying a test probe."""
    out = []
    for form in forms:
        action = urljoin(page_url, form["action"]) if form["action"] else page_url
        method = form["method"].upper()
        names = [i.name for i in form["inputs"] if i.name]
        has_password = any(i.itype == "password" for i in form["inputs"])
        has_file = any(i.itype == "file" for i in form["inputs"])
        file_field = next((i.name for i in form["inputs"] if i.itype == "file" and i.name), "")
        probe = {"page": page_url, "action": action, "method": form["method"].lower(), "fields": names}
        if has_password:
            out.append(Finding(
                type="login_form", owasp="A07", title="Login form",
                title_fr="Formulaire de connexion",
                entry_point=f"{method} {action}",
                description="A credential form is the entry point for authentication attacks, worked through from quiet observation to loud brute force.",
                description_fr="Un formulaire d'identifiants est le point d'entrée des attaques d'authentification, travaillé de l'observation discrète au brute force bruyant.",
                evidence="Fields: " + (", ".join(names) or "unnamed"),
                attacks=_attacks_for("login_form"), probe=probe,
            ))
        else:
            out.append(Finding(
                type="form", owasp="A05", title="Input form",
                title_fr="Formulaire de saisie",
                entry_point=f"{method} {action}",
                description="Any form that reaches the server is a candidate for injection and cross-site scripting.",
                description_fr="Tout formulaire qui atteint le serveur est un candidat à l'injection et au cross-site scripting.",
                evidence="Fields: " + (", ".join(names) or "unnamed"),
                attacks=_attacks_for("form"), probe=probe,
            ))
        if has_file:
            out.append(Finding(
                type="file_upload", owasp="A08", title="File upload field",
                title_fr="Champ d'envoi de fichier",
                entry_point=f"{method} {action}",
                description="An upload point can let a crafted file reach the server, so its validation is worth testing.",
                description_fr="Un point d'envoi peut laisser un fichier piégé atteindre le serveur, sa validation vaut donc d'être testée.",
                evidence="A file input is present in this form.",
                attacks=_attacks_for("file_upload"), probe=dict(probe, file_field=file_field),
            ))
    return out


FORM_HINTS = ("login", "signin", "user", "account", "search", "contact", "admin",
              "index.php", "upload", "file")


def _add_forms_from_crawl(sess, endpoints, base_domain, findings, limit=30):
    """Fetch a bounded sample of crawled app pages and detect forms on them, so
    form-based attack surface (not just the homepage) is covered."""
    existing = {
        (f.probe.get("action"), tuple(sorted(f.probe.get("fields", []))))
        for f in findings if f.probe
    }

    def score(u):
        low = u.lower()
        s = 1 if urlparse(u).query else 0
        s += sum(1 for kw in FORM_HINTS if kw in low)
        if "upload" in low or "file" in low:
            s += 4  # strongly prioritise upload pages (easy to miss, high value)
        return -s  # higher score first

    candidates = []
    for u in endpoints:
        if not _in_scope(u, base_domain):
            continue
        path = urlparse(u).path
        if STATIC_EXT.search(path):
            continue
        last = path.rsplit("/", 1)[-1]
        if not (path.endswith("/") or path.endswith(".php") or "." not in last):
            continue
        candidates.append(u)

    has_session = any(getattr(f, "type", "") == "session_cookie" for f in findings)

    fetched, seen = 0, set()
    for u in sorted(candidates, key=score):
        if fetched >= limit:
            break
        if u in seen:
            continue
        seen.add(u)
        resp, body = _get(sess, u)
        fetched += 1
        if resp is None or not isinstance(body, str):
            continue
        # A session cookie is often only set on an application page, not the
        # homepage (e.g. an Apache index that fronts a PHP app). Pick up the
        # first one the crawl sees so the session check has something to test.
        if not has_session:
            sname = _session_cookie_name(resp)
            if sname:
                has_session = True
                page_url = str(resp.url)
                findings.append(
                    Finding(
                        type="session_cookie",
                        owasp="A07",
                        title="Session cookie: " + sname,
                        title_fr="Cookie de session : " + sname,
                        entry_point=page_url,
                        description="How the session cookie is set and built decides whether a session can be stolen, forged or guessed.",
                        description_fr="La façon dont le cookie de session est posé et construit décide si une session peut être volée, forgée ou devinée.",
                        evidence="A session cookie (" + sname + ") is set by " + page_url + ".",
                        attacks=_attacks_for("session_cookie"),
                        probe={"target": page_url, "cookie_name": sname},
                    )
                )
        sc = _HTMLScraper()
        try:
            sc.feed(body)
        except Exception:
            continue
        for f in _extract_forms(sc.forms, str(resp.url)):
            key = (f.probe.get("action"), tuple(sorted(f.probe.get("fields", []))))
            if key not in existing:
                existing.add(key)
                findings.append(f)
    return fetched


def _add_katana_findings(findings, endpoints, base_domain):
    """Turn crawled endpoints into injection candidates and admin/login targets.
    Only the target's own domain is in scope; external links are discarded."""
    existing = {(f.type, f.entry_point) for f in findings}
    params_added, admin_added = 0, 0
    param_keys = set()
    admin_re = re.compile(r"/(wp-admin|wp-login|administrator|admin|login|signin|dashboard)(/|\.php|$)", re.I)
    for u in endpoints:
        if not _in_scope(u, base_domain):
            continue
        p = urlparse(u)
        if p.query and params_added < 15 and not STATIC_EXT.search(p.path):
            meaningful = _meaningful_params(parse_qs(p.query))
            names = {k.lower() for k in meaningful}
            # Apache mod_autoindex directory-sort links (?C=S;O=A) are not app params.
            if names and names <= {"c", "o", "n", "m", "s", "d"}:
                meaningful = []
            # Dedupe by endpoint + real parameter names, not by full URL, so the same
            # page tracked under many campaigns collapses to one finding.
            key = (p.path, tuple(sorted(k.lower() for k in meaningful)))
            if meaningful and key not in param_keys:
                findings.append(Finding(
                    type="query_param", owasp="A05",
                    title=f"{len(meaningful)} URL parameter(s)",
                    title_fr=f"{len(meaningful)} paramètre(s) d'URL",
                    entry_point=u,
                    description="Parameters carried in the URL are a prime target for injection and for broken access control when they hold identifiers.",
                    description_fr="Les paramètres portés dans l'URL sont une cible de choix pour l'injection et pour le contrôle d'accès défaillant quand ils contiennent des identifiants.",
                    evidence="Parameters: " + ", ".join(meaningful),
                    attacks=_attacks_for("query_param"),
                ))
                param_keys.add(key)
                params_added += 1
        if admin_re.search(p.path) and admin_added < 8 and ("admin_endpoint", u) not in existing:
            findings.append(Finding(
                type="admin_endpoint", owasp="A07",
                title="Admin or login endpoint",
                title_fr="Point d'entrée d'administration ou de connexion",
                entry_point=u,
                description="An authentication endpoint reachable from outside is the entry point for credential attacks.",
                description_fr="Un point d'authentification accessible depuis l'extérieur est le point d'entrée des attaques d'identifiants.",
                evidence=f"Discovered during crawl: {p.path}",
                attacks=_attacks_for("admin_endpoint"),
            ))
            existing.add(("admin_endpoint", u))
            admin_added += 1


def _nuclei_targets(final_url, findings, base_domain, limit=3):
    """Unique in-scope hosts to scan with nuclei. Most templates work at host level,
    so one entry per host (not every path) keeps the scan fast and complete. Never
    returns a host outside the target's domain."""
    seen, hosts = set(), []

    def add(u):
        if not _in_scope(u, base_domain):
            return
        p = urlparse(u)
        if p.scheme and p.netloc:
            base = f"{p.scheme}://{p.netloc}"
            if base not in seen:
                seen.add(base)
                hosts.append(base)

    add(final_url)
    for f in findings:
        if f.type in ("admin_endpoint", "query_param") and f.entry_point.startswith("http"):
            add(f.entry_point)
    return hosts[:limit]


def _nuclei_owasp(tags, template_id):
    t = {str(x).lower() for x in tags}
    tid = (template_id or "").lower()
    if t & {"sqli", "sql-injection"} or "sqli" in tid:
        return "A05"
    if t & {"xss", "lfi", "rfi", "ssrf", "rce", "injection", "xxe", "ssti"}:
        return "A05"
    if t & {"default-login", "auth", "login", "weak-credentials"}:
        return "A07"
    if t & {"takeover"}:
        return "A01"
    if t & {"ssl", "tls", "crypto", "logjam", "weak-cipher"}:
        return "A04"
    if t & {"cve", "edb", "packetstorm"}:
        return "A03"
    if t & {"exposure", "disclosure", "backup", "listing", "files"}:
        return "A01"
    if t & {"misconfig", "misconfiguration", "config", "headers"}:
        return "A02"
    return "A02"


def _nuclei_finding(n):
    sev = n["severity"]
    desc = n["description"] or "Flagged by a nuclei detection template."
    tag_str = (" · tags " + ", ".join(n["tags"])) if n["tags"] else ""
    return Finding(
        type="nuclei",
        owasp=_nuclei_owasp(n["tags"], n["template_id"]),
        title=n["name"],
        entry_point=n["matched_at"],
        description=desc,
        evidence=f"nuclei: {n['template_id']} · severity {sev}{tag_str}",
        probe={"template_id": n["template_id"], "target": n["matched_at"]},
        attacks=[
            {
                "id": "nuclei_match",
                "name": f"Detected by nuclei ({sev})",
                "noise": "silent",
                "explanation": "Matched a nuclei detection template during the silent analysis. A confirmed observation, not just a lead.",
                "status": "observed",
            },
            {
                "id": "nuclei_replay",
                "name": "Replay (confirm now)",
                "noise": "silent",
                "explanation": "Re-run this one nuclei template against the target on demand to confirm the detection is still live, with a plain-language verdict and the exact command.",
                "status": "planned",
            },
        ],
    )


def _dedupe_findings(findings):
    seen, res = set(), []
    for f in findings:
        key = (f.type, f.owasp, f.entry_point, f.title)
        if key in seen:
            continue
        seen.add(key)
        res.append(f)
    return res


def _merge_techs(primary, secondary):
    """Union technologies by name; primary (real tool) wins, baseline fills gaps."""
    by = {}
    for t in list(primary) + list(secondary):
        key = t["name"].lower()
        if key not in by:
            by[key] = dict(t)
        elif not by[key].get("version") and t.get("version"):
            by[key]["version"] = t["version"]
    return list(by.values())


def _dedupe_tech(techs):
    seen = {}
    for t in techs:
        key = (t["name"].lower(), t["version"])
        if key not in seen:
            seen[key] = t
    return list(seen.values())
