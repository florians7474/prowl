"""
Guided test runners for Prowl (Phase 2).

Each runner takes a target URL (a specific finding's entry point) and actually
performs one attack step, then returns a plain-language verdict. This is the
"click to test this door" half of Prowl: the analysis finds the doors, a runner
tries to open one and explains what happened.

Verdicts:
  present       - the weakness was confirmed
  not_present   - tested and not found
  inconclusive  - ran but could not decide (filtering, rate-limiting, no params)
  unsupported   - no runner wired for this step
  error         - the runner failed to execute
"""

from __future__ import annotations

import re
import shlex
import uuid
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests

from tools import which, _run, nuclei_replay

UA = "Prowl/0.1 (+security-testing)"


def _repro(parts):
    """A clean, copy-pasteable command string from an argv list, so the user can
    run the exact same thing Prowl ran and see the result for themselves."""
    return shlex.join(parts)


def _result(verdict, summary, evidence="", **extra):
    out = {"verdict": verdict, "summary": summary, "evidence": evidence}
    out.update(extra)
    return out


def _redirected_away(resp, base_action):
    """True only when the response landed on a different page than the form itself.

    Compares netloc and path, ignoring the query string, so a GET form (whose
    submitted values live in the URL) is not mistaken for a redirect: every GET
    submission carries a different query, but the path stays the same unless the
    server actually redirected somewhere else.
    """
    if resp is None:
        return False
    rp = urlparse(resp.url)
    bp = urlparse(base_action or "")
    return (rp.netloc, rp.path) != (bp.netloc, bp.path)


# Plain-language guidance attached to a confirmed verdict: what the hole lets an
# attacker do, and how to close it. Keyed by weakness kind, not by runner, so
# several runners can share the same advice.
GUIDANCE = {
    "sqli": {
        "severity": "Critical",
        "impact": (
            "Anyone can talk straight to the database through this entry point: "
            "read every account and password, sign in without a valid password, "
            "or change and delete data."
        ),
        "fix": (
            "Use parameterised queries (prepared statements) so a submitted value "
            "can never change the SQL. Never build the query by pasting the input "
            "into the string. An ORM or the database driver's binding API does this "
            "for you."
        ),
    },
    "xss": {
        "severity": "High",
        "impact": (
            "An attacker can make a victim's browser run their script through a "
            "crafted link: steal the session, act as the victim, or deface the page."
        ),
        "fix": (
            "HTML-encode user input on output so the browser shows it as text, not "
            "markup. Add a Content-Security-Policy header as a second layer."
        ),
    },
    "xss_precondition": {
        "severity": "Low",
        "impact": (
            "Not a confirmed hole yet: the input is echoed back unencoded, which is "
            "the precondition for cross-site scripting. Run the XSS step to confirm."
        ),
        "fix": (
            "If the XSS step confirms it, HTML-encode this input wherever it is "
            "printed back into the page."
        ),
    },
    "exposure": {
        "severity": "Info",
        "impact": (
            "Not a flaw on its own: this login/admin page is simply reachable from "
            "outside, so it is a valid door for the credential attacks below."
        ),
        "fix": (
            "Add rate-limiting and multi-factor authentication, and restrict the "
            "admin area to trusted networks where you can."
        ),
    },
    "default_creds": {
        "severity": "High",
        "impact": (
            "If a default or guessed pair works, an attacker simply signs in as that "
            "account, often an administrator, with no exploit at all."
        ),
        "fix": (
            "Remove or disable every default account, force a strong password on first "
            "use, and add rate-limiting plus multi-factor authentication on the login."
        ),
    },
    "idor": {
        "severity": "High",
        "impact": (
            "An attacker can read or change other users' records just by editing an id "
            "in the URL, with no need to break in at all."
        ),
        "fix": (
            "On every request, check that the signed-in user is allowed to see that "
            "specific record, not just that they are signed in. Unguessable identifiers "
            "help, but the real fix is the per-record access check."
        ),
    },
    "user_enum": {
        "severity": "Low",
        "impact": (
            "An attacker can confirm which usernames are valid, then aim password "
            "guessing only at real accounts instead of wasting tries on dead ones."
        ),
        "fix": (
            "Return the same message and the same timing whether or not the username "
            "exists (a single 'invalid username or password'), and add rate-limiting."
        ),
    },
    "brute_force": {
        "severity": "Medium",
        "impact": (
            "With no lockout or rate-limit, an attacker can keep guessing passwords at "
            "machine speed until one works."
        ),
        "fix": (
            "Lock or slow an account after a few failed attempts, rate-limit per IP and "
            "per account, and require multi-factor authentication."
        ),
    },
}


# ---- reflection check (reflected-XSS precondition) ----

def reflection_check(url, probe=None):
    p = urlparse(url)
    params = parse_qs(p.query)
    if not params:
        return _result("inconclusive", "This URL has no query parameters to test.")
    marker = "prowl" + uuid.uuid4().hex[:8]
    reflected, hit_url = [], None
    for name in params:
        probe = {k: v[:] for k, v in params.items()}
        probe[name] = [marker]
        test_url = urlunparse(p._replace(query=urlencode(probe, doseq=True)))
        try:
            r = requests.get(test_url, timeout=15, headers={"User-Agent": UA})
        except requests.RequestException:
            continue
        if marker in r.text:
            reflected.append(name)
            if hit_url is None:
                hit_url = test_url
    if reflected:
        return _result(
            "present",
            f"The value of {', '.join(reflected)} comes back unencoded in the page. "
            "That is the precondition for reflected cross-site scripting; the next step is to try an actual script payload.",
            f"Injected marker {marker} was echoed in the response for: {', '.join(reflected)}.",
            reproduce=_repro(["curl", hit_url]),
            explain=(f"Prowl put a unique marker ({marker}) in the parameter and found it echoed back "
                     "verbatim in the page. Whatever a page echoes unencoded, a browser will also run if it is a script."),
            **GUIDANCE["xss_precondition"],
        )
    return _result(
        "not_present",
        "None of the parameters were reflected unencoded, so reflected XSS through them is unlikely here.",
        f"Marker {marker} did not appear in any response.",
    )


# ---- reflected XSS probe ----

def xss_param(url, probe=None):
    p = urlparse(url)
    params = parse_qs(p.query)
    if not params:
        return _result("inconclusive", "This URL has no query parameters to test.")
    token = "prowl" + uuid.uuid4().hex[:6]
    payload = f'"><{token}>'
    unencoded, encoded, hit_url = [], [], None
    for name in params:
        probe = {k: v[:] for k, v in params.items()}
        probe[name] = [payload]
        test_url = urlunparse(p._replace(query=urlencode(probe, doseq=True)))
        try:
            r = requests.get(test_url, timeout=15, headers={"User-Agent": UA})
        except requests.RequestException:
            continue
        if f"<{token}>" in r.text:
            unencoded.append(name)
            if hit_url is None:
                hit_url = test_url
        elif f"&lt;{token}&gt;" in r.text or token in r.text:
            encoded.append(name)
    if unencoded:
        return _result(
            "present",
            f"A script-like payload injected into {', '.join(unencoded)} comes back in the page with its tags intact. "
            "That is a strong sign of cross-site scripting: the input is not being escaped.",
            f"Payload {payload} was reflected unencoded for: {', '.join(unencoded)}.",
            reproduce=_repro(["curl", hit_url]),
            explain=(f"Prowl put the payload {payload} in the parameter. The `\"><...>` opens a new HTML tag; "
                     "because it comes back in the page as real tags (not escaped text), a browser would execute "
                     "a script placed the same way."),
            **GUIDANCE["xss"],
        )
    if encoded:
        return _result(
            "not_present",
            "The payload was reflected but safely encoded, so the page escapes its output here. XSS is unlikely through these parameters.",
            f"Marker {token} appeared only in encoded form.",
        )
    return _result(
        "not_present",
        "The payload was not reflected, so reflected XSS through these parameters is unlikely here.",
        f"Payload {payload} did not appear in any response.",
    )


# ---- login/admin exposure check ----

def exposure_check(url, probe=None):
    try:
        r = requests.get(url, timeout=15, headers={"User-Agent": UA}, allow_redirects=True)
    except requests.RequestException as exc:
        return _result("inconclusive", "Could not reach the endpoint.", str(exc))
    code = r.status_code
    if code < 400:
        return _result(
            "present",
            f"The login/admin page is reachable from outside (HTTP {code}). It is a valid entry point for the "
            "credential attacks below; the key defenses to check next are rate-limiting and multi-factor authentication.",
            f"GET {url} -> {code}, final URL {r.url}",
            **GUIDANCE["exposure"],
        )
    return _result(
        "not_present",
        f"The endpoint is not openly reachable (HTTP {code}); it may be protected, restricted or moved.",
        f"GET {url} -> {code}",
    )


# ---- SQL injection via sqlmap ----

def sqli_param(url, probe=None):
    if not which("sqlmap"):
        return _result("inconclusive", "sqlmap is not installed in this engine.")
    level = (probe or {}).get("_level", 2)
    code, out, err = _run(
        ["sqlmap", "-u", url, "--batch", f"--level={level}", f"--risk={_risk(level)}", "--smart",
         "--technique=BEU", "--disable-coloring", "--flush-session",
         "--timeout=10", "--retries=1"],
        timeout=240,
    )
    text = (out or "") + "\n" + (err or "")
    excerpt = _excerpt(text)
    if re.search(r"is vulnerable|appears to be injectable|identified the following injection point", text, re.I):
        return _result(
            "present",
            "sqlmap found a SQL injection point: the parameter reaches the database unsafely. "
            "This is a confirmed, high-impact finding, verify and fix it.",
            excerpt,
            reproduce=_repro(["sqlmap", "-u", url, f"--level={level}", f"--risk={_risk(level)}",
                              "--technique=BEU", "--batch"]),
            explain=("sqlmap slips SQL-breaking strings into each URL parameter and watches how the page "
                     "reacts. A reaction only the database could produce is what confirms the injection; "
                     "add --dbs or --dump to the same command to read data out."),
            **GUIDANCE["sqli"],
        )
    if re.search(r"do not(?: seem to)? (?:appear to )?be injectable|all tested parameters.*not.*injectable", text, re.I):
        return _result(
            "not_present",
            "sqlmap tested the parameters and did not find SQL injection here.",
            excerpt,
        )
    return _result(
        "inconclusive",
        "sqlmap ran but could not decide. The target may filter or rate-limit the probes.",
        excerpt,
    )


# ---- SQL injection on a form's fields via sqlmap ----

SUBMIT_HINT = re.compile(r"submit|button", re.I)

# Map the user-chosen depth to sqlmap level and risk. Risk 3 unlocks OR-based
# payloads (needed for auth-bypass style forms) but is aggressive, so it is reserved
# for the deeper settings the user opts into.
_RISK_FOR_LEVEL = {1: 1, 2: 1, 3: 2, 4: 3, 5: 3}


def _risk(level):
    return _RISK_FOR_LEVEL.get(int(level), 2)


def form_sqli(url, probe=None):
    if not which("sqlmap"):
        return _result("inconclusive", "sqlmap is not installed in this engine.")
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", "No action URL for this form.")
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []
    level = probe.get("_level", 2)

    # Build a concrete submission: keep every field present (so routers like `page`
    # and the submit button still make the query run), give each a benign value, and
    # tell sqlmap to inject only the real input fields, not the router or the button.
    pa = urlparse(action)
    data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        data.setdefault(f, "1")
    base = urlunparse(pa._replace(query=""))

    testable = [f for f in fields if not SUBMIT_HINT.search(f) and f.lower() != "page"]
    if not testable:
        testable = [f for f in fields if not SUBMIT_HINT.search(f)]
    if not testable:
        return _result("inconclusive", "This form has no input field to test (only buttons).")

    cmd = ["sqlmap", "--batch", f"--level={level}", f"--risk={_risk(level)}", "--technique=BEU",
           "--disable-coloring", "--flush-session", "--timeout=10", "--retries=1",
           "-p", ",".join(testable)]
    repro_parts = ["sqlmap", "-p", ",".join(testable), f"--level={level}", f"--risk={_risk(level)}",
                   "--technique=BEU", "--batch"]
    if method == "post":
        cmd += ["-u", base, "--data", urlencode(data)]
        repro_parts += ["-u", base, "--data", urlencode(data)]
    else:
        cmd += ["-u", base + "?" + urlencode(data)]
        repro_parts += ["-u", base + "?" + urlencode(data)]

    code, out, err = _run(cmd, timeout=300)
    text = (out or "") + "\n" + (err or "")
    excerpt = _excerpt(text)
    if re.search(r"is vulnerable|appears to be injectable|identified the following injection point", text, re.I):
        return _result(
            "present",
            "sqlmap found a SQL injection point in this form: one of its fields reaches the database unsafely. "
            "A confirmed, high-impact finding.",
            excerpt,
            reproduce=_repro(repro_parts),
            explain=(f"sqlmap submits the form over and over with SQL-breaking values in the "
                     f"{', '.join(testable)} field(s), keeping the other fields intact so the query still runs, "
                     "and confirms the injection when the database's own behaviour shows through. Add --dbs or "
                     "--dump to read data out."),
            **GUIDANCE["sqli"],
        )
    if re.search(r"do not(?: seem to)? (?:appear to )?be injectable|all tested.*not.*injectable|no parameter", text, re.I):
        return _result(
            "not_present",
            "sqlmap tested the form's fields and did not find SQL injection here.",
            excerpt,
        )
    return _result(
        "inconclusive",
        "sqlmap ran on the form but could not decide (the page may filter input, or the form was not testable).",
        excerpt,
    )


# ---- access control / IDOR check on a numeric query parameter ----

NUM_RE = re.compile(r"^\d{1,12}$")
DENY_RE = re.compile(r"forbidden|unauthori|access denied|not allowed|must log|"
                     r"please log|sign in|permission|403|401", re.I)


def idor_check(url, probe=None):
    p = urlparse(url)
    params = parse_qs(p.query)
    numeric = {k: v[0] for k, v in params.items() if v and NUM_RE.match(v[0])}
    if not numeric:
        return _result("inconclusive", "This URL has no numeric identifier to tamper with.")

    def fetch(q):
        test_url = urlunparse(p._replace(query=urlencode(q, doseq=True)))
        try:
            return requests.get(test_url, timeout=15, headers={"User-Agent": UA}, allow_redirects=True)
        except requests.RequestException:
            return None

    hits, detail = [], []
    for name, val in numeric.items():
        n = int(val)
        base_r = fetch({k: v[:] for k, v in params.items()})
        if base_r is None or base_r.status_code >= 400:
            continue
        base_len = len(base_r.text)
        reached = []
        for cand in (n - 1, n + 1, n + 2):
            if cand < 0:
                continue
            q = {k: v[:] for k, v in params.items()}
            q[name] = [str(cand)]
            r = fetch(q)
            if r is None:
                continue
            # Another record is reachable when the neighbour id returns a valid page
            # (not an error, not a login wall) whose content differs from the baseline.
            if (r.status_code < 400 and not DENY_RE.search(r.text) and len(r.text) > 50
                    and abs(len(r.text) - base_len) > max(40, base_len * 0.1)):
                reached.append(str(cand))
        if reached:
            hits.append(name)
            detail.append(f"{name}: reached other records at {', '.join(reached)} (baseline {val})")

    if hits:
        return _result(
            "present",
            "Changing the identifier in " + ", ".join(hits) + " returned other, valid-looking records with no "
            "access check in the way. That is the broken-access-control (IDOR) pattern: records are addressed by a "
            "guessable id and not checked against who is asking.",
            "\n".join(detail),
            **GUIDANCE["idor"],
        )
    return _result(
        "not_present",
        "Changing the numeric identifier did not open other records here (the server denied, "
        "redirected, or answered the same), so no obvious IDOR through these parameters.",
        "Tested: " + ", ".join(f"{k}={v}" for k, v in numeric.items()),
    )


# ---- default / weak credential check on a login form ----

USER_HINT = re.compile(r"user|login|email|name|uid|account", re.I)
PASS_HINT = re.compile(r"pass|pwd", re.I)
FAIL_HINT = re.compile(r"invalid|incorrect|failed|wrong|denied|try again|bad\s+user|"
                       r"not\s+found|unknown|error|authentication", re.I)

COMMON_PAIRS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
    ("administrator", "administrator"), ("admin", "changeme"), ("admin", "1234"),
    ("root", "root"), ("root", "toor"), ("test", "test"),
    ("user", "user"), ("guest", "guest"),
]


def default_credentials(url, probe=None):
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", "No action URL for this form.")
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []

    pa = urlparse(action)
    base = urlunparse(pa._replace(query=""))
    # Keep every field present (routers like `page` and the submit button included),
    # so the form submits the way the app expects; only user/pass get swapped.
    base_data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        base_data.setdefault(f, "1")

    user_field = next((f for f in fields if USER_HINT.search(f) and not PASS_HINT.search(f)), None)
    pass_field = next((f for f in fields if PASS_HINT.search(f)), None)
    if not user_field or not pass_field:
        return _result("inconclusive", "Could not pick out the username and password fields on this form.")

    def submit(user, pw):
        data = dict(base_data)
        data[user_field] = user
        data[pass_field] = pw
        try:
            if method == "post":
                return requests.post(base, data=data, timeout=15,
                                     headers={"User-Agent": UA}, allow_redirects=True)
            return requests.get(base, params=data, timeout=15,
                                headers={"User-Agent": UA}, allow_redirects=True)
        except requests.RequestException:
            return None

    # Failure baseline: an account that is almost certainly wrong. Everything a real
    # default pair does is judged against how this known-bad login was answered.
    base_r = submit("prowl_nouser_" + uuid.uuid4().hex[:6], uuid.uuid4().hex[:10])
    if base_r is None:
        return _result("inconclusive", "Could not reach the login form.")
    base_len = len(base_r.text)
    base_has_fail = bool(FAIL_HINT.search(base_r.text))

    hits, tried = [], []
    for user, pw in COMMON_PAIRS:
        r = submit(user, pw)
        if r is None:
            continue
        tried.append(f"{user}/{pw}")
        # A pair looks accepted when it stops answering like the known-bad login:
        # the failure wording disappears, the page size jumps, or it redirects away.
        differ = (
            (base_has_fail and not FAIL_HINT.search(r.text))
            or abs(len(r.text) - base_len) > max(80, base_len * 0.25)
            or _redirected_away(r, base)
        )
        if differ:
            hits.append(f"{user}/{pw}")

    excerpt = "Tried: " + ", ".join(tried) if tried else "No pair could be submitted."
    if hits:
        return _result(
            "present",
            "A default credential pair was accepted (the login answered differently from a "
            "known-bad attempt): " + ", ".join(hits) + ". Default or weak credentials are a direct way in.",
            excerpt + "\nAccepted / anomalous: " + ", ".join(hits),
            **GUIDANCE["default_creds"],
        )
    return _result(
        "not_present",
        "None of the common default credential pairs were accepted here.",
        excerpt,
    )


# ---- username enumeration on a login form ----

def username_enumeration(url, probe=None):
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", "No action URL for this form.")
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []

    pa = urlparse(action)
    base = urlunparse(pa._replace(query=""))
    base_data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        base_data.setdefault(f, "1")

    user_field = next((f for f in fields if USER_HINT.search(f) and not PASS_HINT.search(f)), None)
    pass_field = next((f for f in fields if PASS_HINT.search(f)), None)
    if not user_field:
        return _result("inconclusive", "Could not pick out the username field on this form.")

    wrong_pw = uuid.uuid4().hex[:12]

    def submit(user):
        data = dict(base_data)
        data[user_field] = user
        if pass_field:
            data[pass_field] = wrong_pw
        try:
            if method == "post":
                return requests.post(base, data=data, timeout=15,
                                     headers={"User-Agent": UA}, allow_redirects=True)
            return requests.get(base, params=data, timeout=15,
                                headers={"User-Agent": UA}, allow_redirects=True)
        except requests.RequestException:
            return None

    # Baseline: a username that almost certainly does not exist. The password is wrong
    # for every attempt, so any difference in the answer is down to the username alone.
    fake_r = submit("prowl_nouser_" + uuid.uuid4().hex[:8])
    if fake_r is None:
        return _result("inconclusive", "Could not reach the login form.")
    fake_len = len(fake_r.text)
    fake_fail = bool(FAIL_HINT.search(fake_r.text))

    candidates = ["admin", "administrator", "root", "user", "test", "guest"]
    differ = []
    for user in candidates:
        r = submit(user)
        if r is None:
            continue
        if ((fake_fail != bool(FAIL_HINT.search(r.text)))
                or abs(len(r.text) - fake_len) > max(60, fake_len * 0.2)
                or _redirected_away(r, base)):
            differ.append(user)

    if differ:
        return _result(
            "present",
            "The login answers differently for " + ", ".join(differ) + " than for a made-up username, so it reveals "
            "which accounts exist. An attacker can build a list of valid usernames before even trying passwords.",
            "Usernames that produced a different response: " + ", ".join(differ),
            **GUIDANCE["user_enum"],
        )
    return _result(
        "not_present",
        "The login answered the same for real-looking and made-up usernames, so it does not appear to leak which accounts exist.",
        "Tested: " + ", ".join(candidates),
    )


# ---- password brute force on a login form ----

LOCKOUT_HINT = re.compile(r"too many|locked|lockout|blocked|rate.?limit|slow down|"
                          r"try again (?:later|in)|temporarily|captcha", re.I)

BRUTE_PASSWORDS = ["password", "123456", "admin", "admin123", "letmein", "welcome",
                   "qwerty", "password1", "12345678", "root", "changeme", "abc123"]


def brute_force(url, probe=None):
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", "No action URL for this form.")
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []

    pa = urlparse(action)
    base = urlunparse(pa._replace(query=""))
    base_data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        base_data.setdefault(f, "1")

    user_field = next((f for f in fields if USER_HINT.search(f) and not PASS_HINT.search(f)), None)
    pass_field = next((f for f in fields if PASS_HINT.search(f)), None)
    if not user_field or not pass_field:
        return _result("inconclusive", "Could not pick out the username and password fields on this form.")

    username = "admin"

    def submit(pw):
        data = dict(base_data)
        data[user_field] = username
        data[pass_field] = pw
        try:
            if method == "post":
                return requests.post(base, data=data, timeout=15,
                                     headers={"User-Agent": UA}, allow_redirects=True)
            return requests.get(base, params=data, timeout=15,
                                headers={"User-Agent": UA}, allow_redirects=True)
        except requests.RequestException:
            return None

    # Baseline: one deliberately wrong password to compare each guess against.
    base_r = submit("prowl_wrong_" + uuid.uuid4().hex[:8])
    if base_r is None:
        return _result("inconclusive", "Could not reach the login form.")
    base_len = len(base_r.text)
    base_fail = bool(FAIL_HINT.search(base_r.text))
    # Lockout wording already in the baseline page is just static content (security
    # hints, help text), not a real lockout, so it must not count as throttling.
    base_lockout = bool(LOCKOUT_HINT.search(base_r.text))

    attempts, cracked, throttled = 0, None, False
    for pw in BRUTE_PASSWORDS:
        r = submit(pw)
        attempts += 1
        if r is None:
            continue
        if r.status_code == 429 or (LOCKOUT_HINT.search(r.text) and not base_lockout):
            throttled = True
            break
        if ((base_fail and not FAIL_HINT.search(r.text))
                or abs(len(r.text) - base_len) > max(80, base_len * 0.25)
                or _redirected_away(r, base)):
            cracked = pw
            break

    if cracked:
        return _result(
            "present",
            f"A password from a common list was accepted for '{username}': the account uses a weak, guessable password.",
            f"Accepted: {username}/{cracked} after {attempts} attempt(s).",
            severity="High",
            impact="An attacker can sign in as this account by guessing from a short list of common passwords.",
            fix="Enforce strong, unique passwords, lock the account after a few failed attempts, and require multi-factor authentication.",
        )
    if throttled:
        return _result(
            "not_present",
            f"The login started blocking or rate-limiting after {attempts} failed attempt(s), so it has some brute-force protection.",
            f"Throttling or lockout detected on attempt {attempts}.",
        )
    return _result(
        "present",
        f"The login accepted {attempts} wrong passwords in a row with no lockout or rate-limit. "
        "Nothing stops an attacker from guessing passwords at machine speed.",
        f"{attempts} failed attempts for '{username}', no throttling or lockout observed.",
        **GUIDANCE["brute_force"],
    )


# ---- field mapping on a form (pure observation) ----

def field_mapping(url, probe=None):
    probe = probe or {}
    fields = probe.get("fields") or []
    if not fields:
        return _result("inconclusive", "No fields were captured for this form.")
    method = (probe.get("method") or "get").upper()
    action = probe.get("action") or probe.get("page")

    inputs = [f for f in fields if not SUBMIT_HINT.search(f) and f.lower() != "page"]
    routers = [f for f in fields if f.lower() == "page"]
    buttons = [f for f in fields if SUBMIT_HINT.search(f)]

    lines = [f"Method: {method}"]
    if action:
        lines.append(f"Action: {action}")
    lines.append("Input fields worth testing: " + (", ".join(inputs) if inputs else "none"))
    if routers:
        lines.append("Routing field (kept in place, not injected): " + ", ".join(routers))
    if buttons:
        lines.append("Submit control: " + ", ".join(buttons))

    summary = (
        f"This form submits by {method} with {len(inputs)} input field(s) worth testing"
        + (f": {', '.join(inputs)}." if inputs else ".")
        + " The injection and XSS steps target these fields."
    )
    return _result("info", summary, "\n".join(lines))


# ---- cross-site scripting on a form's fields ----

def form_xss(url, probe=None):
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", "No action URL for this form.")
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []

    pa = urlparse(action)
    base = urlunparse(pa._replace(query=""))
    base_data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        base_data.setdefault(f, "1")

    # Test the real input fields, keeping the router (`page`) and submit button in place
    # so the form still submits the way the app expects.
    testable = [f for f in fields if not SUBMIT_HINT.search(f) and f.lower() != "page"]
    if not testable:
        testable = [f for f in fields if not SUBMIT_HINT.search(f)]
    if not testable:
        return _result("inconclusive", "This form has no input field to test (only buttons).")

    token = "prowl" + uuid.uuid4().hex[:6]
    payload = f'"><{token}>'
    unencoded, encoded, hit_data = [], [], None
    for name in testable:
        data = dict(base_data)
        data[name] = payload
        try:
            if method == "post":
                r = requests.post(base, data=data, timeout=15, headers={"User-Agent": UA})
            else:
                r = requests.get(base, params=data, timeout=15, headers={"User-Agent": UA})
        except requests.RequestException:
            continue
        if f"<{token}>" in r.text:
            unencoded.append(name)
            if hit_data is None:
                hit_data = data
        elif f"&lt;{token}&gt;" in r.text or token in r.text:
            encoded.append(name)

    if unencoded:
        if method == "post":
            repro = _repro(["curl", "-X", "POST", base, "--data", urlencode(hit_data)])
        else:
            repro = _repro(["curl", base + "?" + urlencode(hit_data)])
        return _result(
            "present",
            f"A script-like payload submitted in {', '.join(unencoded)} comes back in the page with its tags intact. "
            "That is a strong sign of cross-site scripting: the form's input is not escaped on output.",
            f"Payload {payload} was reflected unencoded for: {', '.join(unencoded)}.",
            reproduce=repro,
            explain=(f"Prowl submitted the form with {payload} in the {', '.join(unencoded)} field. "
                     "The `\"><...>` opens a new HTML tag; because it comes back as real tags, a browser would "
                     "run a script placed the same way."),
            **GUIDANCE["xss"],
        )
    if encoded:
        return _result(
            "not_present",
            "The payload was reflected but safely encoded, so the form escapes its output here. XSS is unlikely through these fields.",
            f"Marker {token} appeared only in encoded form.",
        )
    return _result(
        "not_present",
        "The payload was not reflected, so reflected XSS through this form's fields is unlikely here.",
        f"Payload {payload} did not appear in any response.",
    )


# ---- Prove it: extract real data through a confirmed SQL injection ----

PROVE_FLAGS = ["--current-db", "--current-user", "--banner", "--hostname", "--dbs"]


def _parse_prove(text):
    """Pull the harmless facts sqlmap extracted (names, not full table dumps)."""
    facts = {}
    for key, pat in (
        ("current_db", r"current database:\s*'([^']+)'"),
        ("current_user", r"current user:\s*'([^']+)'"),
        ("dbms", r"banner:\s*'([^']+)'"),
        ("hostname", r"hostname:\s*'([^']+)'"),
    ):
        m = re.search(pat, text, re.I)
        if m:
            facts[key] = m.group(1)
    if "dbms" not in facts:
        m = re.search(r"back-end DBMS:\s*(.+)", text, re.I)
        if m:
            facts["dbms"] = m.group(1).strip()
    idx = text.lower().find("available databases")
    if idx != -1:
        facts["databases"] = re.findall(r"\[\*\]\s*([^\s\[\]]+)", text[idx:idx + 2000])
    return facts


def sqli_prove(url, probe=None):
    if not which("sqlmap"):
        return _result("inconclusive", "sqlmap is not installed in this engine.")
    probe = probe or {}
    level = probe.get("_level", 2)
    base_flags = ["--batch", f"--level={level}", f"--risk={_risk(level)}",
                  "--technique=BEU", "--disable-coloring", "--flush-session",
                  "--timeout=10", "--retries=1"]

    # Form entry point: target its real input fields, keeping router and submit in place.
    action = probe.get("action") or probe.get("page")
    fields = probe.get("fields") or []
    target = []
    if action and str(action).startswith("http") and fields:
        pa = urlparse(action)
        data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
        for f in fields:
            data.setdefault(f, "1")
        base = urlunparse(pa._replace(query=""))
        testable = [f for f in fields if not SUBMIT_HINT.search(f) and f.lower() != "page"]
        if not testable:
            testable = [f for f in fields if not SUBMIT_HINT.search(f)]
        if not testable:
            return _result("inconclusive", "This form has no input field to prove against.")
        target += ["-p", ",".join(testable)]
        if (probe.get("method") or "get").lower() == "post":
            target += ["-u", base, "--data", urlencode(data)]
        else:
            target += ["-u", base + "?" + urlencode(data)]
    else:
        target += ["-u", url]

    cmd = ["sqlmap"] + base_flags + target + PROVE_FLAGS
    # A clean version the user can paste, without Prowl's internal noise flags.
    repro = _repro(["sqlmap"] + target + [f"--level={level}", f"--risk={_risk(level)}",
                   "--technique=BEU", "--batch"] + PROVE_FLAGS)

    code, out, err = _run(cmd, timeout=300)
    text = (out or "") + "\n" + (err or "")
    facts = _parse_prove(text)

    if facts.get("current_db") or facts.get("current_user") or facts.get("databases"):
        lines = []
        if facts.get("dbms"):
            lines.append(f"Database system: {facts['dbms']}")
        if facts.get("current_db"):
            lines.append(f"Current database: {facts['current_db']}")
        if facts.get("current_user"):
            lines.append(f"Database user: {facts['current_user']}")
        if facts.get("hostname"):
            lines.append(f"Host: {facts['hostname']}")
        if facts.get("databases"):
            lines.append(f"Databases ({len(facts['databases'])}): " + ", ".join(facts["databases"]))
        headline = " · ".join(p for p in [
            facts.get("current_db") and f"database '{facts['current_db']}'",
            facts.get("current_user") and f"user '{facts['current_user']}'",
            facts.get("databases") and f"{len(facts['databases'])} databases visible",
        ] if p)
        return _result(
            "present",
            "Proof pulled straight from your target through the injection: " + headline + ". "
            "This is real data read out of the database, not a guess, so the injection is genuinely exploitable.",
            "\n".join(lines) + "\n\n--- sqlmap ---\n" + _excerpt(text),
            reproduce=repro,
            explain=("This is the exact sqlmap command Prowl ran. The flags --current-db, --current-user and "
                     "--dbs ask the database, through the injection, for its own name, the user it runs as and "
                     "the list of databases. Swap in --dump to read a whole table."),
            **GUIDANCE["sqli"],
        )
    if re.search(r"do not(?: seem to)? (?:appear to )?be injectable|all tested.*not.*injectable|not injectable", text, re.I):
        return _result(
            "not_present",
            "Could not pull data: sqlmap did not confirm a SQL injection on this entry point, so there is nothing to prove here.",
            _excerpt(text),
        )
    return _result(
        "inconclusive",
        "sqlmap ran but could not extract data (the target may filter input, or the injection is blind and slow at this depth). "
        "Try a higher SQL test depth.",
        _excerpt(text),
    )


def _excerpt(text, limit=1400):
    lines = [l for l in text.splitlines() if l.strip()]
    keep = [l for l in lines if re.search(r"parameter|inject|vulnerable|payload|type:|title:|back-end|DBMS", l, re.I)]
    chosen = keep or lines[-20:]
    out = "\n".join(chosen)
    return out[:limit]


# ---- Nuclei replay: re-run one detection template on demand ----

_NUCLEI_SEV = {"critical": "Critical", "high": "High", "medium": "Medium",
               "low": "Low", "info": "Info"}


def nuclei_replay_runner(url, probe=None):
    if not which("nuclei"):
        return _result("inconclusive", "nuclei is not installed in this engine.")
    probe = probe or {}
    template_id = probe.get("template_id")
    target = probe.get("target") or url
    if not template_id:
        return _result("inconclusive", "This detection has no template id to replay.")

    matches = nuclei_replay(template_id, target)
    repro = _repro(["nuclei", "-id", template_id, "-u", target])
    explain = ("This re-runs the single nuclei template that flagged this finding, against the same "
               "target, so you can confirm the detection still matches right now.")

    if matches:
        m = matches[0]
        sev = _NUCLEI_SEV.get(m.get("severity", "info"), "Info")
        ev = [f"Template: {m['template_id']}", f"Matched at: {m['matched_at']}"]
        if m.get("matcher"):
            ev.append(f"Matcher: {m['matcher']}")
        if m.get("extracted"):
            ev.append("Extracted: " + ", ".join(str(x) for x in m["extracted"]))
        if m.get("reference"):
            ev.append("Reference: " + ", ".join(m["reference"][:3]))
        impact = m.get("description") or "This detection was reproduced against the target just now."
        fix = m.get("remediation") or (
            "Review the detection, apply the vendor's patch or fix, and restrict or harden the exposed service."
        )
        return _result(
            "present",
            f"Confirmed: nuclei matched '{m['template_id']}' again on {m['matched_at']} just now. "
            "The Phase 1 detection is reproducible, not stale.",
            "\n".join(ev),
            severity=sev,
            impact=impact,
            fix=fix,
            reproduce=repro,
            explain=explain,
        )
    return _result(
        "not_present",
        "nuclei did not match this template on the target just now. The earlier detection may be "
        "intermittent, already fixed, or the service was briefly unreachable.",
        f"Replayed {template_id} against {target} with no match.",
        reproduce=repro,
        explain=explain,
    )


# ---- dispatch ----

RUNNERS = {
    ("query_param", "reflection_check"): reflection_check,
    ("query_param", "xss_param"): xss_param,
    ("query_param", "sqli_param"): sqli_param,
    ("admin_endpoint", "exposure_check"): exposure_check,
    ("form", "sqli_fields"): form_sqli,
    ("login_form", "sqli_auth_bypass"): form_sqli,
    ("login_form", "default_credentials"): default_credentials,
    ("query_param", "idor_check"): idor_check,
    ("form", "xss_fields"): form_xss,
    ("form", "field_mapping"): field_mapping,
    ("login_form", "username_enumeration"): username_enumeration,
    ("login_form", "brute_force"): brute_force,
    ("query_param", "sqli_prove"): sqli_prove,
    ("form", "sqli_prove"): sqli_prove,
    ("login_form", "sqli_prove"): sqli_prove,
    ("nuclei", "nuclei_replay"): nuclei_replay_runner,
}


def runnable_now():
    """Which (finding_type, attack_id) steps can run given the installed tools."""
    caps = [
        ("query_param", "reflection_check"),  # pure Python, always available
        ("query_param", "xss_param"),
        ("admin_endpoint", "exposure_check"),
        ("login_form", "default_credentials"),
        ("query_param", "idor_check"),
        ("form", "xss_fields"),
        ("form", "field_mapping"),
        ("login_form", "username_enumeration"),
        ("login_form", "brute_force"),
    ]
    if which("sqlmap"):
        caps += [
            ("query_param", "sqli_param"),
            ("form", "sqli_fields"),
            ("login_form", "sqli_auth_bypass"),
            ("query_param", "sqli_prove"),
            ("form", "sqli_prove"),
            ("login_form", "sqli_prove"),
        ]
    if which("nuclei"):
        caps += [("nuclei", "nuclei_replay")]
    return caps


def run_test(finding_type, attack_id, url, probe=None, level=2):
    fn = RUNNERS.get((finding_type, attack_id))
    if not fn:
        return _result("unsupported", "This test is not wired yet.")
    opts = dict(probe or {})
    opts["_level"] = max(1, min(5, int(level or 2)))  # sqlmap level, clamped 1-5
    try:
        return fn(url, opts)
    except Exception as exc:  # a runner must never crash the request
        return _result("error", "The test could not run.", str(exc))
