# Architecture

This document turns the project vision into a concrete build specification. It describes how Prowl is structured, which open source tool powers each phase, and how data flows from a target to a guided attack.

## Design principles (the guardrail)

Prowl keeps growing in power: server-side scanning, exploitation, API and LLM testing, a
guidance brain. The constant risk is becoming the intimidating tool it was built to replace.
These principles are the guardrail, to re-read before adding any new capability. The golden
rule above all of them: simplicity is a property of the surface, never a cap on the power.
The guided layer hides complexity, it never removes capability. Nothing is dumbed down or
amputated; the full power stays one step away.

- **One input, one map.** The user enters a URL and sees a map. The dozens of tools behind it
  are never exposed as tools.
- **One door at a time.** Progressive disclosure is the law: category or page, then finding,
  then an ordered checklist. No screen shows everything at once.
- **One mental model: noise.** Silent to loud is the only concept a beginner must grasp, and
  it covers the whole range from passive recon to active exploitation.
- **The guidance brain is what makes scale simple.** The more power is added, the more the
  brain matters: it turns a hundred findings into "start here," so capability never drowns
  the user.
- **Every feature fits the existing unfolding.** A new capability must slot into map → finding
  → checklist. The moment it demands its own panel, button or jargon, it breaks the model.
- **Beginner by default, expert on demand.** The guided mode leads; an expert mode unfolds the
  raw tools, the full requests and every option for anyone who wants them. The power is always
  reachable, just folded away by default.

## High-level shape

Prowl has two parts that run on the user's own machine:

- **Engine** — a local background process that does the real work: crawling, fingerprinting, intercepting, and running the guided attacks by driving the underlying open source tools. It exposes a local API (HTTP + WebSocket) and never needs to be exposed to the network.
- **Web interface** — a single-page app the user opens in a browser. It talks only to the local engine. This is where the unfolding OWASP categories, the noise indicators, and the step-by-step guidance live.

The user launches the engine once; everything else happens in the browser. This keeps the interface simple while the heavy, non-browser work (traffic interception, scanning, fuzzing) runs natively behind it.

```
Browser (web UI)  <-- HTTP/WebSocket -->  Local engine  -->  mitmproxy / nuclei / zap / sqlmap / ffuf / wpscan / ...
```

## The workflow, as a pipeline

Everything starts from one input: a target URL or IP. The pipeline has two clearly separated phases, because the distinction matters to the user.

### Phase 1 — Analyze (find the doors)

Near-silent. Behaves like an ordinary visitor plus a crawler. It never asserts "there is a vulnerability here"; it reports "this is worth testing here."

Steps:

1. **Probe & fingerprint** the target (is it live, what stack runs it).
2. **Crawl** to map pages, forms, parameters, cookies, upload points, admin endpoints, and APIs. How far the crawl reaches is set in the "Analysis options" menu (see roadmap item 8): quiet sources by default, with optional JavaScript rendering for SPA routes, subdomains, hidden-parameter and hidden-path discovery.
3. **Fingerprint technologies** in depth: web server, language, CMS and its exact version, plugins and themes, and third-party bricks (form tools such as Ninja Forms, external services such as Tally or JotForm).
4. **Cross-reference** detected software and versions against public known-vulnerability data to flag likely weak points.
5. **File every finding** under the right OWASP Top 10 (2025) category.

Output of Phase 1: a map. A list of findings, each attached to an OWASP category, each carrying the entry point it was found at. Several findings of the same kind are kept separate (e.g. a WordPress admin login and the main application's own admin login are two distinct targets under Authentication Failures).

### Phase 2 — Test (open the doors)

Noisy, to varying degrees. The user picks a finding and a specific attack from its ordered checklist, clicks Test, and the engine performs it for real, then explains the result in plain language: what was tried, how the target responded, and therefore whether the weakness is present or not and why.

## Core data model

```
Target
  url / ip
  detected_technologies[]        (name, version, confidence)

Finding                          (one "door" discovered in Phase 1)
  owasp_category                 (A01..A10, 2025)
  entry_point                    (the form / parameter / endpoint / cookie)
  title / description            (+ French variants; the UI picks by language)
  probe                          (structured input a Phase 2 runner needs: form fields, method, action)
  attacks[]                      (ordered checklist, basic -> advanced)

Attack                           (one step in a checklist)
  name
  noise_level                    (silent | moderate | noisy)
  explanation                    (what it does and why a pentester runs it)
  runner                         (which engine module / tool executes it)
  result                         (after testing: a verdict + plain-language reasoning)

Verdict                          (what a runner returns, in the chosen language)
  verdict                        (present | not_present | inconclusive | info | unsupported | error)
  summary                        (plain-language what happened)
  severity / impact / fix        (on a confirmed finding: how bad, what it allows, how to fix)
  reproduce / explain            (the exact command to run by hand, and what it does)
  evidence                       (the raw tool log, kept as the tool emitted it)
```

Two product rules are baked into this model:

- **Ordered progression.** Each finding's `attacks[]` is ordered from the simplest and quietest to the heaviest and loudest, mirroring how a real tester escalates. A beginner follows the order; someone with the basics jumps ahead.
- **Noise level on every attack.** Shown before the user commits. Phase 1 is near-silent; the noise lives almost entirely in Phase 2.

## Component map (which tool powers what)

| Phase / function | Burp equivalent | Open source brick |
|---|---|---|
| Edit and replay a request | Repeater | built in (direct HTTP) |
| Live interception, pause, modify | Proxy | built-in capture proxy (`engine/proxy.py`) |
| Crawl / map entry points | Spider | Katana (+ httpx for probing) |
| JavaScript-rendered crawl (SPA routes) | (manual) | Katana headless + Chromium (done) |
| Passive page discovery | (manual) | sitemap/robots + Wayback Machine CDX (done) |
| Technology fingerprinting | (manual) | Wappalyzer core / WhatWeb |
| Find the doors (automated checks) | Scanner (paid) | Nuclei (+ OWASP ZAP headless API) |
| SQL injection testing | Repeater/Intruder, manual | sqlmap |
| Hidden-parameter discovery | Intruder | Arjun (done) |
| Fuzzing, path & admin discovery, brute force | Intruder | feroxbuster (short + large lists, done), ffuf |
| WordPress-specific checks | (plugin) | WPScan |
| Recon / DNS / subdomains | (manual) | subfinder (done), dnsx |
| Server-side surface (ports, services) | (out of web scope) | nmap -sV/-sC (done) |
| Known-vuln cross-reference | (manual) | NVD CVE lookup by software version (done) |
| Guided UI + orchestration | — | the part unique to Prowl |

The security capability comes from these proven tools. Prowl's own value is the orchestration layer and the guided, OWASP-organized, noise-aware experience on top.

## Authenticated testing (done)

Many of the most interesting attacks live behind a login, so the engine carries a user session through both phases. A session cookie drives it: Phase 1 crawls and fingerprints authenticated (never following logout links, so the session survives the scan), and every Phase 2 runner sends the cookie, so the private part of an application is mapped and tested, not just the public shell.

The cookie reaches the engine two ways: pasted into the session panel, or taken in one click from a request seen in **live capture** — Prowl's own built-in intercepting proxy (`engine/proxy.py`), which records traffic and can pause, edit and resend it. Capturing the session removes the manual copy-paste entirely.

Two tests chain off the session. The **authorization gate** proves whether broken access control is a real cross-account flaw (your session reaches another user's record that an anonymous visitor cannot) or just exposed public data, and an **authorization sweep** runs that check across every id-bearing endpoint at once and surfaces only the leaks.

## Suggested repository layout

```
/engine        local background process, API, tool orchestration
  analyzer.py    Phase 1: crawl, fingerprint, map findings to OWASP
  tools.py       the external-tool layer (webanalyze, katana, nuclei, ffuf, ...)
  runners.py     Phase 2: one guided attack per step, returns a verdict
  repeater.py    the Repeater: send a hand-edited request, return the raw response
  main.py        FastAPI app and the API endpoints
/web           single-page web interface
  app.js         rendering and interaction
  i18n.js        English (canonical) and French localization
  index.html / styles.css
/catalog       the attack catalog: OWASP categories, per-target checklists, noise levels, explanations
  owasp.json / attacks.json / fingerprints.json
  exploits.json  correlation index: finding (CVE or technology) -> Metasploit module
  wordlists/     built-in wordlists for the Intruder
/docs          design and usage docs
```

The `catalog` is deliberately its own thing: it is the editable knowledge base that maps "what was detected" to "what to try, in what order, how loud, and why." Growing Prowl mostly means growing the catalog.

## Build order

The product is built from its own front door inward: first the full experience the
user sees, then the real capability wired in behind each door.

1. **v1 — the analysis shell (done).** Enter a URL, run Phase 1, and see the complete
   map: the ten OWASP categories, each unfolding into the findings detected on the
   target, each finding unfolding into its ordered attack checklist with noise levels.
   This gives the whole interface, driven by genuine findings, from day one.
2. **v2 — real tools, autonomous (done).** Prowl ships as a self-contained container
   with the real open source tools preinstalled, driven through a single tool-executor
   layer (`engine/tools.py`). Each tool is detected at runtime; when one is absent the
   engine falls back to its Python baseline. Wired behind Phase 1: `webanalyze` (the
   Wappalyzer engine) for fingerprinting, Katana for crawling, and Nuclei for
   detection, all kept strictly within the target's own domain. The
   known-vulnerability cross-reference by detected version is wired in too: every
   disclosed software/version (and the WordPress core version) is checked live against
   the NVD CVE database and the real CVEs are listed on the finding.
3. **v3 — guided testing (done).** Phase 2: each checklist step can run for real. A
   runner layer (`engine/runners.py`) performs one attack against a finding's entry
   point and returns a plain-language verdict (present / not_present / inconclusive /
   info), surfaced inline under the step. Runners wired: the reflected-XSS precondition
   and a cross-site scripting payload probe (on URL parameters and on form fields), SQL
   injection via sqlmap (on parameters and forms), a **Prove it** step that extracts
   real data through a confirmed injection, an access-control (IDOR) check, a
   login-exposure check, default-credentials, username enumeration, password brute
   force, form field mapping, and a replay of any Nuclei detection. The UI asks the
   engine which steps are runnable (`/api/capabilities`) and shows a live Test button
   only for those; the rest stay `planned`. A confirmed verdict carries plain-language
   guidance (severity, impact, fix), a copy-pasteable command to reproduce it by hand,
   and a collapsible raw tool log. Runners added since: a **CSRF** test (token presence,
   server-side enforcement, cross-site replay, state-changing GET forms), a **session
   cookie** analysis (flags, token length and predictability), the **WordPress** checks
   (user and plugin/theme enum, version CVE lookup, login brute force), the **file upload**
   checks (dangerous-type upload and web-shell execution), the **CVE cross-reference** by
   detected version, and an **authorization gate** that confirms broken access control
   under a captured session.
4. **v4 — manual tools (done).** Two tools sit beside the guided steps. The **Repeater**
   (`engine/repeater.py`, `POST /api/repeat`) takes a hand-edited request and returns the
   raw response. The **Intruder** (`ffuf_fuzz` in `engine/tools.py`, `POST /api/intrude`)
   fires a wordlist (built-in `catalog/wordlists/common.txt` or the user's own) at a FUZZ
   position and returns the responses that stand out.
5. **v5 — bilingual interface (done).** The whole UI, the OWASP catalog, the checklists
   and the engine's verdicts switch between English and French. English stays canonical;
   the French overlay lives in `web/i18n.js`, findings carry a French title/description,
   and `/api/test` takes a `lang` so runners answer in the chosen language.
6. **v6 — the exploitation brick (Pounce) (done).** The loudest, last step a checklist can
   offer: take a service finding and exploit it through Metasploit, guided in two explicit,
   escalating clicks:
   - *Resolve.* The first click maps the finding to a module, reading the correlation index
     first (instant, offline) and falling back to a live Metasploit search. Real exploit
     modules are ranked ahead of auxiliary ones, the top match is shown, and the user is asked
     to confirm the launch.
   - *Launch.* On the loudest confirmation Prowl runs the exploit for real over the local
     Metasploit RPC. It picks a **bind** payload where the module supports one, so the target
     does not have to connect back to Prowl (the engine sits behind the container's NAT, so a
     reverse shell would never return); it opens a session, runs one proof command to confirm
     code execution, and keeps the session alive.
   Metasploit runs inside the container as `msfrpcd` bound to localhost, started by the
   entrypoint, and the engine is a local msgpack-RPC client (`engine/msfrpc.py`). Because the
   session persists in msfrpcd between requests, a successful exploit opens an **interactive
   terminal** in the interface (`/api/session` runs a command in the session and returns its
   output), so the user sees exactly what the access gives them, rather than a one-shot `check`.
   Metasploit itself is built from source (Ruby + bundler) so it installs on the Debian base
   without the Rapid7 apt repo, which does not resolve on trixie. Nothing fires on its own: the
   two explicit confirmations are the safety, and the launch step always carries the loudest
   noise indicator. The exploit step is offered only when the correlation index knows a module
   that actually opens a shell on the service (decided at analysis time by `has_shell_exploit`),
   so Prowl never proposes Metasploit on a service it cannot exploit. A service with known CVEs
   but no shell-opening module (for example OpenSSH, Apache httpd or MySQL on this target, whose
   only matches are scanners or denial-of-service modules) is filed as an informational finding
   with the CVEs to review and no exploit step at all. The old nuclei **Confirm** step was
   dropped too, because it almost always read as inconclusive on a service and only looked like
   a failure, leaving a single, honest step. The **correlation index**
   (`catalog/exploits.json`, versioned) maps a finding to its module keyed by CVE (a
   comprehensive offline map), by detected technology, and by the open service or port. The
   service/port key is what catches a target whose version yields no usable CVE: an nmap-found
   service that maps to a known exploit module (vsftpd, Samba, UnrealIRCd, distcc, …) gets the
   A06 exploit step even when NVD returned nothing: the open service is a real target on its
   own, not only a version in a list. On launch, a unix or multi command exploit forces a unix
   bind command shell (`cmd/unix/bind_netcat`) rather than the module's reverse default, which
   is what makes the chain land on every such service from behind the NAT.
7. **More tools (idea).** Widen the toolbox within Prowl's web scope: **Nikto** for server
   misconfiguration scanning (Phase 1), **amass** alongside subfinder for deeper subdomain
   recon, and **Hydra** for credential brute force on login forms (a loud Phase 2 step).
8. **Deep page discovery (implemented).** Phase 1 widens the page surface through a set of
   techniques exposed in the "Analysis options" menu, each a checkbox ordered from quietest
   to loudest, with the quiet ones on by default. Every URL found, whatever the source, lands
   in the same pool, so the quiet sources fill the map before any noise is made, and the
   heavier techniques run only after the background tools finish so they never compete for a
   small host's resources.
   - *Passive (silent, default):* **robots.txt**, **sitemap.xml** and historically known URLs
     from the **Wayback Machine** CDX API — without touching the target.
   - *JavaScript endpoints (silent, default):* **katana -jc** parses routes hard-coded in the
     site's scripts, which a plain crawl misses.
   - *JavaScript rendering (moderate):* a headless **katana + chromium** crawl that renders
     the page, so client-side routes in SPA frameworks (Vue, React, Angular) are discovered.
     It is isolated in its own process group, its output is streamed so partial results
     survive, and the whole group is killed when it finishes or times out — so a browser can
     never linger and starve the host, the failure mode that forced an earlier attempt to be
     pulled. On a constrained host it may time out and add little, but it never destabilises.
   - *Subdomains (moderate):* **subfinder** passive discovery, then a shallow crawl of a few
     of the hosts it finds (api., admin.…), merged into the same map.
   - *Hidden parameters (noisy):* **Arjun** probes quiet pages for parameters they accept but
     don't show, appended as synthetic URLs so the normal pipeline turns them into entry points.
   - *Hidden paths (noisy):* **feroxbuster** recursive directory brute force (ffuf does not
     recurse on its own), with a short built-in wordlist or, as a separate option, a large
     multi-thousand-path list. Capped threads and a hard time limit keep both bounded.
9. **Sitemap view (done).** A second lens on the Phase 1 findings, complementary to the
   OWASP view: an org-chart / tree of the whole site, rebuilt from the discovered URLs.
   Clicking a page unfolds everything testable on it (its forms, parameters and OWASP doors,
   with the same checklists and noise levels). Facet buttons above the tree highlight in
   place rather than filter: the whole tree stays visible and clicking "Form" lights up
   every page that carries a form, and likewise for parameters, admin pages and uploads, so
   the matching pages stand out without losing the context of the full site. Mostly a
   front-end view over data Phase 1 already collects.
10. **Server-side surface with nmap (implemented).** Widens the analysis beyond the web
   layer, the way no Burp-style tool does today: an opt-in "Server services (nmap)" option
   runs nmap against the single target host (never a subnet), with an intensity selector
   from fast (common ports, version detection) through standard (+ default recon scripts) to
   full (all 65,535 ports). It is bounded by an nmap host-timeout and single-host only, and
   enabling it raises the analysis noise level, since port scanning is active and visible.
   The results get their own **Server** view — a peer of the OWASP and site-map views —
   grouped for legibility: web services on other ports (each with an "Analyze" button that
   runs Phase 1 on that host:port, turning the service into a new web target), other exposed
   services (databases, SSH, FTP… each with a plain-language note on the risk), and the full
   port/service/version list. Sensitive exposed services are filed under A05, and every
   identified version is automatically cross-referenced against NVD, with matching CVEs filed
   under A06 (the same place as the web components) and surfaced as a CVE count on the service
   in the Server view. Follow-up: feed those CVEs to the Pounce brick exactly like the web
   CVEs from Nuclei, so a vulnerable service maps straight to its Metasploit module as the
   loudest, confirm-before-launch step.
11. **Session report (done).** The "Export report" button opens a self-contained report
   inside the app (an isolated iframe, with a clear way back to Prowl); a Print button saves
   it to PDF from the browser. It holds:
   - *Executive summary:* stat tiles (doors, pages, server services, sessions obtained), the
     known-CVE total with services counted by worst severity, and the test outcomes.
   - *Findings:* each weakness with its OWASP category, the page or service it sits on, its
     description, and the verdict of any test run this session (impact and fix included);
     doors not yet tested are shown too, so the report says what was checked, not only what
     failed.
   - *Exploitation and credential sessions obtained,* kept in their own section.
   - *Analyzed surface:* the nmap server services with their CVE counts, and the site map as a
     per-host breakdown plus a filtered, capped list of meaningful pages (static assets and
     crawl noise excluded).
   - *Discovery trail:* the tools used, the analysis noise, and the pages fetched.
   Bilingual English and French like the rest of the tool. Still open: pulling the exact
   reproduce-by-hand command and the raw tool log into each finding as evidence.
12. **Guidance brain (done).** The feature that turns Prowl from a well-assembled toolbox
   into a tool that truly guides, and the clearest differentiator. Two outputs on top of the
   same map:
   - *Prioritization:* instead of only listing the doors, rank them. Given the current map,
     tell the operator where to start and which door is most promising, highest value first.
   - *Attack chaining (scenarios):* link findings into a path, for example an upload plus a
     local file inclusion leading to remote code execution. This is what separates a tester
     from a scanner, and no tool guides it today.
   Both are powered by a local model, kept sovereign with no external API. The model is
   pluggable: the operator points the engine at any local, OpenAI-compatible endpoint, so it
   runs entirely on their own lab hardware (for example a local Qwen). The endpoint URL, model
   name and optional key are entered once in the interface and stored in the browser, then sent
   with each request; the engine builds a compact digest of the findings (entry points, the
   tests available on each, services with known CVEs), never the raw pages, and asks for two
   Markdown sections — where to start, and attack scenarios — grounded only in the map. Exposed
   as `POST /api/guidance` and a "Where to start?" button on the results summary.
13. **Visual proof (idea).** Capture a headless screenshot of the page or finding plus the
   HAR of the exchange, and fold them into the session report. Seeing the proof, not just
   reading a verdict, makes the report far stronger for a beginner and for a client.
14. **Authenticated multi-account testing (idea).** Carry two supplied accounts through the
   session to test access control directly: horizontal escalation (reaching another user's
   data) and vertical escalation (reaching an admin function). This is OWASP's top category
   and the hardest to automate, so guided support here is high value.
15. **Guided first run (done).** An interactive two-part walkthrough onboards a newcomer in
   plain language. Before any analysis it spotlights the target field and the Analyse button
   on the empty home; once results appear it starts on its own and spotlights the real OWASP
   map, the noise legend and the findings, teaching how to read the map and run a test. Each
   part opens on the first visit and is reopenable from a Guide button that replays whichever
   part fits the current screen.
16. **Session persistence (done).** Every completed analysis is saved on the server (one JSON
   per analysis under a persistent data volume) and listed in a left-hand history drawer;
   clicking one reopens its full session instead of starting over, and the home starts empty.
   This is the data backbone the report and any later diff mode rely on. What remains around
   it: grouping sessions into projects (item 17) and a diff mode between two scans of one
   target.
17. **Projects (idea).** Group several targets under one project, since a real test usually
   spans more than one host or subdomain. The map and the report then cover the whole project
   scope, not a single URL, and the sidebar organizes sessions by project.
18. **Catalog breadth (idea).** Fill the attack catalog out to the full web vulnerability
   landscape that training platforms like TryHackMe and HackTheBox teach. These all fit the
   ten OWASP categories already shown, so this fills the shelves rather than reshaping the
   structure, and each attack keeps its ordered noise level. Techniques to add:
   - **Command injection** (OS command injection) (done).
   - **File upload to web shell** (malicious upload leading to code execution).
   - **Local file inclusion / path traversal** (done) (and remote file inclusion).
   - **Server-Side Request Forgery (SSRF)** (done, confirmed out-of-band).
   - **Server-Side Template Injection (SSTI)** (done).
   - **XML External Entity (XXE)** (done, confirmed out-of-band).
   - **Insecure deserialization**.
   - **Session and JWT attacks** (token tampering, weak or none algorithms, fixation).
   - **Cross-Site Request Forgery (CSRF)** (done).
   - **Open redirect** and **CORS misconfiguration**.
   - **Race conditions**.
   - **HTTP request smuggling**.
   - **Subdomain takeover** (extends the amass/subfinder recon).

   *Out-of-band confirmation (done).* Blind SSRF and XXE never appear in the response, so Prowl
   confirms them out-of-band: a callback route (`/oob/{token}`) on the engine's own port acts
   as the collaborator server, with no extra service, port or configuration. Each test mints a
   token, plants a callback URL whose path encodes the injection point, and polls for the hit;
   the callback base defaults to the address the operator reached Prowl by, so a target on the
   same network confirms itself. A missing callback is reported as "not confirmed", never a
   false clean, since a target with no route back to Prowl cannot call back even when
   vulnerable. Tokens are capped and expire, and only tokens Prowl minted are recorded, so the
   sink is inert for anyone who stumbles onto it. For an internet target the interface takes an
   optional public callback address the operator controls: this is inbound traffic to a server
   they own, so it cannot sit behind an outbound VPN, and the target sees the address — the
   panel states this and recommends a dedicated, anonymously taken server, never the operator's
   own. It is sent per test as an override; empty, Prowl stays on its own address.
19. **API and GraphQL testing (idea).** Go beyond page-based testing to the APIs behind
   modern apps. Detect and map REST and GraphQL endpoints (GraphQL introspection when it is
   open), then run the guided checks that fit them: broken object-level authorization,
   excessive data exposure, injection through API parameters, and auth weaknesses. This needs
   engine work, not just a catalog entry, and it is the modern surface Burp pushes hardest.
20. **AI feature testing, LLM (idea).** More and more web apps embed an LLM (a chatbot, an
   AI search, an assistant), a surface no web-testing tool guides today. Phase 1 detects that
   the target exposes an LLM-backed feature; Phase 2 then offers guided attacks, ordered by
   noise like everything else, under an OWASP LLM Top 10 category. Black-box testable attacks,
   the ones that make sense against a deployed app:
   - **Prompt injection**, direct and indirect (the top LLM risk).
   - **System prompt leakage** (extracting the hidden instructions).
   - **Jailbreaking** (bypassing the model's safety and policy).
   - **Sensitive information disclosure** through the chatbot.
   - **Insecure output handling**: the model's output flowing into XSS, SQL injection or a
     command, which reuses the existing runners directly.
   - **Excessive agency**: abusing any tools or APIs the model can call.
   Out of scope here because they are not black-box testable against a deployed app: training
   data poisoning, model supply chain, and vector/RAG risks, which belong to build time.
21. **Controlled egress and anonymity (idea).** Give the whole engine a single outbound path
   so a tester works from a controlled external vantage without leaking their real identity on
   an authorized engagement. This is about anonymity (hiding who sends the traffic), not
   invisibility: a scan is noisy by nature, so it hides the who, never the that, and the noise
   indicator stays the honest model. Planned shape:
   - **One configurable egress proxy** (HTTP or SOCKS, Tor-capable) that every tool honors, so
     katana, nuclei, ffuf, sqlmap and nmap all leave through the same chosen exit instead of
     each going out on its own.
   - **Exit-IP indicator** showing the address the target currently sees, in the spirit of a
     privacy indicator.
   - **Kill switch** that blocks traffic if the proxy drops, so the real IP never leaks.
   - **IP rotation** across a pool to spread requests over several exits.
   Network-level anonymity can also stay at the infrastructure layer (running Prowl on a host
   whose default route is a VPN gateway), as the deployment doc already describes; this feature
   centralizes it inside the tool. Scope: for authorized testing from a controlled vantage, not
   for striking a target without a trace.
22. **Weak-credential testing (done).** The counterpart to Pounce for authentication services
   reached by weak or default credentials rather than a shell exploit. An authentication service
   (SSH, FTP, Telnet, MySQL, PostgreSQL, SMB, VNC) carries a loud, confirm-before-launch **Test
   credentials** step that runs the matching Metasploit `*_login` scanner over RPC with a small
   built-in list of common weak and default credentials. Results come back through a Metasploit
   console (`console.create`/`write`/`read`), parsed for the valid logins; where the login opens
   a session (SSH, Telnet) that session is handed back as the same interactive terminal as the
   exploit step. The step is decided at analysis time by `has_login_scanner`, so it appears only
   on services Prowl can actually test, and a service can carry both steps (an FTP service gets
   the credential test and the vsftpd exploit). This gives the informational CVE findings a real
   next action; the login module map and the credential list live in `tools.py` and `msfrpc.py`.
23. **Done since this list was written.** The authorization gate, live interception (via the
   built-in capture proxy), the known-vulnerability cross-reference by detected version, the
   CSRF test, the WordPress and file-upload checks, the session-cookie analysis, default-credential
   and brute-force tests driven from exposed admin and login endpoints, session-token analysis on
   login forms, taking the authenticated session in one click from a captured request, and the full **Pounce
   exploitation chain**: Metasploit bundled in the image and driven over a local `msfrpcd` RPC;
   correlation of a finding to its module by CVE, by technology and by open service or port; a
   forced unix bind payload so the exploit lands from behind the container NAT; an interactive
   root terminal in the interface on a landed session; and gating so the exploit step is offered
   only where a shell-opening module actually exists, with services that have none filed as
   informational CVE findings.

### Implementation notes

- **Engine:** Python + FastAPI. Baseline analysis uses the standard library plus
  `requests`, so it runs with no external security tools installed; those tools are
  additive enhancers behind the same output shape.
- **Web:** a dependency-free HTML/CSS/JS interface served directly by the engine, so
  the whole app runs from a single command with no build step. A richer SPA toolchain
  can replace it later without changing the engine's API. The interface files are served
  with a no-cache header so an update is never masked by a stale browser copy.
- **API:** `POST /api/analyze` (Phase 1), `GET /api/catalog` and `GET /api/capabilities`
  (what the UI can render and run), `POST /api/test` (one guided step, takes `lang`),
  `POST /api/repeat` (Repeater), `POST /api/intrude` (Intruder) and `POST /api/session`
  (run a command in a live Metasploit session, for the interactive terminal).
- **Localization:** English is canonical in the HTML, `app.js` and the catalog; the
  French overlay lives in `web/i18n.js`, and the engine returns verdicts in the language
  `/api/test` is given.
- **Catalog:** `catalog/owasp.json` (the ten categories) and `catalog/attacks.json`
  (per-finding-type ordered checklists with noise levels). Growing Prowl mostly means
  growing these.
