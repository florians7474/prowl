# Prowl

**A guided, open source web security testing tool that makes pentesting approachable.**

Prowl puts a target in front of you, tells you what it found, and walks you through what to try next, one step at a time, from the quietest check to the loudest attack. It is the tool you reach for when you know Burp Suite is where the power is, but every one of its fifteen tabs makes you want to close the window.

---

## The problem Prowl solves

Professional web testing tools are powerful and intimidating in equal measure. Most people who try to learn web security hit the same wall: they open Burp Suite, see a dozen panels, and have no idea where to begin or what order to do things in. The knowledge of *what a pentester actually does, and why* lives in people's heads, not in the tool.

Prowl moves that knowledge into the tool itself. You give it a target, it shows you the doors worth trying, and for each one it lays out the steps a real tester would take, in the real order, explaining the reasoning as it goes. You are never staring at a blank page wondering what to do.

Prowl is not a course and it does not lecture. It is a working tool that happens to guide you while you use it.

---

## How it works

### 1. You give it a target

Everything starts from one input: a URL or an IP address of a web application. That is the single entry point, exactly like the tools Prowl is inspired by.

### 2. It analyzes

You click **Analyze**. Prowl visits the target the way an ordinary visitor would, maps the pages and entry points, and fingerprints the technology behind the site. It looks for:

- Forms and their fields (login forms, search fields, contact forms, uploads)
- Parameters in URLs
- Cookies and session tokens
- Admin panels and login endpoints
- The technology stack running the site (CMS, frameworks, servers)
- Any other input surface an attacker could reach

### 3. It shows you the doors, organized by category

The result of the analysis is a map, not a verdict. Prowl organizes everything it found under the **OWASP Top 10 (2025)** categories, the industry-standard taxonomy of web application risks. The interface unfolds in levels: ten top categories, and clicking one reveals the concrete things found on this target that belong to it.

An important distinction Prowl is honest about: analysis shows you the **doors worth trying**, not the doors already open. It does not claim "there is a vulnerability here." It says "I found a login form, so authentication weaknesses are worth testing here" and "there is a parameter in this URL, so injection is worth testing there." Confirming whether a door actually opens happens in the next step, by testing. This is exactly how a real pentester works: analysis gives you the map of targets, and testing is what validates them.

### 4. You test, and Prowl runs it for you

For each door, Prowl offers an ordered checklist of things to try. You pick one, click **Test**, and the tool performs the attack for you, sending the requests, trying the payloads, reading the responses.

Then it explains what happened. Not just "found" or "not found," but *"I tried this, here is how the site responded, so this weakness is present"* or *"it is not present, because the site protects itself in this way."* You learn something on every test, including the ones that fail.

---

## The two ideas that make Prowl different

### Ordered progression: quiet and basic first, loud and heavy last

Prowl never dumps twelve attacks on you at once. For every target it finds, it arranges the things to try as a progression, from the simplest and most basic to the most advanced. This mirrors how a real tester works: you start light and escalate, you exhaust the quiet options before you make noise.

A beginner follows the order without having to think, and learns correct methodology in the process. Someone with the basics skips straight to the heavier steps. The same tool serves both just through the ordering.

### Noise level: every action is labeled by how loud it is

A core concept in real testing is how detectable an action is. Prowl makes this visible on every single test, with a clear indicator shown **before** you click:

- 🟢 **Silent** — looks like normal traffic, raises no alarms (observation, reconnaissance)
- 🟡 **Moderate** — a few unusual requests, might be noticed (a handful of injection payloads)
- 🔴 **Noisy** — unmistakable, triggers alarms and logs (brute force, large automated runs)

You always decide what to do with full knowledge of the consequences. The analysis phase itself is near-silent (it behaves like a normal crawler); the noise comes almost entirely from the testing phase, and Prowl tells you which tests are loud so you choose deliberately.

---

## Technology detection drives the suggestions

Prowl recognizes what a site is built on and adapts what it proposes. If it detects that a blog runs on WordPress, it unlocks a whole family of WordPress-specific checks (known-vulnerable plugins, weak themes, the well-known admin login page). A site may have several distinct entry points of the same kind, for example a WordPress admin login *and* the main application's own admin login; Prowl lists each one separately and files it under the right category. Every technology has its own known weaknesses, and Prowl brings the relevant ones to the surface automatically.

---

## The map: OWASP Top 10 (2025)

Prowl uses the OWASP Top 10, 2025 edition, as its organizing framework. This is the reference list of the most critical web application security risks, built from data across millions of real applications. Covering it is what makes the tool complete and serious rather than a toy.

| # | Category | In plain terms |
|---|----------|----------------|
| A01 | Broken Access Control | Reaching things you should not be allowed to, e.g. changing an ID in a URL to see someone else's account |
| A02 | Security Misconfiguration | Default settings left in place, exposed admin pages, error messages that reveal too much |
| A03 | Software Supply Chain Failures | Third-party components and libraries that are outdated or compromised |
| A04 | Cryptographic Failures | Sensitive data poorly protected or stored in the clear |
| A05 | Injection | Slipping malicious input into a field to make the application misbehave (SQL injection and friends) |
| A06 | Insecure Design | The application is flawed by design; the logic itself is weak |
| A07 | Authentication Failures | Everything around login: weak passwords accepted, no attempt limits, badly managed sessions |
| A08 | Software or Data Integrity Failures | The app trusts data or updates without checking they have not been tampered with |
| A09 | Security Logging & Alerting Failures | The site cannot see it is being attacked and keeps no useful trace |
| A10 | Mishandling of Exceptional Conditions | When something unexpected happens, the app reacts badly and may leak information or become vulnerable |

Each category is a drawer. Every door Prowl finds on a target is filed into the right drawer, and inside each drawer the things to try are ordered from silent to noisy.

---

## Worked example: a login form

To make the model concrete, here is the progression Prowl would lay out for a single login form, in the exact order a tester would work through it:

1. **Reconnaissance** 🟢 — Before attacking, observe. Enter a fake login and watch how the site responds. Does it say "wrong password" or "unknown user"? If the two differ, the site is confirming which accounts exist. A finding for free, just by looking.
2. **Default credentials** 🟢 — Try the obvious, like `admin` / `admin`. It still works more often than it should. Always start with the simplest thing, because that is often where it breaks.
3. **SQL injection bypass** 🟡 — Slip a crafted string into the field to trick the database into letting you in without a valid password. The famous attack, and a heavy one.
4. **Brute force** 🔴 — If nothing simple worked, bring out the artillery: throw thousands of passwords at a known account automatically. Loud and slow, but effective if the site does not limit attempts. Testing this also tests whether the site locks out after repeated failures, and if it does not, that is a weakness in itself.
5. **Session attacks** 🔴 — Once logged in, the site hands you a token, a kind of entry bracelet. Examine whether it is predictable, stealable, or forgeable to impersonate another user. The most technical step, saved for last.

The logic behind the order is the thing Prowl is really teaching: least risky to most risky, least noisy to most noisy. A good tester exhausts the quiet options before making noise. Prowl hands that judgment to a beginner for free.

---

## How Prowl is built: the open source toolbox

Prowl does not reinvent the hard parts. In the spirit of assembling proven open source building blocks, it orchestrates mature, well-known tools behind a single simple interface, and adds the one thing none of them have: guidance. Each building block below maps to a phase of Prowl's workflow.

The autonomous image ships a core toolset preinstalled: **webanalyze, httpx, Katana, Nuclei, ffuf, subfinder, dnsx, sqlmap, feroxbuster, Arjun and nmap**, plus **Chromium** for Katana's JavaScript-rendering crawl, and **Metasploit** for the exploitation brick (see below). The heavier tools (OWASP ZAP, WPScan) are left out to keep the image lean and can be added when their specific coverage is wanted. Any tool that is present is used; anything absent falls back to the built-in baseline.

### Request replay and interception (equivalent to Burp's Repeater and Proxy)

- The **Repeater** is built in: it takes a request, lets the user edit any part of it by hand, resends it, and shows the raw response. No proxy is required.
- **[mitmproxy](https://github.com/mitmproxy/mitmproxy)** (planned) — a fully scriptable open source HTTP/HTTPS proxy, for true live interception: pausing and modifying requests as they happen, extending the Repeater into Burp's Proxy.

### Analysis and mapping (equivalent to Burp's Spider/crawler)

- **[Katana](https://github.com/projectdiscovery/katana)** — a fast, modern web crawler to map pages and entry points; also parses endpoints out of JavaScript and, as an option, renders the page in a headless Chromium to reach SPA (Vue/React/Angular) routes a plain crawl misses.
- **[httpx](https://github.com/projectdiscovery/httpx)** — probes targets, follows redirects, and gathers basic facts about what is live.

### Technology detection

- **[Wappalyzer](https://github.com/wappalyzer/wappalyzer)** (open source core) / **[WhatWeb](https://github.com/urbanadventurer/WhatWeb)** — fingerprint the stack behind a site (CMS, frameworks, servers) so Prowl can tailor its suggestions.

### Finding the doors (equivalent to Burp's Scanner, the part that is paid in Burp)

- **[Nuclei](https://github.com/projectdiscovery/nuclei)** — a template-based scanner with a huge community library of checks, each tagged with severity and category. This is what lets Prowl surface "doors worth trying" and map them cleanly onto the OWASP Top 10, for free, where Burp charges.
- **[OWASP ZAP](https://github.com/zaproxy/zaproxy)** (optional, not in the base image) — runnable as a headless daemon with a full API; an additional automated scanning backend.

### Guided attack modules (equivalent to Burp's Repeater and Intruder)

- **[sqlmap](https://github.com/sqlmapproject/sqlmap)** — the reference engine for detecting and exploiting SQL injection, driven behind a guided step.
- **[ffuf](https://github.com/ffuf/ffuf)** — fast fuzzer used for the "Intruder" style steps: directory and admin-panel discovery, and controlled brute force.
- **[feroxbuster](https://github.com/epi052/feroxbuster)** — recursive content and path discovery, offered in the "Analysis options" menu with a short built-in wordlist or a large multi-thousand-path list.
- **[Arjun](https://github.com/s0md3v/Arjun)** — hidden HTTP parameter discovery, one of the opt-in techniques in the "Analysis options" menu.

### Technology-specific modules

- **[WPScan](https://github.com/wpscanteam/wpscan)** (optional, not in the base image) — dedicated WordPress scanner (plugins, themes, users) that fires when WordPress is detected.

### Reconnaissance and DNS

- **[subfinder](https://github.com/projectdiscovery/subfinder)** — passive subdomain discovery; as an option, the hosts it finds are then briefly crawled and folded into the same map.
- **[dnsx](https://github.com/projectdiscovery/dnsx)** — DNS toolkit for resolving and probing.

### The interface and orchestration (the part that is uniquely Prowl)

- A **web interface** the user opens in a browser, with the unfolding categories, the noise indicators, and the step-by-step guidance.
- A **local engine** that runs quietly on the machine behind that interface, drives the tools above, and streams back plain-language explanations. The user launches it once; everything else happens in the browser.

> The orchestration layer and the guided, OWASP-organized, noise-aware experience are what Prowl adds on top. The security capability comes from the proven tools above; the approachability comes from Prowl.

---

## Status

Prowl ships as a self-contained container: the engine plus the open source tools it drives, deployable on any private Linux host (see [docs/DEPLOY.md](docs/DEPLOY.md)). The interface is fully bilingual, English and French, switchable at any time; the engine returns its verdicts in the chosen language.

**Phase 1 — analyze (working).** Enter a URL and get the full map: the ten OWASP categories, each unfolding into the entry points found on the target, each with its ordered attack checklist and noise level. Driven by real tools, technology fingerprinting with webanalyze (the Wappalyzer engine), crawling with Katana, and detection with Nuclei, all kept strictly within the target's own domain. A pure-Python baseline runs when a tool is absent, so Prowl works with nothing installed and grows stronger as tools come online.

**Phase 2 — test (working).** Each checklist step can run for real: click **Test** and Prowl performs that one attack against the specific entry point, then returns a plain-language verdict with its severity, what it lets an attacker do, how to fix it, the exact command to reproduce it by hand, and the raw tool log. Live steps include: the reflected-XSS precondition and a cross-site scripting payload probe (on URL parameters and on form fields), SQL injection via sqlmap (on parameters and forms), a **Prove it** step that extracts real data through a confirmed injection, an access-control (IDOR) check, a login-exposure check, default-credentials, username enumeration, password brute force, form field mapping, and a replay of any Nuclei detection on demand. The interface shows a live Test button only for steps the engine can actually run; the rest stay marked as planned.

**Repeater and Intruder.** Beyond the guided steps, Prowl offers the two manual tools a pentester reaches for. The **Repeater** takes any request Prowl already knows, lets the user edit it by hand, resends it and shows the raw response. The **Intruder** fires a wordlist (a built-in list of common paths, or the user's own) at a marked FUZZ position with ffuf, for hidden-path and parameter discovery, and reports the responses that stand out.

**Exploitation (Pounce).** The loudest, last step on a server-side service finding, guided in two clicks. First Prowl maps the finding to a Metasploit module, reading its own correlation index (`catalog/exploits.json`, keyed by CVE, by detected technology, and by the open service or port) before falling back to a live search. The service and port keys matter: when a version yields no usable CVE, the open service is still a real target, so an FTP, SMB, IRC or similar service maps straight to its known module. Then, on an explicit confirmation, Prowl launches the exploit for real over a local Metasploit RPC daemon, using a bind payload so nothing has to connect back to the engine. If it lands, the session stays alive and Prowl opens an **interactive terminal on the target right in the interface**, so you can type commands and see the output. Metasploit runs inside the image as `msfrpcd` on localhost; nothing ever fires on its own, since each step needs a deliberate click.

**Weak-credential testing.** The counterpart to the exploit step for authentication services (SSH, FTP, Telnet, MySQL, PostgreSQL, SMB, VNC) reached by weak or default credentials rather than a shell exploit. A loud, confirm-before-launch step runs the matching Metasploit login scanner with a small built-in list of common weak and default credentials; on success it reports the valid logins, and where the login opens a session (SSH, Telnet) it hands back the same interactive terminal. A service can carry both steps, so an FTP service offers the credential test and the vsftpd exploit side by side. Prowl only shows the step on services it can actually test, so an informational CVE finding on an auth service gains a real next action.

**Roadmap.** What is left, in order:

1. **Catalog breadth** — command injection, path traversal and LFI, SSTI, open redirect, permissive CORS, JWT weaknesses, and now blind SSRF and XXE (confirmed out-of-band, see below) ship on top of the SQLi, XSS, CSRF and access-control tests already there. What remains is narrower: insecure deserialization is too language-specific for a reliable generic test, and RFI and escalating a file upload into a web shell round out the list.
2. **Projects and a diff mode** — session history already ships (every analysis is saved on the server, reopenable from a sidebar, with an empty home by default). What remains is grouping targets under projects, since a real test spans several hosts, and a diff mode that compares two scans of the same target to show what changed between them.

**Out-of-band confirmation.** Blind SSRF and XXE never show in the response: the proof is that the target reaches back to a server the tester controls. Prowl is that server — a callback route on its own port, with no extra service, port or configuration. Each test plants a unique token and watches for the callback, and by default uses the address the operator reached Prowl by as the callback base, so a target on the same network confirms itself with nothing to set up. The one limit, stated plainly in the verdict: a target with no network path back to Prowl (an internet target while Prowl sits on a private LAN) cannot call back even when vulnerable, so Prowl reports "not confirmed" rather than a false clean.

For an internet target, the callback must be publicly reachable, so the interface takes an optional public callback address the operator controls. This is inbound traffic to a server you own, a different axis from the outbound anonymity of a scanning VPN: it cannot sit behind an outbound VPN, and the target (and anyone reading its logs) sees the address, so it is attributable to whoever owns it. The panel says so, and recommends a dedicated server taken anonymously rather than an address tied to the operator; it never exposes the operator's own address or scanning path, only the callback server. Left empty, Prowl stays on its own address and nothing leaves the network.

Already shipped, among others: the full exploitation chain, weak-credential testing on login and admin endpoints, session-cookie and session-token analysis, basic file-upload checks, authenticated testing, the authorization gate, live request capture, the known-vulnerability cross-reference, the deep page-discovery and server-surface (nmap) analysis, server-side session history with an empty home, an interactive first-run walkthrough, the enriched in-app session report (executive summary, analyzed surface, sessions obtained, discovery trail, PDF export), the command-injection, path-traversal/LFI, SSTI, open-redirect, CORS, JWT, SSRF and XXE tests, the out-of-band callback listener, and the **guidance brain** — the real differentiator: on top of the same map it prioritizes the doors (where to start, highest value first) and chains findings into attack scenarios, powered by a local, sovereign model the operator points at any OpenAI-compatible endpoint on their own hardware, so nothing about the target leaves their network.

---

## Running Prowl

Prowl is self-contained. On any private Linux host with Docker:

```bash
git clone https://github.com/florians7474/prowl.git
cd prowl
docker compose up -d --build
```

Then open `http://<host>:8787` from the same private network. Keep the host off the public internet. Full deployment notes, including routing outbound traffic through a VPN, are in [docs/DEPLOY.md](docs/DEPLOY.md).

---

## Responsible use

Prowl is a tool for **authorized security testing and education only**. Only ever point it at systems you own or have explicit, written permission to test. Testing systems without authorization is illegal in most jurisdictions and can cause real harm. The project exists to help people learn web security the right way; use it accordingly.

---

## License

Prowl's own code is released under the MIT License. It orchestrates third-party open source tools that carry their own licenses (some GPL); those tools are invoked as external programs and retain their respective terms. See individual projects for details.
