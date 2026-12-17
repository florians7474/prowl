# Architecture

This document turns the project vision into a concrete build specification. It describes how Prowl is structured, which open source tool powers each phase, and how data flows from a target to a guided attack.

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
2. **Crawl** to map pages, forms, parameters, cookies, upload points, admin endpoints, and APIs.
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
  description                    (plain-language "why this is worth testing")
  attacks[]                      (ordered checklist, basic -> advanced)

Attack                           (one step in a checklist)
  name
  noise_level                    (silent | moderate | noisy)
  explanation                    (what it does and why a pentester runs it)
  runner                         (which engine module / tool executes it)
  result                         (after testing: present | not_present | inconclusive, + plain-language reasoning)
```

Two product rules are baked into this model:

- **Ordered progression.** Each finding's `attacks[]` is ordered from the simplest and quietest to the heaviest and loudest, mirroring how a real tester escalates. A beginner follows the order; someone with the basics jumps ahead.
- **Noise level on every attack.** Shown before the user commits. Phase 1 is near-silent; the noise lives almost entirely in Phase 2.

## Component map (which tool powers what)

| Phase / function | Burp equivalent | Open source brick |
|---|---|---|
| Interception, pause, modify, replay | Proxy + Repeater | mitmproxy |
| Crawl / map entry points | Spider | Katana (+ httpx for probing) |
| Technology fingerprinting | (manual) | Wappalyzer core / WhatWeb |
| Find the doors (automated checks) | Scanner (paid) | Nuclei (+ OWASP ZAP headless API) |
| SQL injection testing | Repeater/Intruder, manual | sqlmap |
| Fuzzing, path & admin discovery, brute force | Intruder | ffuf (+ feroxbuster) |
| WordPress-specific checks | (plugin) | WPScan |
| Recon / DNS | (manual) | subfinder, dnsx |
| Known-vuln cross-reference | (manual) | public CVE / advisory data by software version |
| Guided UI + orchestration | — | the part unique to Prowl |

The security capability comes from these proven tools. Prowl's own value is the orchestration layer and the guided, OWASP-organized, noise-aware experience on top.

## Authenticated testing

Many of the most interesting attacks live behind a login. The engine must be able to authenticate as a user-supplied account and carry that session through Phase 1 and Phase 2, so the private part of an application can be mapped and tested, not just the public shell. Session handling runs through the mitmproxy layer so authenticated requests flow through the same intercept/replay machinery as everything else.

## Suggested repository layout

```
/engine        local background process, API, tool orchestration
/web           single-page web interface
/catalog       the attack catalog: OWASP categories, per-target checklists, noise levels, explanations
/docs          design and usage docs
```

The `catalog` is deliberately its own thing: it is the editable knowledge base that maps "what was detected" to "what to try, in what order, how loud, and why." Growing Prowl mostly means growing the catalog.

## Build order

The product is built from its own front door inward: first the full experience the
user sees, then the real capability wired in behind each door.

1. **v1 — the analysis shell (current).** Enter a URL, run Phase 1, and see the
   complete map: the ten OWASP categories, each unfolding into the findings detected
   on the target, each finding unfolding into its ordered attack checklist with noise
   levels. The analysis is real (baseline detection in pure Python); the guided test
   runners are stubbed (`status: planned`). This gives the whole interface, driven by
   genuine findings, from day one.
2. **v2 — real tools, autonomous (in progress).** Prowl ships as a self-contained
   container with the real open source tools preinstalled, driven by the engine
   through a single tool-executor layer (`engine/tools.py`). Each tool is detected at
   runtime; when one is absent the engine falls back to its Python baseline, so Prowl
   works with nothing installed and gets stronger as tools come online. First tool
   wired: `webanalyze` (the Wappalyzer engine) for technology fingerprinting. Next:
   Katana and Nuclei behind Phase 1, plus the known-vulnerability cross-reference by
   detected version.
3. **v3 — guided testing (in progress).** Phase 2: each checklist step can run for
   real. A tool-executor layer (`engine/runners.py`) performs one attack against a
   finding's entry point and returns a plain-language verdict (present / not_present /
   inconclusive), surfaced inline under the step. First runners wired: a reflected-XSS
   precondition check (pure Python, silent) and SQL injection via sqlmap. The UI asks
   the engine which steps are runnable (`/api/capabilities`) and shows a live Test
   button only for those; the rest stay `planned`. Next: more runners (XSS payload,
   IDOR, default-credential checks) and the mitmproxy intercept-and-modify core for
   manual request tampering.
4. **Later.** Authenticated testing across the board, broader catalog coverage of all
   ten OWASP categories, session history, scope/authorization gating, and reporting.

### v1 implementation notes

- **Engine:** Python + FastAPI. Baseline analysis uses the standard library plus
  `requests`, so it runs with no external security tools installed; those tools are
  additive enhancers behind the same output shape.
- **Web:** a dependency-free HTML/CSS/JS interface served directly by the engine, so
  the whole app runs from a single command with no build step. A richer SPA toolchain
  can replace it later without changing the engine's API.
- **Catalog:** `catalog/owasp.json` (the ten categories) and `catalog/attacks.json`
  (per-finding-type ordered checklists with noise levels). Growing Prowl mostly means
  growing these.
