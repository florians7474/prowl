# Development

Prowl has two phases. **Phase 1 (analyze)** takes a URL and returns the full map of
findings organized by the OWASP Top 10, each with its ordered attack checklist and
noise level. **Phase 2 (test)** runs individual attack steps for real against a
specific entry point and returns a plain-language verdict. Both phases are working.
Beyond the guided steps, a **Repeater** (edit and resend a request) and an **Intruder**
(fire a wordlist at a FUZZ position) cover the manual side, and a **live capture** proxy
records traffic and can pause, edit and resend it. Testing can run **authenticated**: a
session cookie (pasted, or taken in one click from a captured request) is carried through
both phases. The interface is bilingual (English and French).

The engine drives real open source tools when they are installed and falls back to a
pure-Python baseline when they are not, so it runs with nothing installed and grows
stronger as tools come online.

## Run

The simplest way is the autonomous container (ships the tools preinstalled):

```bash
docker compose up -d --build   # then open http://<host>:8787
```

To run the engine directly for development:

```bash
cd engine
python -m pip install -r requirements.txt
python main.py                 # http://127.0.0.1:8787
```

Any external tool found on `PATH` is used automatically; the rest fall back to the
baseline. Set `PROWL_HOST` / `PROWL_PORT` to change the bind address (the image sets
`PROWL_HOST=0.0.0.0`).

Deployment, networking and VPN egress are covered in [DEPLOY.md](DEPLOY.md).

## Fast iteration (dev mode)

For iterating on the engine or interface, dev mode runs the live code from the checkout
with auto-reload, so a change needs no image rebuild:

```bash
./dev.sh --build        # one-time: build once, then run with the code mounted
# after that, to pick up new code:
git pull                # engine changes reload automatically (uvicorn --reload)
                        # web/catalog changes just need a browser refresh
```

`dev.sh` layers `docker-compose.dev.yml` over the base compose file: it bind-mounts the
engine source, `web/` and `catalog/`, and sets `PROWL_DEV=1`, which makes the engine
reload on source changes. Return to the normal image with `docker compose up -d`. The
nuclei templates and webanalyze fingerprints are cached before the source is copied, so a
code-only rebuild no longer re-downloads them; bump `TOOLDATA_REFRESH` in the `Dockerfile`
(or build `--no-cache`) to refresh them.

## Layout

```
engine/
  main.py         FastAPI app: serves the interface and the API
  analyzer.py     Phase 1 analysis and OWASP mapping
  fingerprint.py  signature-based technology detection (baseline)
  tools.py        the external-tool layer (webanalyze, katana, nuclei, ffuf, ...)
  runners.py      Phase 2 guided test runners
  repeater.py     the Repeater (send a hand-edited request, return the raw response)
web/              the interface served by the engine (no build step)
  app.js          rendering and interaction
  i18n.js         English (canonical) and French localization
  index.html, styles.css
catalog/
  owasp.json        the ten OWASP categories
  attacks.json      per-finding-type attack checklists (noise + explanation)
  fingerprints.json technology signatures
  wordlists/        built-in wordlists (Intruder, and feroxbuster: common.txt + extended.txt)
docs/             these documents
Dockerfile, docker-compose.yml   the autonomous image
```

## The API

- `POST /api/analyze` `{url, discovery}` — run Phase 1, return the findings map. `discovery` is an optional object of booleans selecting the page-discovery techniques (`passive`, `jsparse`, `headless`, `subdomains`, `params`, `bruteforce`, `bruteforce_ext`); omitted, it defaults to the quiet pair (`passive` + `jsparse`).
- `GET  /api/catalog` — the ten OWASP categories (so the UI renders them up front).
- `GET  /api/tools` — which external tools are installed.
- `GET  /api/capabilities` — which `(finding_type, attack_id)` steps can run now.
- `POST /api/test` `{finding_type, attack_id, url, probe, level, lang}` — run one guided step.
- `POST /api/repeat` `{method, url, headers, body}` — the Repeater: send one request, return the raw response.
- `POST /api/intrude` `{url, words}` — the Intruder: fire a wordlist at the `FUZZ` position in `url`.
- `GET  /api/intruder-available` — whether `ffuf` is installed (gates the Intruder button).
- `POST /api/analyze` and `POST /api/test` also take an optional `auth` `{cookie}` so Phase 1 and Phase 2 run authenticated.
- `GET /api/capture/status|flows`, `GET /api/capture/flow/{id}`, `POST /api/capture/start|stop|intercept|resolve|clear` — the live capture proxy.

## Extending

**A new kind of finding:** add its checklist to `catalog/attacks.json` keyed by a
finding type (ordered quiet to loud), then emit that finding type from `analyzer.py`
(give it a French `title_fr`/`description_fr` too). The UI renders whatever the engine
returns, no interface change needed.

**A new live test (Phase 2):** add a runner function in `runners.py` that takes
`(url, probe)` and returns a verdict dict via `_result(...)`: `verdict`, `summary`,
`evidence`, and on a confirmed finding `severity`, `impact`, `fix`, `reproduce` and
`explain` (the shared `GUIDANCE` kinds cover impact/fix). Register it in `RUNNERS`
under its `(finding_type, attack_id)` and add that pair to `runnable_now()` (gated on a
tool's presence when it needs one). Read the chosen language with
`lang = (probe or {}).get("_lang", "en")` and wrap user-facing text in `L(lang, en, fr)`.
The UI then shows a live Test button for that step.

**A new technology signature:** add an entry to `catalog/fingerprints.json`.

**A new UI string:** add it to both `en` and `fr` in `web/i18n.js` and reference it
through `t("key")` (or `data-i18n` on static HTML). English is canonical.

## Scope and safety

Analysis and testing are kept strictly within the target's own domain; off-domain
endpoints discovered during the crawl are discarded and never scanned. Only ever run
Prowl against systems you are authorized to test.
