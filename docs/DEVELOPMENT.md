# Development

Prowl has two phases. **Phase 1 (analyze)** takes a URL and returns the full map of
findings organized by the OWASP Top 10, each with its ordered attack checklist and
noise level. **Phase 2 (test)** runs individual attack steps for real against a
specific entry point and returns a plain-language verdict. Phase 1 is complete;
Phase 2 is being filled in runner by runner.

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

## Layout

```
engine/
  main.py         FastAPI app: serves the interface and the API
  analyzer.py     Phase 1 analysis and OWASP mapping
  fingerprint.py  signature-based technology detection (baseline)
  tools.py        the external-tool layer (webanalyze, katana, nuclei, ...)
  runners.py      Phase 2 guided test runners
web/              the interface served by the engine (no build step)
catalog/
  owasp.json        the ten OWASP categories
  attacks.json      per-finding-type attack checklists (noise + explanation)
  fingerprints.json technology signatures
docs/             these documents
Dockerfile, docker-compose.yml   the autonomous image
```

## The API

- `POST /api/analyze` `{url}` — run Phase 1, return the findings map.
- `GET  /api/catalog` — the ten OWASP categories (so the UI renders them up front).
- `GET  /api/tools` — which external tools are installed.
- `GET  /api/capabilities` — which `(finding_type, attack_id)` steps can run now.
- `POST /api/test` `{finding_type, attack_id, url}` — run one guided step.

## Extending

**A new kind of finding:** add its checklist to `catalog/attacks.json` keyed by a
finding type (ordered quiet to loud), then emit that finding type from `analyzer.py`.
The UI renders whatever the engine returns, no interface change needed.

**A new live test (Phase 2):** add a runner function in `runners.py` that takes a URL
and returns `{"verdict", "summary", "evidence"}`, register it in `RUNNERS` under its
`(finding_type, attack_id)`, and add that pair to `runnable_now()` (gated on a tool's
presence when it needs one). The UI then shows a live Test button for that step.

**A new technology signature:** add an entry to `catalog/fingerprints.json`.

## Scope and safety

Analysis and testing are kept strictly within the target's own domain; off-domain
endpoints discovered during the crawl are discarded and never scanned. Only ever run
Prowl against systems you are authorized to test.
