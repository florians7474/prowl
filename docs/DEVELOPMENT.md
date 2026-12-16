# Development

This is an early build. It currently covers the **analysis shell**: enter a target,
get the full map of findings organized by the OWASP Top 10, with each finding's
ordered attack checklist and noise levels. The guided test runners are stubbed for now.

## Requirements

- Python 3.10+

## Run

```bash
cd engine
python -m pip install -r requirements.txt
python main.py
```

Then open http://127.0.0.1:8787 in a browser, enter a target URL or IP you are
authorized to test, and click **Analyze**.

## What works today

- Phase 1 analysis in pure Python (no external tools required): page fetch, form and
  parameter mapping, cookie and security-header inspection, technology fingerprinting
  (including WordPress and version), robots.txt disclosure, and light targeted probes.
- Findings filed under the ten OWASP Top 10 (2025) categories.
- Each finding carries its ordered attack checklist (basic to advanced) with a noise
  level (silent / moderate / noisy). These are informational in this build.

## Layout

```
engine/    FastAPI app + analysis engine
  main.py        API + serves the web interface
  analyzer.py    Phase 1 analysis
web/       the interface served by the engine (no build step)
catalog/   owasp.json + attacks.json (the knowledge base)
docs/      this document
```

## Extending the catalog

To add an attack checklist for a new kind of finding, add an entry to
`catalog/attacks.json` keyed by finding type, ordered from quiet to loud, then emit
that finding type from `analyzer.py`. No interface changes are needed; the UI renders
whatever the engine returns.
