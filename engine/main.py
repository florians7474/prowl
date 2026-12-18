"""
Prowl local engine.

Serves the web interface and exposes the analysis API on localhost. Run it once,
then open the printed address in a browser. Nothing here needs to be exposed to
the network, and it should only ever be pointed at targets you are authorized to test.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import os

from analyzer import analyze, OWASP
from tools import available as tools_available, TOOL_BINARIES, ffuf_fuzz, which
from runners import run_test, runnable_now
from repeater import send_request

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"

app = FastAPI(title="Prowl", version="0.1")


@app.middleware("http")
async def _no_cache_interface(request, call_next):
    """The interface files change on every update, so tell the browser to revalidate
    them instead of serving a stale cached copy (which would show an old UI after a
    rebuild). It can still get a 304 when nothing changed, so this costs nothing."""
    response = await call_next(request)
    path = request.url.path
    if path == "/" or path.endswith((".html", ".js", ".css")):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    return response


class AnalyzeRequest(BaseModel):
    url: str
    auth: dict | None = None


@app.get("/api/catalog")
def catalog():
    """Expose the OWASP category list so the UI can render all ten up front."""
    return {"owasp": OWASP}


@app.get("/api/tools")
def tools():
    """Which external tools are installed, so the UI can show the engine's reach."""
    avail = tools_available()
    return {
        "tools": [
            {"name": n, "purpose": TOOL_BINARIES[n], "available": avail[n]}
            for n in TOOL_BINARIES
        ],
        "active": [n for n, ok in avail.items() if ok],
    }


@app.post("/api/analyze")
def api_analyze(req: AnalyzeRequest):
    target = (req.url or "").strip()
    if not target:
        return JSONResponse({"ok": False, "error": "No URL provided."}, status_code=400)
    result = analyze(target, req.auth)
    status = 200 if result.get("ok") else 502
    return JSONResponse(result, status_code=status)


@app.get("/api/capabilities")
def capabilities():
    """Which guided test steps can run right now, so the UI shows live Test buttons."""
    return {
        "runnable": [
            {"finding_type": ft, "attack_id": aid} for ft, aid in runnable_now()
        ]
    }


class TestRequest(BaseModel):
    finding_type: str
    attack_id: str
    url: str = ""
    probe: dict | None = None
    level: int = 2
    lang: str = "en"
    auth: dict | None = None


@app.post("/api/test")
def api_test(req: TestRequest):
    """Run one guided attack step against a specific entry point."""
    return run_test(req.finding_type, req.attack_id, (req.url or "").strip(),
                    req.probe, req.level, req.lang, req.auth)


class RepeatRequest(BaseModel):
    method: str = "GET"
    url: str = ""
    headers: str = ""
    body: str = ""


@app.post("/api/repeat")
def api_repeat(req: RepeatRequest):
    """Send one hand-edited request (the Repeater) and return the raw response."""
    return send_request(req.method, req.url, req.headers, req.body)


class IntrudeRequest(BaseModel):
    url: str = ""
    words: str = ""


@app.post("/api/intrude")
def api_intrude(req: IntrudeRequest):
    """Fuzz one FUZZ-marked position with ffuf (the Intruder) and return the hits."""
    return ffuf_fuzz((req.url or "").strip(), req.words or "")


@app.get("/api/intruder-available")
def intruder_available():
    """Whether ffuf is installed, so the UI only offers the Intruder when it can run."""
    return {"available": bool(which("ffuf"))}


@app.get("/")
def index():
    return FileResponse(WEB_DIR / "index.html")


# Serve the rest of the static interface (app.js, styles.css, ...).
app.mount("/", StaticFiles(directory=str(WEB_DIR)), name="web")


def main():
    import uvicorn

    # Defaults are safe for local use; the Docker image sets PROWL_HOST=0.0.0.0.
    host = os.environ.get("PROWL_HOST", "127.0.0.1")
    port = int(os.environ.get("PROWL_PORT", "8787"))
    print(f"\n  Prowl engine running.  Open  http://{host}:{port}  in your browser.\n")
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
