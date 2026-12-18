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
import proxy as capture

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
# ---------------------------------------------------------------- live capture

_PROXY_PORT = int(os.environ.get("PROWL_PROXY_PORT", "8888"))


class InterceptRequest(BaseModel):
    on: bool = False


class ResolveRequest(BaseModel):
    id: int
    action: str = "forward"      # forward | drop
    raw: str | None = None


class DebugFetchRequest(BaseModel):
    url: str
    auth: dict | None = None


@app.post("/api/debug/fetch")
def api_debug_fetch(req: DebugFetchRequest):
    """Temporary diagnostic: fetch a URL a few different ways and report what came
    back, so we can see why the authenticated form is or isn't detected."""
    from analyzer import _session, _get
    ck = (req.auth or {}).get("cookie") or ""
    CHROME_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                 "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

    def probe(ua=None):
        s = _session(req.auth or {})
        if ua:
            s.headers["User-Agent"] = ua
        r, body = _get(s, req.url)
        body = body or ""
        return {
            "final_path": str(getattr(r, "url", "")).split("192.168.1.119")[-1][:60],
            "length": len(body),
            "has_file_input": ('type="file"' in body or "type=file" in body),
            "has_password": ('name="password"' in body or "name=password" in body),
        }

    return {
        "cookie_sent_len": len(ck),
        "cookie_has_phpsessid": "phpsessid" in ck.lower(),
        "with_prowl_ua": probe(None),
        "with_chrome_ua": probe(CHROME_UA),
    }


@app.on_event("startup")
async def _start_capture_proxy():
    """Start the capture proxy as soon as the engine boots, so the port is always
    listening. A browser pointed at it then works immediately, and never gets a
    'proxy connection failed' because the proxy happened to be off."""
    try:
        await capture.start(host="0.0.0.0", port=_PROXY_PORT)
    except Exception:
        pass


@app.get("/api/capture/status")
def capture_status():
    return capture.status()


@app.post("/api/capture/start")
async def capture_start():
    return await capture.start(host="0.0.0.0", port=_PROXY_PORT)


@app.post("/api/capture/stop")
async def capture_stop():
    return await capture.stop()


@app.post("/api/capture/intercept")
def capture_intercept(req: InterceptRequest):
    return capture.set_intercept(req.on)


@app.get("/api/capture/flows")
def capture_flows(since: int = 0):
    return {"flows": capture.snapshot(since), "status": capture.status()}


@app.get("/api/capture/flow/{fid}")
def capture_flow(fid: int):
    f = capture.get_flow(fid)
    if not f:
        return JSONResponse({"error": "not found"}, status_code=404)
    return f


@app.post("/api/capture/resolve")
def capture_resolve(req: ResolveRequest):
    ok = capture.resolve(req.id, req.action, req.raw)
    return {"ok": ok}


@app.post("/api/capture/clear")
def capture_clear():
    capture.clear()
    return {"ok": True}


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
