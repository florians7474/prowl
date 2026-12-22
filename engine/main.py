"""
Prowl local engine.

Serves the web interface and exposes the analysis API on localhost. Run it once,
then open the printed address in a browser. Nothing here needs to be exposed to
the network, and it should only ever be pointed at targets you are authorized to test.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import os

from analyzer import analyze, OWASP
from tools import available as tools_available, TOOL_BINARIES, ffuf_fuzz, which
from runners import run_test, runnable_now
from repeater import send_request
import proxy as capture
import msfrpc
import store
import guidance
import oob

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
        # no-store: never serve a cached copy, so an update always shows after a
        # plain refresh without a hard reload.
        response.headers["Cache-Control"] = "no-store"
    return response


class AnalyzeRequest(BaseModel):
    url: str
    auth: dict | None = None
    discovery: dict | None = None


@app.api_route("/oob/{token}", methods=["GET", "POST", "PUT"])
@app.api_route("/oob/{token}/{rest:path}", methods=["GET", "POST", "PUT"])
async def oob_callback(token: str, request: Request, rest: str = ""):
    """Out-of-band callback sink. A blind SSRF or XXE proves itself when the
    target fetches a URL Prowl planted; this records that fetch for the matching
    token. Only tokens Prowl minted are kept, and nothing from the request is
    reflected back, so this is inert for anyone who stumbles onto it."""
    src = request.client.host if request.client else ""
    oob.record(token, source=src, method=request.method, path=request.url.path)
    return JSONResponse({"ok": True})


def _oob_base(request: Request) -> str:
    """The address the operator reached Prowl by — which is exactly the address a
    target on the same network can call back to. Used as the OOB callback base."""
    host = request.headers.get("host", "")
    scheme = request.headers.get("x-forwarded-proto") or request.url.scheme or "http"
    return f"{scheme}://{host}" if host else ""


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
    result = analyze(target, req.auth, discovery=req.discovery)
    if result.get("ok"):
        # Persist the analysis so it shows up in the history and can be reopened.
        try:
            meta = store.save_analysis(target, result)
            result["id"] = meta["id"]
        except Exception:
            # Saving is best-effort: a storage hiccup must not fail the analysis.
            pass
    status = 200 if result.get("ok") else 502
    return JSONResponse(result, status_code=status)


class GuidanceRequest(BaseModel):
    result: dict | None = None
    analysis_id: str = ""
    config: dict | None = None
    lang: str = "en"


@app.post("/api/guidance")
def api_guidance(req: GuidanceRequest):
    """Ask the operator's local model to prioritise findings and chain attack scenarios."""
    result = req.result
    if not result and req.analysis_id:
        entry = store.get_analysis(req.analysis_id)
        if entry:
            result = entry.get("data")
    if not result:
        return JSONResponse({"ok": False, "error": "no_result"}, status_code=400)
    return guidance.generate(result, req.config or {}, req.lang)


@app.get("/api/analyses")
def api_analyses():
    """List every saved analysis as lightweight metadata, newest first."""
    return {"analyses": store.list_analyses()}


@app.get("/api/analyses/{aid}")
def api_analysis_get(aid: str):
    """Return one saved analysis in full so the interface can reopen it."""
    entry = store.get_analysis(aid)
    if entry is None:
        return JSONResponse({"ok": False, "error": "Unknown analysis."}, status_code=404)
    return entry


@app.delete("/api/analyses/{aid}")
def api_analysis_delete(aid: str):
    """Delete one saved analysis."""
    return {"ok": store.delete_analysis(aid)}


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
    oob_override: str = ""


@app.post("/api/test")
def api_test(req: TestRequest, request: Request):
    """Run one guided attack step against a specific entry point."""
    # OOB callback base: an operator-set public address wins (for internet targets
    # via a callback server they control), otherwise the address they reached Prowl
    # by — which a target on the same network can call back to.
    override = (req.oob_override or "").strip().rstrip("/")
    oob_base = override if override.startswith(("http://", "https://")) else _oob_base(request)
    return run_test(req.finding_type, req.attack_id, (req.url or "").strip(),
                    req.probe, req.level, req.lang, req.auth,
                    oob_base=oob_base)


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


class SessionRequest(BaseModel):
    session_id: str
    cmd: str = ""


@app.post("/api/session")
def api_session(req: SessionRequest):
    """Run one command inside a live Metasploit session opened by the exploit step, and
    return its output. This is what powers the interactive terminal in the interface."""
    cmd = (req.cmd or "").strip()
    if not cmd:
        return {"ok": False, "error": "empty command"}
    return msfrpc.session_run(req.session_id, cmd)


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
    if os.environ.get("PROWL_DEV") == "1":
        # Dev mode: reload the engine when its source changes, so a code change
        # needs no image rebuild (pair with the bind mounts in the dev compose).
        uvicorn.run("main:app", host=host, port=port, reload=True,
                    reload_dirs=[os.path.dirname(os.path.abspath(__file__))])
    else:
        uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
