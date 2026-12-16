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

from analyzer import analyze, OWASP

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"

app = FastAPI(title="Prowl", version="0.1")


class AnalyzeRequest(BaseModel):
    url: str


@app.get("/api/catalog")
def catalog():
    """Expose the OWASP category list so the UI can render all ten up front."""
    return {"owasp": OWASP}


@app.post("/api/analyze")
def api_analyze(req: AnalyzeRequest):
    target = (req.url or "").strip()
    if not target:
        return JSONResponse({"ok": False, "error": "No URL provided."}, status_code=400)
    result = analyze(target)
    status = 200 if result.get("ok") else 502
    return JSONResponse(result, status_code=status)


@app.get("/")
def index():
    return FileResponse(WEB_DIR / "index.html")


# Serve the rest of the static interface (app.js, styles.css, ...).
app.mount("/", StaticFiles(directory=str(WEB_DIR)), name="web")


def main():
    import uvicorn

    host, port = "127.0.0.1", 8787
    print(f"\n  Prowl engine running.  Open  http://{host}:{port}  in your browser.\n")
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
