"""
External tool layer for Prowl.

Prowl orchestrates real, best-in-class open source security tools. This module is
the single place that knows how to find them on the system and run them, and it
normalizes their output into Prowl's own shapes. When a tool is not installed, the
caller falls back to the built-in Python baseline, so Prowl still works with
nothing installed and gets stronger as tools are added.

The autonomous deployment (Docker image) ships these tools preinstalled. The same
code also works if the tools are simply present on the host.
"""

from __future__ import annotations

import json
import shutil
import subprocess

# The open source tools Prowl knows how to drive, and what each one is for.
TOOL_BINARIES = {
    "webanalyze": "Technology fingerprinting (Wappalyzer engine)",
    "httpx": "HTTP probing",
    "katana": "Crawling and endpoint discovery",
    "nuclei": "Vulnerability templates",
    "ffuf": "Fuzzing, content and admin discovery",
    "subfinder": "Subdomain discovery",
    "dnsx": "DNS toolkit",
    "sqlmap": "SQL injection",
    "wpscan": "WordPress scanning",
}


def which(name: str):
    return shutil.which(name)


def available() -> dict:
    """Return {tool_name: bool} for every tool Prowl can use."""
    return {name: bool(which(name)) for name in TOOL_BINARIES}


def available_names() -> list:
    return [name for name, ok in available().items() if ok]


def _run(cmd, timeout=120, input_text=None):
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, input=input_text
        )
        return p.returncode, p.stdout, p.stderr
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        return 1, "", str(exc)


# ---- webanalyze (the Wappalyzer engine) ----

def webanalyze_fingerprint(url: str, timeout=60):
    """Run webanalyze and return a list of technologies in Prowl's shape, or None."""
    if not which("webanalyze"):
        return None
    code, out, _ = _run(
        ["webanalyze", "-host", url, "-output", "json", "-silent"], timeout=timeout
    )
    if not out:
        return None
    return _parse_webanalyze(out)


def _parse_webanalyze(out: str):
    out = out.strip()
    techs = []
    try:
        techs = _extract_matches(json.loads(out))
    except json.JSONDecodeError:
        # Some builds emit one JSON object per line.
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                techs += _extract_matches(json.loads(line))
            except json.JSONDecodeError:
                continue
    return techs or None


def _extract_matches(obj):
    res = []
    matches = obj.get("matches") or obj.get("apps") or []
    for m in matches:
        name = m.get("app_name") or m.get("name") or m.get("app")
        if not name:
            continue
        cats = []
        for c in m.get("categories") or []:
            if isinstance(c, dict):
                label = c.get("name") or c.get("category")
            else:
                label = str(c)
            if label:
                cats.append(label)
        res.append({
            "name": name,
            "version": (m.get("version") or None),
            "categories": cats,
            "confidence": "high",
            "source": "webanalyze",
        })
    return res
