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
import os
import shutil
import subprocess
import tempfile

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


# ---- katana (crawling and endpoint discovery) ----

def katana_crawl(url: str, depth=2, timeout=150):
    """Crawl the target and return a de-duplicated list of discovered URLs, or None."""
    if not which("katana"):
        return None
    code, out, _ = _run(
        ["katana", "-u", url, "-jsonl", "-silent",
         "-d", str(depth), "-c", "10", "-timeout", "10", "-rl", "120"],
        timeout=timeout,
    )
    if not out:
        return None
    seen, urls = set(), []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        ep = _katana_endpoint(obj)
        if ep and ep not in seen:
            seen.add(ep)
            urls.append(ep)
    return urls or None


def _katana_endpoint(obj):
    req = obj.get("request") or {}
    return req.get("endpoint") or obj.get("endpoint") or obj.get("url")


# ---- nuclei (template-based detection) ----

def nuclei_scan(targets, timeout=360):
    """Run a bounded, detection-oriented nuclei scan over one or more targets.

    `targets` is a URL or a list of URLs (the discovered surface). Returns a list
    of findings, or None.
    """
    if not which("nuclei"):
        return None
    if isinstance(targets, str):
        targets = [targets]
    targets = [t for t in targets if t]
    if not targets:
        return None

    tf = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
    try:
        tf.write("\n".join(targets))
        tf.close()
        code, out, _ = _run(
            ["nuclei", "-list", tf.name, "-jsonl", "-silent",
             "-severity", "low,medium,high,critical",
             "-tags", "misconfig,exposure,default-login,cve,disclosure,takeover",
             "-c", "50", "-rl", "200", "-timeout", "6", "-retries", "1",
             "-no-interactsh"],
            timeout=timeout,
        )
    finally:
        try:
            os.unlink(tf.name)
        except OSError:
            pass
    if not out:
        return None
    return _parse_nuclei_jsonl(out, targets[0]) or None


def _parse_nuclei_jsonl(out, fallback_target):
    """Parse nuclei JSONL output into finding dicts."""
    res = []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = obj.get("info") or {}
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        ref = info.get("reference") or []
        if isinstance(ref, str):
            ref = [ref]
        res.append({
            "template_id": obj.get("template-id") or obj.get("templateID") or "",
            "name": info.get("name") or obj.get("template-id") or "nuclei finding",
            "severity": (info.get("severity") or "info").lower(),
            "tags": tags,
            "matched_at": obj.get("matched-at") or obj.get("host") or fallback_target,
            "description": (info.get("description") or "").strip(),
            "remediation": (info.get("remediation") or "").strip(),
            "reference": ref,
            "matcher": obj.get("matcher-name") or "",
            "extracted": obj.get("extracted-results") or [],
        })
    return res


def nuclei_replay(template_id, target, timeout=120):
    """Re-run a single nuclei template against one target, to confirm a Phase 1
    detection on demand. Returns parsed matches (possibly empty), or None if nuclei
    is absent or the inputs are missing."""
    if not which("nuclei") or not template_id or not target:
        return None
    _code, out, _err = _run(
        ["nuclei", "-id", template_id, "-u", target, "-jsonl", "-silent",
         "-timeout", "6", "-retries", "1", "-no-interactsh"],
        timeout=timeout,
    )
    return _parse_nuclei_jsonl(out, target)
