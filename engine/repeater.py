"""
Prowl Repeater.

Takes a single HTTP request the user has edited by hand, sends it once, and
returns the raw response (status, headers, body). This is the equivalent of
Burp's Repeater: tweak a request, resend it, read what comes back. It does not
intercept live traffic; that is a separate, heavier capability.
"""

from __future__ import annotations

import time
from urllib.parse import urlparse

import requests

UA = "Prowl/0.1 (+security-testing)"
MAX_BODY = 200_000  # cap the response body we ship back to the UI
BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _parse_headers(raw):
    """Parse a raw 'Key: Value' header block (one per line) into a dict."""
    headers = {}
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        if key:
            headers[key] = value.strip()
    return headers


def send_request(method, url, raw_headers="", body="", timeout=20):
    method = (method or "GET").upper()
    url = (url or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {"ok": False, "error": "Enter a valid http:// or https:// URL."}

    headers = {"User-Agent": UA}
    headers.update(_parse_headers(raw_headers))
    data = body if (body and method in BODY_METHODS) else None

    started = time.time()
    try:
        r = requests.request(method, url, headers=headers, data=data,
                             timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}
    elapsed_ms = int((time.time() - started) * 1000)

    text = r.text or ""
    return {
        "ok": True,
        "status": r.status_code,
        "reason": r.reason or "",
        "elapsed_ms": elapsed_ms,
        "size": len(r.content),
        "headers": dict(r.headers),
        "body": text[:MAX_BODY],
        "truncated": len(text) > MAX_BODY,
    }
