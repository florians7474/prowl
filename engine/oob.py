"""
Out-of-band (OOB) callback listener.

Blind SSRF and blind XXE never show up in the response: the proof is that the
target reaches back to a server the tester controls. Prowl is that server. A
runner mints a unique token, plants a callback URL carrying it, and watches this
module to see whether the target fetched it. The listener is just a route on the
engine's own port, so there is no extra service, port or configuration.

Only tokens Prowl itself minted are recorded, so random scans of the callback
path cannot fill memory. Tokens are capped and expire, so a long-running engine
never grows without bound.
"""

from __future__ import annotations

import re
import secrets
import threading
import time

_LOCK = threading.Lock()
# token -> {"created": ts, "hits": [ {ts, source, method, path} ... ]}
_TOKENS: "dict[str, dict]" = {}

_MAX_TOKENS = 512          # oldest are dropped past this
_TTL = 3600.0             # a token stops being watched after an hour
_MAX_HITS = 5             # keep only the first few hits per token
TOKEN_RE = re.compile(r"^[0-9a-f]{16}$")


def _prune(now: float) -> None:
    """Drop expired tokens, then the oldest if we are over the cap. Caller holds the lock."""
    dead = [t for t, rec in _TOKENS.items() if now - rec["created"] > _TTL]
    for t in dead:
        _TOKENS.pop(t, None)
    if len(_TOKENS) > _MAX_TOKENS:
        for t in sorted(_TOKENS, key=lambda k: _TOKENS[k]["created"])[: len(_TOKENS) - _MAX_TOKENS]:
            _TOKENS.pop(t, None)


def new_token() -> str:
    """Mint and register a fresh callback token."""
    now = time.time()
    tok = secrets.token_hex(8)  # 16 hex chars
    with _LOCK:
        _prune(now)
        _TOKENS[tok] = {"created": now, "hits": []}
    return tok


def record(token: str, source: str = "", method: str = "", path: str = "") -> bool:
    """Log a callback for a token Prowl minted. Returns True if it was one of ours."""
    if not token or not TOKEN_RE.match(token):
        return False
    now = time.time()
    with _LOCK:
        rec = _TOKENS.get(token)
        if rec is None:
            return False
        if len(rec["hits"]) < _MAX_HITS:
            rec["hits"].append({"ts": now, "source": source, "method": method, "path": path})
        return True


def hits(token: str) -> list:
    with _LOCK:
        rec = _TOKENS.get(token)
        return list(rec["hits"]) if rec else []


def was_hit(token: str) -> bool:
    return bool(hits(token))


def wait_for_hit(token: str, timeout: float = 8.0, interval: float = 0.4) -> bool:
    """Block up to `timeout` seconds for the target to call back. The callback
    arrives on the event loop (the /oob route) while this runs in a worker thread,
    so a plain poll of the shared store sees it."""
    deadline = time.time() + max(0.0, timeout)
    while time.time() < deadline:
        if was_hit(token):
            return True
        time.sleep(interval)
    return was_hit(token)
