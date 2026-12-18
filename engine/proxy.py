"""
Live capture: a small intercepting HTTP proxy, embedded in the Prowl engine.

The user points a browser at this proxy; every request flows through it and is
recorded so it can be watched live, inspected, sent to the Repeater, or - in
intercept mode - paused so the user can forward, drop, or edit it before it
reaches the server. Plain HTTP is intercepted fully; HTTPS is tunnelled blindly
(visible as a connection, but not editable, because its contents are encrypted).

It runs as an asyncio server on the engine's own event loop, so there is no
second process to manage. It is meant for a lab, on a private network, against
targets you are authorised to test.
"""

from __future__ import annotations

import asyncio
import itertools
import os
import time
from collections import OrderedDict
from urllib.parse import urlsplit

# Prowl's own UI/API runs on this port. Traffic to it (the interface polling its
# own capture feed, loading assets, etc.) is skipped so it does not flood the feed
# when the browser routes everything through the proxy.
ENGINE_PORT = int(os.environ.get("PROWL_PORT", "8787"))

# Hop-by-hop headers that must not be forwarded verbatim.
_HOP = {
    "proxy-connection", "connection", "keep-alive", "transfer-encoding",
    "te", "trailer", "upgrade",
}

MAX_FLOWS = 300
MAX_BODY_STORE = 64 * 1024          # how much of each body we keep for display
INTERCEPT_TIMEOUT = 120             # seconds a held request waits for a decision

_flows: "OrderedDict[int, dict]" = OrderedDict()
_counter = itertools.count(1)
_held: dict[int, dict] = {}         # flow_id -> {"event": Event, "decision": ...}

_server: asyncio.AbstractServer | None = None
_state = {"running": False, "intercept": False, "host": "0.0.0.0", "port": 8888}


# ---------------------------------------------------------------- flow storage

def _store(flow: dict) -> None:
    _flows[flow["id"]] = flow
    while len(_flows) > MAX_FLOWS:
        _flows.popitem(last=False)


def _summary(f: dict) -> dict:
    return {
        "id": f["id"],
        "time": f["time"],
        "method": f["method"],
        "scheme": f["scheme"],
        "host": f["host"],
        "path": f["path"],
        "status": f.get("status"),
        "length": f.get("resp_len"),
        "state": f["state"],           # held | done | dropped | error | tunnel
        "editable": f["editable"],
    }


def snapshot(since: int = 0) -> list[dict]:
    return [_summary(f) for f in _flows.values() if f["id"] > since]


def get_flow(fid: int) -> dict | None:
    f = _flows.get(fid)
    if not f:
        return None
    return {
        **_summary(f),
        "req_line": f.get("req_line", ""),
        "req_headers": f.get("req_headers", ""),
        "req_body": f.get("req_body", ""),
        "resp_headers": f.get("resp_headers", ""),
        "resp_body": f.get("resp_body", ""),
    }


def status() -> dict:
    pending = [_summary(f) for f in _flows.values() if f["state"] == "held"]
    return {
        "running": _state["running"],
        "intercept": _state["intercept"],
        "host": _state["host"],
        "port": _state["port"],
        "flow_count": len(_flows),
        "pending": pending,
    }


def clear() -> None:
    _flows.clear()


# ---------------------------------------------------------------- HTTP parsing

async def _read_headers(reader: asyncio.StreamReader) -> bytes:
    """Read up to the end of the header block (CRLFCRLF)."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(65536)
        if not chunk:
            break
        data += chunk
        if len(data) > 1024 * 1024:     # 1 MiB header guard
            break
    return data


def _split_head(raw: bytes):
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    request_line = lines[0].decode("latin-1", "replace") if lines else ""
    headers = []
    for ln in lines[1:]:
        if b":" in ln:
            k, v = ln.split(b":", 1)
            headers.append((k.decode("latin-1", "replace").strip(),
                            v.decode("latin-1", "replace").strip()))
    return request_line, headers, rest


def _header_get(headers, name):
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


def _rebuild_request(method, path, headers, body: bytes) -> bytes:
    out = [f"{method} {path} HTTP/1.1"]
    seen_host = False
    for k, v in headers:
        if k.lower() in _HOP:
            continue
        if k.lower() == "host":
            seen_host = True
        out.append(f"{k}: {v}")
    out.append("Connection: close")
    head = "\r\n".join(out) + "\r\n\r\n"
    return head.encode("latin-1", "replace") + body


# ---------------------------------------------------------------- intercept

async def _maybe_hold(flow: dict, method, path, headers, body):
    """If intercept mode is on, pause the flow until the UI resolves it.
    Returns (action, method, path, headers, body) possibly edited."""
    if not _state["intercept"]:
        return "forward", method, path, headers, body

    flow["state"] = "held"
    event = asyncio.Event()
    _held[flow["id"]] = {"event": event, "decision": None}
    try:
        await asyncio.wait_for(event.wait(), timeout=INTERCEPT_TIMEOUT)
    except asyncio.TimeoutError:
        pass
    decision = _held.pop(flow["id"], {}).get("decision")

    if decision is None:                       # timed out -> forward as-is
        return "forward", method, path, headers, body
    if decision.get("action") == "drop":
        return "drop", method, path, headers, body

    # edited forward: the UI may send a new raw request (method line + headers + body)
    raw = decision.get("raw")
    if raw:
        rl, hdrs, rbody = _split_head(raw.encode("latin-1", "replace"))
        parts = rl.split(" ")
        if len(parts) >= 2:
            method = parts[0]
            # keep origin-form path for the upstream request
            p = parts[1]
            sp = urlsplit(p)
            path = (sp.path or "/") + (("?" + sp.query) if sp.query else "")
        headers, body = hdrs, rbody
    return "forward", method, path, headers, body


def resolve(fid: int, action: str, raw: str | None = None) -> bool:
    held = _held.get(fid)
    if not held:
        return False
    held["decision"] = {"action": action, "raw": raw}
    held["event"].set()
    return True


# ---------------------------------------------------------------- handlers

async def _handle_http(client_reader, client_writer, request_line, headers, leftover):
    method, target, _ = (request_line.split(" ") + ["", "", ""])[:3]
    sp = urlsplit(target)
    scheme = sp.scheme or "http"
    host = sp.hostname or _header_get(headers, "host")
    port = sp.port or 80
    path = (sp.path or "/") + (("?" + sp.query) if sp.query else "")

    # read the rest of the request body, if any
    body = leftover
    clen = _header_get(headers, "content-length")
    if clen and clen.isdigit():
        need = int(clen)
        while len(body) < need:
            chunk = await client_reader.read(need - len(body))
            if not chunk:
                break
            body += chunk

    # Skip Prowl's own interface/API traffic so it doesn't flood the feed.
    internal = (port == ENGINE_PORT)

    fid = next(_counter)
    flow = {
        "id": fid, "time": time.time(), "method": method, "scheme": scheme,
        "host": host or "?", "path": path, "state": "pending", "editable": True,
        "req_line": f"{method} {path} HTTP/1.1",
        "req_headers": "\r\n".join(f"{k}: {v}" for k, v in headers
                                   if k.lower() not in _HOP),
        "req_body": body[:MAX_BODY_STORE].decode("latin-1", "replace"),
    }
    if not internal:
        _store(flow)

    if internal:
        action = "forward"
    else:
        action, method, path, headers, body = await _maybe_hold(flow, method, path, headers, body)
    if action == "drop":
        flow["state"] = "dropped"
        try:
            client_writer.write(b"HTTP/1.1 403 Dropped by Prowl\r\nConnection: close\r\n\r\n")
            await client_writer.drain()
        except Exception:
            pass
        client_writer.close()
        return

    # reflect any edits back into the stored flow
    flow["req_line"] = f"{method} {path} HTTP/1.1"
    flow["req_headers"] = "\r\n".join(f"{k}: {v}" for k, v in headers if k.lower() not in _HOP)
    flow["req_body"] = body[:MAX_BODY_STORE].decode("latin-1", "replace")

    try:
        upstream_reader, upstream_writer = await asyncio.open_connection(host, port)
    except Exception as exc:
        flow["state"] = "error"
        flow["resp_headers"] = f"(could not connect to {host}:{port}: {exc})"
        try:
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            await client_writer.drain()
        except Exception:
            pass
        client_writer.close()
        return

    upstream_writer.write(_rebuild_request(method, path, headers, body))
    await upstream_writer.drain()

    # read the full response (Connection: close means read to EOF)
    raw_resp = b""
    while True:
        chunk = await upstream_reader.read(65536)
        if not chunk:
            break
        raw_resp += chunk
    upstream_writer.close()

    # parse response head for display
    rline, rheaders, rbody = _split_head(raw_resp)
    status_code = None
    parts = rline.split(" ")
    if len(parts) >= 2 and parts[1].isdigit():
        status_code = int(parts[1])
    flow["status"] = status_code
    flow["resp_len"] = len(raw_resp)
    flow["resp_headers"] = rline + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in rheaders)
    flow["resp_body"] = rbody[:MAX_BODY_STORE].decode("latin-1", "replace")
    flow["state"] = "done"

    # relay the untouched response bytes to the client
    try:
        client_writer.write(raw_resp)
        await client_writer.drain()
    except Exception:
        pass
    client_writer.close()


async def _pipe(src, dst):
    try:
        while True:
            data = await src.read(65536)
            if not data:
                break
            dst.write(data)
            await dst.drain()
    except Exception:
        pass
    finally:
        try:
            dst.close()
        except Exception:
            pass


async def _handle_connect(client_reader, client_writer, request_line):
    # CONNECT host:port HTTP/1.1  -> blind TLS tunnel, recorded but not editable
    try:
        _, hostport, _ = (request_line.split(" ") + ["", "", ""])[:3]
        host, _, port = hostport.partition(":")
        port = int(port or 443)
    except Exception:
        client_writer.close()
        return

    fid = next(_counter)
    _store({
        "id": fid, "time": time.time(), "method": "CONNECT", "scheme": "https",
        "host": host, "path": "(tunnel chiffré)", "state": "tunnel", "editable": False,
        "status": None, "resp_len": None,
        "req_line": f"CONNECT {host}:{port}", "req_headers": "", "req_body": "",
        "resp_headers": "", "resp_body": "",
    })

    try:
        up_reader, up_writer = await asyncio.open_connection(host, port)
    except Exception:
        client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        await client_writer.drain()
        client_writer.close()
        return

    client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await client_writer.drain()
    await asyncio.gather(_pipe(client_reader, up_writer),
                         _pipe(up_reader, client_writer))


async def _handle_client(client_reader, client_writer):
    try:
        raw = await _read_headers(client_reader)
        if not raw:
            client_writer.close()
            return
        request_line, headers, leftover = _split_head(raw)
        method = request_line.split(" ", 1)[0].upper()
        if method == "CONNECT":
            await _handle_connect(client_reader, client_writer, request_line)
        else:
            await _handle_http(client_reader, client_writer, request_line, headers, leftover)
    except Exception:
        try:
            client_writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------- control

async def start(host: str | None = None, port: int | None = None) -> dict:
    global _server
    if _state["running"]:
        return status()
    if host:
        _state["host"] = host
    if port:
        _state["port"] = port
    _server = await asyncio.start_server(_handle_client, _state["host"], _state["port"])
    _state["running"] = True
    return status()


async def stop() -> dict:
    global _server
    _state["intercept"] = False
    # release anything that is waiting
    for fid in list(_held.keys()):
        resolve(fid, "forward")
    if _server is not None:
        _server.close()
        # Do NOT await wait_closed(): long-lived HTTPS tunnels keep connections
        # open, and waiting for them to drain would hang the stop request. close()
        # stops accepting new connections and releases the listening port at once.
        try:
            await asyncio.wait_for(_server.wait_closed(), timeout=0.5)
        except Exception:
            pass
        _server = None
    _state["running"] = False
    return status()


def set_intercept(on: bool) -> dict:
    _state["intercept"] = bool(on)
    if not on:
        for fid in list(_held.keys()):
            resolve(fid, "forward")
    return status()
