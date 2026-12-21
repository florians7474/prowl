"""
Server-side storage for analyses.

Every completed analysis is saved on disk so the interface can list past
analyses and reopen any of them, and so later features (the enriched report,
a diff mode) have a durable backbone. Each analysis is written as two files
under PROWL_DATA_DIR: a small ``<id>.meta.json`` (what the sidebar lists) and
the full ``<id>.json`` (the whole result, loaded only when reopened).
"""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

# 16 lowercase hex chars, the shape of the ids we mint below. Validating the id
# against this before touching the filesystem keeps a crafted id from escaping
# the data directory (path traversal).
_ID_RE = re.compile(r"^[0-9a-f]{16}$")


def _dir() -> Path:
    d = Path(os.environ.get("PROWL_DATA_DIR", "/data/analyses"))
    d.mkdir(parents=True, exist_ok=True)
    return d


def _meta_from(entry: dict) -> dict:
    """Pull the lightweight fields the sidebar needs out of a full entry."""
    data = entry.get("data") or {}
    target = data.get("target") or {}
    stats = data.get("stats") or {}
    return {
        "id": entry.get("id"),
        "url": entry.get("url") or target.get("url") or "",
        "host": target.get("host") or "",
        "created_at": entry.get("created_at"),
        "findings": stats.get("findings", 0),
        "pages": len(data.get("pages") or []),
    }


def save_analysis(url: str, data: dict) -> dict:
    """Persist one analysis and return its metadata (including the new id)."""
    d = _dir()
    aid = uuid.uuid4().hex[:16]
    entry = {
        "id": aid,
        "url": url,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        "data": data,
    }
    meta = _meta_from(entry)
    # Write the full file first, then the meta: the meta is what the list reads,
    # so it only ever points at a full file that is already on disk.
    (d / f"{aid}.json").write_text(json.dumps(entry, ensure_ascii=False))
    (d / f"{aid}.meta.json").write_text(json.dumps(meta, ensure_ascii=False))
    return meta


def list_analyses() -> list:
    """Every saved analysis as metadata, newest first."""
    metas = []
    for f in _dir().glob("*.meta.json"):
        try:
            metas.append(json.loads(f.read_text()))
        except Exception:
            continue
    metas.sort(key=lambda m: (m.get("created_at") or "", m.get("id") or ""), reverse=True)
    return metas


def get_analysis(aid: str):
    """The full stored entry for one id, or None if it is unknown or unreadable."""
    if not _ID_RE.match(aid or ""):
        return None
    f = _dir() / f"{aid}.json"
    if not f.exists():
        return None
    try:
        return json.loads(f.read_text())
    except Exception:
        return None


def delete_analysis(aid: str) -> bool:
    """Remove both files for one id. True if the full file was there."""
    if not _ID_RE.match(aid or ""):
        return False
    d = _dir()
    full = d / f"{aid}.json"
    meta = d / f"{aid}.meta.json"
    existed = full.exists()
    for f in (full, meta):
        try:
            f.unlink()
        except FileNotFoundError:
            pass
    return existed
