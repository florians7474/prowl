"""
Technology fingerprinting for Prowl.

Matches a target's response (headers, cookies, HTML, meta tags, script sources)
against a catalog of signatures to identify the stack behind a site: server,
language, framework, CMS and version, ecommerce platform, JS libraries, analytics
and form tools. Pure Python, no external tools required.

The signature catalog lives in catalog/fingerprints.json and is meant to grow.
Heavier open source fingerprinting (Wappalyzer-style datasets, WhatWeb) can feed
the same output shape later.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

CATALOG = Path(__file__).resolve().parent.parent / "catalog" / "fingerprints.json"


def _load():
    data = json.loads(CATALOG.read_text(encoding="utf-8"))
    return data.get("technologies", [])


TECHS = _load()


def _search(regex, text):
    if not text:
        return None
    return re.search(regex, text, re.I)


def _extract_version(rule, corpus):
    """rule: {'source': 'header:x', 'meta:generator', 'html' or 'scripts', 'regex': '...'}"""
    if not rule:
        return None
    source = rule.get("source", "")
    regex = rule.get("regex", "")
    candidates = []
    if source.startswith("header:"):
        candidates = [corpus["headers"].get(source.split(":", 1)[1].lower(), "")]
    elif source == "meta:generator":
        candidates = corpus["generators"]
    elif source == "html":
        candidates = [corpus["body"]]
    elif source == "scripts":
        candidates = corpus["scripts"]
    for c in candidates:
        m = _search(regex, c)
        if m and m.groups():
            return m.group(1)
    return None


def _matches(tech, corpus):
    """Return (matched, source_label)."""
    # Header rules: name -> regex on the header value.
    for name, pat in (tech.get("headers") or {}).items():
        val = corpus["headers"].get(name.lower())
        if val is not None and _search(pat, val):
            return True, f"{name} header"
    # Cookie rules: regex on cookie names.
    for pat in tech.get("cookies") or []:
        for cname in corpus["cookies"]:
            if _search(pat, cname):
                return True, "cookie"
    # Meta rules: meta name -> regex on content (we mainly track 'generator').
    for name, pat in (tech.get("meta") or {}).items():
        if name == "generator":
            for g in corpus["generators"]:
                if _search(pat, g):
                    return True, "meta generator"
    # Script src rules.
    for pat in tech.get("scripts") or []:
        for src in corpus["scripts"]:
            if _search(pat, src):
                return True, "script"
    # HTML body rules.
    for pat in tech.get("html") or []:
        if _search(pat, corpus["body"]):
            return True, "page markers"
    return False, ""


def fingerprint(headers: dict, body: str, cookie_names: list, generators: list, scripts: list) -> list:
    """Return a list of detected technologies with version, categories and source."""
    corpus = {
        "headers": {k.lower(): v for k, v in headers.items()},
        "body": body or "",
        "cookies": [c.lower() for c in cookie_names],
        "generators": generators or [],
        "scripts": scripts or [],
    }
    found = []
    seen = set()
    for tech in TECHS:
        matched, source = _matches(tech, corpus)
        if not matched or tech["name"] in seen:
            continue
        seen.add(tech["name"])
        found.append({
            "name": tech["name"],
            "version": _extract_version(tech.get("version"), corpus),
            "categories": tech.get("categories", []),
            "confidence": "high",
            "source": source,
        })
    return found
