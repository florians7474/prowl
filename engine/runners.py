"""
Guided test runners for Prowl (Phase 2).

Each runner takes a target URL (a specific finding's entry point) and actually
performs one attack step, then returns a plain-language verdict. This is the
"click to test this door" half of Prowl: the analysis finds the doors, a runner
tries to open one and explains what happened.

Verdicts:
  present       - the weakness was confirmed
  not_present   - tested and not found
  inconclusive  - ran but could not decide (filtering, rate-limiting, no params)
  unsupported   - no runner wired for this step
  error         - the runner failed to execute
"""

from __future__ import annotations

import re
import uuid
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests

from tools import which, _run

UA = "Prowl/0.1 (+security-testing)"


def _result(verdict, summary, evidence=""):
    return {"verdict": verdict, "summary": summary, "evidence": evidence}


# ---- reflection check (reflected-XSS precondition) ----

def reflection_check(url):
    p = urlparse(url)
    params = parse_qs(p.query)
    if not params:
        return _result("inconclusive", "This URL has no query parameters to test.")
    marker = "prowl" + uuid.uuid4().hex[:8]
    reflected = []
    for name in params:
        probe = {k: v[:] for k, v in params.items()}
        probe[name] = [marker]
        test_url = urlunparse(p._replace(query=urlencode(probe, doseq=True)))
        try:
            r = requests.get(test_url, timeout=15, headers={"User-Agent": UA})
        except requests.RequestException:
            continue
        if marker in r.text:
            reflected.append(name)
    if reflected:
        return _result(
            "present",
            f"The value of {', '.join(reflected)} comes back unencoded in the page. "
            "That is the precondition for reflected cross-site scripting; the next step is to try an actual script payload.",
            f"Injected marker {marker} was echoed in the response for: {', '.join(reflected)}.",
        )
    return _result(
        "not_present",
        "None of the parameters were reflected unencoded, so reflected XSS through them is unlikely here.",
        f"Marker {marker} did not appear in any response.",
    )


# ---- SQL injection via sqlmap ----

def sqli_param(url):
    if not which("sqlmap"):
        return _result("inconclusive", "sqlmap is not installed in this engine.")
    code, out, err = _run(
        ["sqlmap", "-u", url, "--batch", "--level=1", "--risk=1", "--smart",
         "--technique=BEU", "--disable-coloring", "--flush-session",
         "--timeout=10", "--retries=1"],
        timeout=240,
    )
    text = (out or "") + "\n" + (err or "")
    excerpt = _excerpt(text)
    if re.search(r"is vulnerable|appears to be injectable|identified the following injection point", text, re.I):
        return _result(
            "present",
            "sqlmap found a SQL injection point: the parameter reaches the database unsafely. "
            "This is a confirmed, high-impact finding, verify and fix it.",
            excerpt,
        )
    if re.search(r"do not(?: seem to)? (?:appear to )?be injectable|all tested parameters.*not.*injectable", text, re.I):
        return _result(
            "not_present",
            "sqlmap tested the parameters and did not find SQL injection here.",
            excerpt,
        )
    return _result(
        "inconclusive",
        "sqlmap ran but could not decide. The target may filter or rate-limit the probes.",
        excerpt,
    )


def _excerpt(text, limit=1400):
    lines = [l for l in text.splitlines() if l.strip()]
    keep = [l for l in lines if re.search(r"parameter|inject|vulnerable|payload|type:|title:|back-end|DBMS", l, re.I)]
    chosen = keep or lines[-20:]
    out = "\n".join(chosen)
    return out[:limit]


# ---- dispatch ----

RUNNERS = {
    ("query_param", "reflection_check"): reflection_check,
    ("query_param", "sqli_param"): sqli_param,
}


def runnable_now():
    """Which (finding_type, attack_id) steps can run given the installed tools."""
    caps = [("query_param", "reflection_check")]  # pure Python, always available
    if which("sqlmap"):
        caps.append(("query_param", "sqli_param"))
    return caps


def run_test(finding_type, attack_id, url):
    fn = RUNNERS.get((finding_type, attack_id))
    if not fn:
        return _result("unsupported", "This test is not wired yet.")
    if not url or not url.startswith("http"):
        return _result("error", "No valid target URL for this test.")
    try:
        return fn(url)
    except Exception as exc:  # a runner must never crash the request
        return _result("error", "The test could not run.", str(exc))
