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


def _result(verdict, summary, evidence="", **extra):
    out = {"verdict": verdict, "summary": summary, "evidence": evidence}
    out.update(extra)
    return out


# Plain-language guidance attached to a confirmed verdict: what the hole lets an
# attacker do, and how to close it. Keyed by weakness kind, not by runner, so
# several runners can share the same advice.
GUIDANCE = {
    "sqli": {
        "severity": "Critical",
        "impact": (
            "Anyone can talk straight to the database through this entry point: "
            "read every account and password, sign in without a valid password, "
            "or change and delete data."
        ),
        "fix": (
            "Use parameterised queries (prepared statements) so a submitted value "
            "can never change the SQL. Never build the query by pasting the input "
            "into the string. An ORM or the database driver's binding API does this "
            "for you."
        ),
    },
    "xss": {
        "severity": "High",
        "impact": (
            "An attacker can make a victim's browser run their script through a "
            "crafted link: steal the session, act as the victim, or deface the page."
        ),
        "fix": (
            "HTML-encode user input on output so the browser shows it as text, not "
            "markup. Add a Content-Security-Policy header as a second layer."
        ),
    },
    "xss_precondition": {
        "severity": "Low",
        "impact": (
            "Not a confirmed hole yet: the input is echoed back unencoded, which is "
            "the precondition for cross-site scripting. Run the XSS step to confirm."
        ),
        "fix": (
            "If the XSS step confirms it, HTML-encode this input wherever it is "
            "printed back into the page."
        ),
    },
    "exposure": {
        "severity": "Info",
        "impact": (
            "Not a flaw on its own: this login/admin page is simply reachable from "
            "outside, so it is a valid door for the credential attacks below."
        ),
        "fix": (
            "Add rate-limiting and multi-factor authentication, and restrict the "
            "admin area to trusted networks where you can."
        ),
    },
}


# ---- reflection check (reflected-XSS precondition) ----

def reflection_check(url, probe=None):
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
            **GUIDANCE["xss_precondition"],
        )
    return _result(
        "not_present",
        "None of the parameters were reflected unencoded, so reflected XSS through them is unlikely here.",
        f"Marker {marker} did not appear in any response.",
    )


# ---- reflected XSS probe ----

def xss_param(url, probe=None):
    p = urlparse(url)
    params = parse_qs(p.query)
    if not params:
        return _result("inconclusive", "This URL has no query parameters to test.")
    token = "prowl" + uuid.uuid4().hex[:6]
    payload = f'"><{token}>'
    unencoded, encoded = [], []
    for name in params:
        probe = {k: v[:] for k, v in params.items()}
        probe[name] = [payload]
        test_url = urlunparse(p._replace(query=urlencode(probe, doseq=True)))
        try:
            r = requests.get(test_url, timeout=15, headers={"User-Agent": UA})
        except requests.RequestException:
            continue
        if f"<{token}>" in r.text:
            unencoded.append(name)
        elif f"&lt;{token}&gt;" in r.text or token in r.text:
            encoded.append(name)
    if unencoded:
        return _result(
            "present",
            f"A script-like payload injected into {', '.join(unencoded)} comes back in the page with its tags intact. "
            "That is a strong sign of cross-site scripting: the input is not being escaped.",
            f"Payload {payload} was reflected unencoded for: {', '.join(unencoded)}.",
            **GUIDANCE["xss"],
        )
    if encoded:
        return _result(
            "not_present",
            "The payload was reflected but safely encoded, so the page escapes its output here. XSS is unlikely through these parameters.",
            f"Marker {token} appeared only in encoded form.",
        )
    return _result(
        "not_present",
        "The payload was not reflected, so reflected XSS through these parameters is unlikely here.",
        f"Payload {payload} did not appear in any response.",
    )


# ---- login/admin exposure check ----

def exposure_check(url, probe=None):
    try:
        r = requests.get(url, timeout=15, headers={"User-Agent": UA}, allow_redirects=True)
    except requests.RequestException as exc:
        return _result("inconclusive", "Could not reach the endpoint.", str(exc))
    code = r.status_code
    if code < 400:
        return _result(
            "present",
            f"The login/admin page is reachable from outside (HTTP {code}). It is a valid entry point for the "
            "credential attacks below; the key defenses to check next are rate-limiting and multi-factor authentication.",
            f"GET {url} -> {code}, final URL {r.url}",
            **GUIDANCE["exposure"],
        )
    return _result(
        "not_present",
        f"The endpoint is not openly reachable (HTTP {code}); it may be protected, restricted or moved.",
        f"GET {url} -> {code}",
    )


# ---- SQL injection via sqlmap ----

def sqli_param(url, probe=None):
    if not which("sqlmap"):
        return _result("inconclusive", "sqlmap is not installed in this engine.")
    level = (probe or {}).get("_level", 2)
    code, out, err = _run(
        ["sqlmap", "-u", url, "--batch", f"--level={level}", f"--risk={_risk(level)}", "--smart",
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
            **GUIDANCE["sqli"],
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


# ---- SQL injection on a form's fields via sqlmap ----

SUBMIT_HINT = re.compile(r"submit|button", re.I)

# Map the user-chosen depth to sqlmap level and risk. Risk 3 unlocks OR-based
# payloads (needed for auth-bypass style forms) but is aggressive, so it is reserved
# for the deeper settings the user opts into.
_RISK_FOR_LEVEL = {1: 1, 2: 1, 3: 2, 4: 3, 5: 3}


def _risk(level):
    return _RISK_FOR_LEVEL.get(int(level), 2)


def form_sqli(url, probe=None):
    if not which("sqlmap"):
        return _result("inconclusive", "sqlmap is not installed in this engine.")
    probe = probe or {}
    action = probe.get("action") or probe.get("page")
    if not action or not str(action).startswith("http"):
        return _result("error", "No action URL for this form.")
    method = (probe.get("method") or "get").lower()
    fields = probe.get("fields") or []
    level = probe.get("_level", 2)

    # Build a concrete submission: keep every field present (so routers like `page`
    # and the submit button still make the query run), give each a benign value, and
    # tell sqlmap to inject only the real input fields, not the router or the button.
    pa = urlparse(action)
    data = {k: (v[0] if v else "1") for k, v in parse_qs(pa.query).items()}
    for f in fields:
        data.setdefault(f, "1")
    base = urlunparse(pa._replace(query=""))

    testable = [f for f in fields if not SUBMIT_HINT.search(f) and f.lower() != "page"]
    if not testable:
        testable = [f for f in fields if not SUBMIT_HINT.search(f)]
    if not testable:
        return _result("inconclusive", "This form has no input field to test (only buttons).")

    cmd = ["sqlmap", "--batch", f"--level={level}", f"--risk={_risk(level)}", "--technique=BEU",
           "--disable-coloring", "--flush-session", "--timeout=10", "--retries=1",
           "-p", ",".join(testable)]
    if method == "post":
        cmd += ["-u", base, "--data", urlencode(data)]
    else:
        cmd += ["-u", base + "?" + urlencode(data)]

    code, out, err = _run(cmd, timeout=300)
    text = (out or "") + "\n" + (err or "")
    excerpt = _excerpt(text)
    if re.search(r"is vulnerable|appears to be injectable|identified the following injection point", text, re.I):
        return _result(
            "present",
            "sqlmap found a SQL injection point in this form: one of its fields reaches the database unsafely. "
            "A confirmed, high-impact finding.",
            excerpt,
            **GUIDANCE["sqli"],
        )
    if re.search(r"do not(?: seem to)? (?:appear to )?be injectable|all tested.*not.*injectable|no parameter", text, re.I):
        return _result(
            "not_present",
            "sqlmap tested the form's fields and did not find SQL injection here.",
            excerpt,
        )
    return _result(
        "inconclusive",
        "sqlmap ran on the form but could not decide (the page may filter input, or the form was not testable).",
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
    ("query_param", "xss_param"): xss_param,
    ("query_param", "sqli_param"): sqli_param,
    ("admin_endpoint", "exposure_check"): exposure_check,
    ("form", "sqli_fields"): form_sqli,
    ("login_form", "sqli_auth_bypass"): form_sqli,
}


def runnable_now():
    """Which (finding_type, attack_id) steps can run given the installed tools."""
    caps = [
        ("query_param", "reflection_check"),  # pure Python, always available
        ("query_param", "xss_param"),
        ("admin_endpoint", "exposure_check"),
    ]
    if which("sqlmap"):
        caps += [
            ("query_param", "sqli_param"),
            ("form", "sqli_fields"),
            ("login_form", "sqli_auth_bypass"),
        ]
    return caps


def run_test(finding_type, attack_id, url, probe=None, level=2):
    fn = RUNNERS.get((finding_type, attack_id))
    if not fn:
        return _result("unsupported", "This test is not wired yet.")
    opts = dict(probe or {})
    opts["_level"] = max(1, min(5, int(level or 2)))  # sqlmap level, clamped 1-5
    try:
        return fn(url, opts)
    except Exception as exc:  # a runner must never crash the request
        return _result("error", "The test could not run.", str(exc))
