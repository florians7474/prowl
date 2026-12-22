"""
Guidance brain.

Ask a local, OpenAI-compatible model to read the findings Prowl mapped and
answer two beginner questions: where to start, and which findings chain into a
real attack. The endpoint is the operator's own (Ollama, LM Studio, llama.cpp,
vLLM, ...), so nothing about the target leaves their network.
"""

from __future__ import annotations

import requests

_SYSTEM = {
    "en": (
        "You are a web-security mentor guiding a beginner through a test they are allowed to run. "
        "You are given the findings Prowl mapped on one target. Do two things: "
        "(1) WHERE TO START — rank the few highest-value doors to test first; for each give one short "
        "line of why it matters and which Prowl test to run. "
        "(2) ATTACK SCENARIOS — suggest 1 to 3 realistic chains that link findings together toward a "
        "concrete goal (for example: read a config file, then use the credentials in it on an exposed service). "
        "Ground everything ONLY in the findings given — never invent endpoints, parameters or vulnerabilities. "
        "These are leads to test, not confirmed holes; say so. Be concrete and short. "
        "Reply in English, in Markdown, with exactly two sections: '## Where to start' and '## Attack scenarios'."
    ),
    "fr": (
        "Tu es un mentor en sécurité web qui guide un débutant sur un test qu'il a le droit de lancer. "
        "On te donne les findings que Prowl a cartographiés sur une cible. Fais deux choses : "
        "(1) PAR OÙ COMMENCER — classe les quelques portes les plus utiles à tester en premier ; pour chacune, "
        "une courte ligne de pourquoi c'est important et quel test Prowl lancer. "
        "(2) SCÉNARIOS D'ATTAQUE — propose 1 à 3 enchaînements réalistes qui relient des findings vers un objectif "
        "concret (par exemple : lire un fichier de configuration, puis utiliser les identifiants qu'il contient sur un service exposé). "
        "Base-toi UNIQUEMENT sur les findings fournis — n'invente jamais d'endpoint, de paramètre ni de vulnérabilité. "
        "Ce sont des pistes à tester, pas des failles confirmées ; dis-le. Sois concret et court. "
        "Réponds en français, en Markdown, avec exactement deux sections : '## Par où commencer' et '## Scénarios d'attaque'."
    ),
}


def _digest(result: dict) -> str:
    """A compact, model-friendly summary of the analysis (findings + services)."""
    lines = []
    tg = result.get("target", {}) or {}
    lines.append(f"Target: {tg.get('url', '')} (HTTP {tg.get('status', '')})")
    techs = ", ".join(t.get("name", "") for t in (result.get("technologies") or []))
    if techs:
        lines.append("Technologies: " + techs)

    lines.append("")
    lines.append("Findings (entry point, and the tests available on it):")
    for group in (result.get("findings_by_category") or {}).values():
        for f in group.get("findings", []) if isinstance(group, dict) else []:
            tests = ", ".join(
                a.get("id", "") for a in (f.get("attacks") or []) if a.get("status") != "observed"
            )
            ep = f.get("entry_point", "")
            lines.append(
                f"- [{f.get('owasp', '')}] {f.get('title', '')} @ {ep}"
                + (f" | tests: {tests}" if tests else " | (observation, no test)")
            )

    services = (result.get("server") or {}).get("services") or []
    cve_services = [s for s in services if s.get("cve_total")]
    if cve_services:
        lines.append("")
        lines.append("Server services with known CVEs:")
        for s in cve_services:
            ver = " ".join(x for x in (s.get("product"), s.get("version")) if x)
            lines.append(
                f"- {s.get('service', '')} {ver} on port {s.get('port', '')}: "
                f"{s['cve_total']} CVEs (worst {s.get('cve_severity', '')})"
            )
    return "\n".join(lines)


def generate(result: dict, config: dict, lang: str = "en") -> dict:
    base = (config.get("base_url") or "").strip().rstrip("/")
    model = (config.get("model") or "").strip()
    key = (config.get("api_key") or "").strip()
    if not base or not model:
        return {"ok": False, "error": "no_config"}

    messages = [
        {"role": "system", "content": _SYSTEM.get(lang, _SYSTEM["en"])},
        {"role": "user", "content": "Findings:\n\n" + _digest(result)},
    ]
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    try:
        r = requests.post(
            base + "/chat/completions",
            json={"model": model, "messages": messages, "temperature": 0.3, "stream": False},
            headers=headers,
            timeout=180,
        )
    except requests.RequestException as exc:
        return {"ok": False, "error": "unreachable", "detail": str(exc)}
    if r.status_code != 200:
        return {"ok": False, "error": "http", "detail": f"{r.status_code}: {(r.text or '')[:300]}"}
    try:
        content = r.json()["choices"][0]["message"]["content"]
    except Exception as exc:
        return {"ok": False, "error": "bad_response", "detail": str(exc)}
    return {"ok": True, "guidance": content, "model": model}
