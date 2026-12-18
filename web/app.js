"use strict";

const form = document.getElementById("target-form");
const input = document.getElementById("target-url");
const button = document.getElementById("analyze-btn");
const statusEl = document.getElementById("status");
const summaryEl = document.getElementById("summary");
const tilesEl = document.getElementById("tiles");
const detailEl = document.getElementById("detail");
const progressEl = document.getElementById("progress");

// ---- i18n ----
const I18N = window.PROWL_I18N || { en: { ui: {} }, fr: { ui: {} } };
let LANG = (() => { try { return localStorage.getItem("prowl_lang") || "en"; } catch (e) { return "en"; } })();

function t(key, ...args) {
  const cur = I18N[LANG] && I18N[LANG].ui ? I18N[LANG].ui[key] : undefined;
  const en = I18N.en && I18N.en.ui ? I18N.en.ui[key] : undefined;
  const v = cur !== undefined ? cur : en;
  if (v === undefined) return key;
  return typeof v === "function" ? v(...args) : v;
}
function owaspField(cid, meta, field) {
  if (LANG === "fr" && I18N.fr.owasp && I18N.fr.owasp[cid] && I18N.fr.owasp[cid][field] !== undefined) {
    return I18N.fr.owasp[cid][field];
  }
  return meta[field];
}
function attackField(a, field) {
  if (LANG === "fr" && I18N.fr.attacks && I18N.fr.attacks[a.id] && I18N.fr.attacks[a.id][field] !== undefined) {
    return I18N.fr.attacks[a.id][field];
  }
  return a[field];
}
function applyStaticI18n() {
  document.querySelectorAll("[data-i18n]").forEach((n) => { n.textContent = t(n.getAttribute("data-i18n")); });
  document.querySelectorAll("[data-i18n-ph]").forEach((n) => { n.setAttribute("placeholder", t(n.getAttribute("data-i18n-ph"))); });
}
function updateLangButtons() {
  document.querySelectorAll(".lang-btn").forEach((b) => {
    b.classList.toggle("active", b.getAttribute("data-lang") === LANG);
  });
}
function setLang(lang) {
  LANG = lang;
  try { localStorage.setItem("prowl_lang", lang); } catch (e) {}
  document.documentElement.lang = lang;
  updateLangButtons();
  applyStaticI18n();
  renderTiles();
  renderDetail();
  if (lastData) renderSummary(lastData);
}

function scanPhases() {
  return [t("phase_fetch"), t("phase_fingerprint"), t("phase_crawl"), t("phase_nuclei"), t("phase_map")];
}
let phaseTimer = null;
let elapsedTimer = null;
let lastData = null;

function startScanning() {
  progressEl.classList.add("on");
  statusEl.classList.remove("error");
  statusEl.classList.add("scanning");
  button.textContent = t("analyzing");
  const start = Date.now();
  const phases = scanPhases();
  let i = 0;
  statusEl.textContent = phases[0];
  phaseTimer = setInterval(() => {
    if (i < phases.length - 1) {
      i += 1;
      statusEl.textContent = phases[i];
    }
  }, 3500);
  // Once the scripted phases are done the tool scans are still running, so show an
  // honest elapsed timer instead of a label that looks frozen.
  elapsedTimer = setInterval(() => {
    if (i >= phases.length - 1) {
      const s = Math.round((Date.now() - start) / 1000);
      statusEl.textContent = t("tool_scans", s);
    }
  }, 1000);
}

function stopScanning() {
  progressEl.classList.remove("on");
  statusEl.classList.remove("scanning");
  button.textContent = t("analyze");
  if (phaseTimer) {
    clearInterval(phaseTimer);
    phaseTimer = null;
  }
  if (elapsedTimer) {
    clearInterval(elapsedTimer);
    elapsedTimer = null;
  }
}

const CATEGORY_ORDER = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"];

let owaspMeta = {};
let grouped = {};        // cid -> { category, findings }
let selected = null;     // currently open category id
let CAPS = new Set();    // "finding_type|attack_id" that can be tested live
let INTRUDER_OK = false; // whether ffuf is installed (gates the Intruder button)

async function loadIntruderAvailable() {
  try {
    const res = await fetch("/api/intruder-available");
    INTRUDER_OK = !!(await res.json()).available;
  } catch (e) {
    INTRUDER_OK = false;
  }
}

async function loadCapabilities() {
  try {
    const res = await fetch("/api/capabilities");
    const data = await res.json();
    CAPS = new Set((data.runnable || []).map((c) => c.finding_type + "|" + c.attack_id));
  } catch (e) {
    CAPS = new Set();
  }
}

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

// Load the OWASP catalog up front so the ten tiles render before any scan.
async function loadCatalog() {
  try {
    const res = await fetch("/api/catalog");
    const data = await res.json();
    owaspMeta = data.owasp || {};
    grouped = {};
    for (const cid of CATEGORY_ORDER) {
      if (owaspMeta[cid]) grouped[cid] = { category: owaspMeta[cid], findings: [] };
    }
    renderTiles();
  } catch (e) {
    statusEl.textContent = t("catalog_error");
  }
}

function renderTiles() {
  tilesEl.innerHTML = "";
  for (const cid of CATEGORY_ORDER) {
    const entry = grouped[cid];
    if (!entry) continue;
    const count = entry.findings.length;

    const tile = el("button", "tile");
    tile.type = "button";
    if (count) tile.classList.add("has");
    if (selected === cid) tile.classList.add("active");

    tile.appendChild(el("span", "tile-id", cid));
    tile.appendChild(el("span", "tile-short", owaspField(cid, entry.category, "short") || owaspField(cid, entry.category, "name")));
    const badge = el("span", "tile-count", count ? String(count) : "0");
    tile.appendChild(badge);

    tile.addEventListener("click", () => {
      selected = selected === cid ? null : cid;
      renderTiles();
      renderDetail();
    });
    tilesEl.appendChild(tile);
  }
}

function renderDetail() {
  if (!selected || !grouped[selected]) {
    detailEl.classList.add("hidden");
    detailEl.innerHTML = "";
    return;
  }
  const entry = grouped[selected];
  const meta = entry.category;
  detailEl.classList.remove("hidden");
  detailEl.innerHTML = "";

  const head = el("div", "detail-head");
  head.appendChild(el("span", "detail-id", meta.id));
  head.appendChild(el("span", "detail-name", owaspField(selected, meta, "name")));
  detailEl.appendChild(head);
  detailEl.appendChild(el("div", "detail-summary", owaspField(selected, meta, "summary")));

  if (!entry.findings.length) {
    detailEl.appendChild(el("div", "empty", t("no_findings")));
  } else {
    for (const f of entry.findings) detailEl.appendChild(buildFinding(f));
  }
}

// A finding's title/description, in the current language when the backend
// supplied a French variant (generated nuclei titles have none → English).
function findingText(f, field) {
  const fr = f[field + "_fr"];
  return (LANG === "fr" && fr) ? fr : f[field];
}

function buildFinding(f) {
  const wrap = el("div", "finding");

  const head = el("div", "finding-head");
  const titleBox = el("div");
  titleBox.appendChild(el("div", "finding-title", findingText(f, "title")));
  titleBox.appendChild(el("div", "finding-entry", f.entry_point));
  head.appendChild(titleBox);
  head.addEventListener("click", () => wrap.classList.toggle("open"));
  wrap.appendChild(head);

  const body = el("div", "finding-body");
  body.appendChild(el("div", "finding-desc", findingText(f, "description")));
  if (f.evidence) body.appendChild(el("div", "finding-ev", f.evidence));

  // Repeater: only for findings that map to a real HTTP request.
  const req0 = requestFromFinding(f);
  if (req0) {
    const rpBtn = el("button", "repeater-open", t("send_to_repeater"));
    rpBtn.type = "button";
    rpBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      openRepeater(req0);
    });
    body.appendChild(rpBtn);
  }

  if (f.attacks && f.attacks.length) {
    body.appendChild(el("div", "steps-label", t("steps_label")));
    f.attacks.forEach((a, i) => body.appendChild(buildStep(a, i + 1, f.type, f.entry_point, f.probe)));
  }
  wrap.appendChild(body);
  return wrap;
}

function buildStep(a, num, ftype, entryPoint, probe) {
  const step = el("div", "step");
  step.appendChild(el("span", "step-num", String(num)));

  const main = el("div", "step-main");
  const top = el("div", "step-top");
  top.appendChild(el("span", "step-name", attackField(a, "name")));
  top.appendChild(el("span", "noise " + a.noise, t("noise_" + a.noise)));

  const hasTarget = /^https?:/.test(entryPoint || "") || (probe && (probe.page || probe.target));
  const runnable = a.status !== "observed" && CAPS.has(ftype + "|" + a.id) && hasTarget;
  if (runnable) {
    const btn = el("button", "test-btn", t("test"));
    btn.addEventListener("click", () => runTest(btn, main, ftype, a, entryPoint, probe));
    top.appendChild(btn);
  } else {
    const runBtn = el("button", "step-run", a.status === "observed" ? t("observed") : t("planned"));
    runBtn.disabled = true;
    runBtn.title = a.status === "observed" ? t("title_observed") : t("title_planned");
    top.appendChild(runBtn);
  }

  main.appendChild(top);
  main.appendChild(el("div", "step-exp", attackField(a, "explanation")));
  step.appendChild(main);
  return step;
}

function verdictLabel(v) {
  return t("v_" + (v || "result"));
}

async function runTest(btn, main, ftype, a, url, probe) {
  btn.disabled = true;
  btn.textContent = t("testing");
  btn.classList.add("testing");
  const old = main.querySelector(".test-result");
  if (old) old.remove();

  let data;
  try {
    const res = await fetch("/api/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        finding_type: ftype,
        attack_id: a.id,
        url,
        probe: probe || null,
        level: parseInt((document.getElementById("sql-level") || {}).value || "2", 10),
        lang: LANG,
      }),
    });
    data = await res.json();
  } catch (err) {
    data = { verdict: "error", summary: t("engine_unreachable") + err.message, evidence: "" };
  } finally {
    btn.disabled = false;
    btn.textContent = t("test");
    btn.classList.remove("testing");
  }
  main.appendChild(renderTestResult(data));
}

function renderTestResult(data) {
  const box = el("div", "test-result " + (data.verdict || "error"));

  const head = el("div", "tr-head");
  head.appendChild(el("span", "tr-verdict", verdictLabel(data.verdict)));
  if (data.severity) {
    const sv = data.severity.toLowerCase();
    head.appendChild(el("span", "tr-sev sev-" + sv, t("sev_" + sv)));
  }
  box.appendChild(head);

  box.appendChild(el("div", "tr-summary", data.summary || ""));

  if (data.impact) {
    const imp = el("div", "tr-block");
    imp.appendChild(el("div", "tr-block-label", t("block_impact")));
    imp.appendChild(el("div", "tr-block-text", data.impact));
    box.appendChild(imp);
  }
  if (data.fix) {
    const fix = el("div", "tr-block tr-fix");
    fix.appendChild(el("div", "tr-block-label", t("block_fix")));
    fix.appendChild(el("div", "tr-block-text", data.fix));
    box.appendChild(fix);
  }

  if (data.reproduce) {
    const rep = el("div", "tr-block tr-repro");
    rep.appendChild(el("div", "tr-block-label", t("block_repro")));
    if (data.explain) rep.appendChild(el("div", "tr-block-text", data.explain));
    const cmd = el("code", "tr-cmd", data.reproduce);
    rep.appendChild(cmd);
    box.appendChild(rep);
  }

  if (data.evidence) {
    const det = el("details", "tr-log");
    det.appendChild(el("summary", null, t("block_log")));
    det.appendChild(el("pre", "tr-ev", data.evidence));
    box.appendChild(det);
  }
  return box;
}

// ---- Repeater ----

// Build an editable HTTP request from a finding, or null if it has no HTTP entry.
function requestFromFinding(f) {
  const probe = f.probe || {};
  const headers = "User-Agent: Prowl/0.1";

  if (probe.action && Array.isArray(probe.fields) && probe.fields.length) {
    const method = (probe.method || "get").toUpperCase();
    const qi = probe.action.indexOf("?");
    const base = qi >= 0 ? probe.action.slice(0, qi) : probe.action;
    const urlParams = new URLSearchParams(qi >= 0 ? probe.action.slice(qi + 1) : "");
    const formParams = new URLSearchParams();
    probe.fields.forEach((fn) => {
      if (urlParams.has(fn)) return; // a URL-side param (router like page) stays in the URL
      formParams.append(fn, "1");
    });
    if (method === "GET") {
      probe.fields.forEach((fn) => { if (!urlParams.has(fn)) urlParams.append(fn, "1"); });
      const qs = urlParams.toString();
      return { method, url: qs ? base + "?" + qs : base, body: "", headers };
    }
    const qs = urlParams.toString();
    return { method, url: qs ? base + "?" + qs : base, body: formParams.toString(), headers };
  }

  if (/^https?:/.test(f.entry_point || "")) {
    return { method: "GET", url: f.entry_point, body: "", headers };
  }
  return null;
}

function openRepeater(req) {
  document.getElementById("rp-method").value = req.method || "GET";
  document.getElementById("rp-url").value = req.url || "";
  document.getElementById("rp-headers").value = req.headers || "";
  document.getElementById("rp-body").value = req.body || "";
  document.getElementById("rp-status").textContent = "";
  document.getElementById("rp-status").className = "rp-status";
  document.getElementById("rp-out").textContent = "";
  document.getElementById("repeater").classList.remove("hidden");
}

function closeRepeater() {
  document.getElementById("repeater").classList.add("hidden");
}

async function sendRepeater() {
  const btn = document.getElementById("rp-send");
  const statusEl2 = document.getElementById("rp-status");
  const out = document.getElementById("rp-out");
  btn.disabled = true;
  btn.textContent = t("rp_sending");
  statusEl2.textContent = "";
  statusEl2.className = "rp-status";
  out.textContent = "";
  try {
    const res = await fetch("/api/repeat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: document.getElementById("rp-method").value,
        url: document.getElementById("rp-url").value.trim(),
        headers: document.getElementById("rp-headers").value,
        body: document.getElementById("rp-body").value,
      }),
    });
    const data = await res.json();
    if (!data.ok) {
      statusEl2.textContent = data.error || t("rp_failed");
      statusEl2.classList.add("err");
      return;
    }
    const cls = data.status >= 500 ? "s5" : data.status >= 400 ? "s4" : data.status >= 300 ? "s3" : "s2";
    statusEl2.classList.add(cls);
    statusEl2.textContent = `${data.status} ${data.reason} · ${data.size} bytes · ${data.elapsed_ms} ms`;
    const hdrs = Object.entries(data.headers || {}).map(([k, v]) => `${k}: ${v}`).join("\n");
    out.textContent = hdrs + "\n\n" + (data.body || "") + (data.truncated ? "\n\n" + t("truncated") : "");
  } catch (err) {
    statusEl2.textContent = t("engine_unreachable") + err.message;
    statusEl2.classList.add("err");
  } finally {
    btn.disabled = false;
    btn.textContent = t("rp_send");
  }
}

document.getElementById("rp-close").addEventListener("click", closeRepeater);
document.getElementById("rp-send").addEventListener("click", sendRepeater);
document.getElementById("repeater").addEventListener("click", (e) => {
  if (e.target.id === "repeater") closeRepeater(); // click the backdrop to close
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") { closeRepeater(); closeIntruder(); }
});

function renderSummary(data) {
  summaryEl.classList.remove("hidden");
  summaryEl.innerHTML = "";
  const tg = data.target;
  summaryEl.appendChild(el("h2", null, tg.final_url || tg.url));
  const active = (data.stats.tools && Object.values(data.stats.tools).filter(Boolean).length) || 0;
  const engine = data.stats.tech_engine === "webanalyze" ? "webanalyze" : t("meta_baseline");
  const noise = t("noise_" + data.stats.analysis_noise);
  const used = (data.stats.tools_used && data.stats.tools_used.length)
    ? ` · ${t("meta_using")} ${data.stats.tools_used.join(", ")}`
    : "";
  summaryEl.appendChild(el("div", "meta",
    `${t("meta_status")} ${tg.status} · ${tg.scheme} · ${data.stats.findings} ${t("meta_findings")} · ${t("meta_noise")}: ${noise} · ${t("meta_detection")}: ${engine} · ${active} ${t("meta_tools_active")}${used}`));

  if (data.technologies && data.technologies.length) {
    const chips = el("div", "chips");
    for (const tech of data.technologies) {
      const chip = el("span", "chip");
      chip.appendChild(document.createTextNode(tech.name + " "));
      if (tech.version) chip.appendChild(el("span", "ver", tech.version));
      chips.appendChild(chip);
    }
    summaryEl.appendChild(chips);
  }

  // Intruder entry point: fuzz for hidden paths on this host.
  if (INTRUDER_OK) {
    let origin = "";
    try { origin = new URL(tg.final_url || tg.url).origin; } catch (e) { origin = ""; }
    if (origin) {
      const fuzzBtn = el("button", "intruder-open", t("fuzz_paths"));
      fuzzBtn.type = "button";
      fuzzBtn.addEventListener("click", () => openIntruder(origin + "/FUZZ"));
      summaryEl.appendChild(fuzzBtn);
    }
  }
}

// ---- Intruder ----

function openIntruder(url) {
  document.getElementById("in-url").value = url || "";
  document.getElementById("in-words").value = "";
  document.getElementById("in-status").textContent = "";
  document.getElementById("in-status").className = "rp-status";
  document.getElementById("in-results").innerHTML = "";
  document.getElementById("intruder").classList.remove("hidden");
}

function closeIntruder() {
  document.getElementById("intruder").classList.add("hidden");
}

async function runIntruder() {
  const btn = document.getElementById("in-run");
  const st = document.getElementById("in-status");
  const box = document.getElementById("in-results");
  btn.disabled = true;
  btn.textContent = t("in_running");
  st.textContent = t("in_fuzzing");
  st.className = "rp-status";
  box.innerHTML = "";
  try {
    const res = await fetch("/api/intrude", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: document.getElementById("in-url").value.trim(),
        words: document.getElementById("in-words").value,
      }),
    });
    const data = await res.json();
    if (!data.ok) {
      st.textContent = data.error || t("in_failed");
      st.classList.add("err");
      return;
    }
    st.textContent = t("in_tried", data.tried, data.hits.length);
    if (!data.hits.length) {
      box.appendChild(el("div", "in-empty", t("in_empty")));
      return;
    }
    const table = el("div", "in-table");
    const head = el("div", "in-hit in-hit-head");
    head.appendChild(el("span", "in-payload", t("in_payload")));
    head.appendChild(el("span", "in-code", t("in_status")));
    head.appendChild(el("span", "in-size", t("in_size")));
    table.appendChild(head);
    for (const h of data.hits) {
      const row = el("div", "in-hit");
      const cls = h.status >= 500 ? "s5" : h.status >= 400 ? "s4" : h.status >= 300 ? "s3" : "s2";
      row.appendChild(el("span", "in-payload", h.payload));
      row.appendChild(el("span", "in-code " + cls, String(h.status)));
      row.appendChild(el("span", "in-size", String(h.length)));
      table.appendChild(row);
    }
    box.appendChild(table);
  } catch (err) {
    st.textContent = t("engine_unreachable") + err.message;
    st.classList.add("err");
  } finally {
    btn.disabled = false;
    btn.textContent = t("in_run");
  }
}

document.getElementById("in-close").addEventListener("click", closeIntruder);
document.getElementById("in-run").addEventListener("click", runIntruder);
document.getElementById("intruder").addEventListener("click", (e) => {
  if (e.target.id === "intruder") closeIntruder();
});

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = input.value.trim();
  if (!url) return;

  button.disabled = true;
  summaryEl.classList.add("hidden");
  startScanning();

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();
    if (!data.ok) {
      statusEl.classList.add("error");
      statusEl.textContent = data.error || t("analysis_failed");
      return;
    }
    lastData = data;
    statusEl.textContent = t("done", data.stats.findings, data.stats.pages_fetched);
    renderSummary(data);
    grouped = data.findings_by_category || grouped;
    // Auto-open the first category that has findings.
    selected = CATEGORY_ORDER.find((cid) => grouped[cid] && grouped[cid].findings.length) || null;
    renderTiles();
    renderDetail();
  } catch (err) {
    stopScanning();
    statusEl.classList.add("error");
    statusEl.textContent = t("engine_unreachable") + err.message;
  } finally {
    stopScanning();
    button.disabled = false;
  }
});

// Language: apply the stored choice to the static UI and wire the two buttons.
document.documentElement.lang = LANG;
document.querySelectorAll(".lang-btn").forEach((b) => {
  b.addEventListener("click", () => setLang(b.getAttribute("data-lang")));
});
updateLangButtons();
applyStaticI18n();

loadCatalog();
loadCapabilities();
loadIntruderAvailable();
