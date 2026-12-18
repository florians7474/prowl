"use strict";

const form = document.getElementById("target-form");
const input = document.getElementById("target-url");
const button = document.getElementById("analyze-btn");
const statusEl = document.getElementById("status");
const summaryEl = document.getElementById("summary");
const tilesEl = document.getElementById("tiles");
const detailEl = document.getElementById("detail");
const progressEl = document.getElementById("progress");

const SCAN_PHASES = [
  "Fetching the target…",
  "Fingerprinting technologies…",
  "Crawling the site with katana…",
  "Running nuclei detections…",
  "Mapping findings to OWASP…",
];
let phaseTimer = null;
let elapsedTimer = null;

function startScanning() {
  progressEl.classList.add("on");
  statusEl.classList.remove("error");
  statusEl.classList.add("scanning");
  button.textContent = "Analyzing…";
  const start = Date.now();
  let i = 0;
  statusEl.textContent = SCAN_PHASES[0];
  phaseTimer = setInterval(() => {
    if (i < SCAN_PHASES.length - 1) {
      i += 1;
      statusEl.textContent = SCAN_PHASES[i];
    }
  }, 3500);
  // Once the scripted phases are done the tool scans are still running, so show an
  // honest elapsed timer instead of a label that looks frozen.
  elapsedTimer = setInterval(() => {
    if (i >= SCAN_PHASES.length - 1) {
      const s = Math.round((Date.now() - start) / 1000);
      statusEl.textContent = `Running tool scans (katana, nuclei)… ${s}s. This can take a minute or two.`;
    }
  }, 1000);
}

function stopScanning() {
  progressEl.classList.remove("on");
  statusEl.classList.remove("scanning");
  button.textContent = "Analyze";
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
    statusEl.textContent = "Could not load the category catalog.";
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
    tile.appendChild(el("span", "tile-short", entry.category.short || entry.category.name));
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
  head.appendChild(el("span", "detail-name", meta.name));
  detailEl.appendChild(head);
  detailEl.appendChild(el("div", "detail-summary", meta.summary));

  if (!entry.findings.length) {
    detailEl.appendChild(el("div", "empty", "No findings in this category yet. Analyze a target to populate it."));
  } else {
    for (const f of entry.findings) detailEl.appendChild(buildFinding(f));
  }
}

function buildFinding(f) {
  const wrap = el("div", "finding");

  const head = el("div", "finding-head");
  const titleBox = el("div");
  titleBox.appendChild(el("div", "finding-title", f.title));
  titleBox.appendChild(el("div", "finding-entry", f.entry_point));
  head.appendChild(titleBox);
  head.addEventListener("click", () => wrap.classList.toggle("open"));
  wrap.appendChild(head);

  const body = el("div", "finding-body");
  body.appendChild(el("div", "finding-desc", f.description));
  if (f.evidence) body.appendChild(el("div", "finding-ev", f.evidence));

  // Repeater: only for findings that map to a real HTTP request.
  const req0 = requestFromFinding(f);
  if (req0) {
    const rpBtn = el("button", "repeater-open", "Send to Repeater");
    rpBtn.type = "button";
    rpBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      openRepeater(req0);
    });
    body.appendChild(rpBtn);
  }

  if (f.attacks && f.attacks.length) {
    body.appendChild(el("div", "steps-label", "What a pentester tries, in order"));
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
  top.appendChild(el("span", "step-name", a.name));
  top.appendChild(el("span", "noise " + a.noise, a.noise));

  const hasTarget = /^https?:/.test(entryPoint || "") || (probe && (probe.page || probe.target));
  const runnable = a.status !== "observed" && CAPS.has(ftype + "|" + a.id) && hasTarget;
  if (runnable) {
    const btn = el("button", "test-btn", "Test");
    btn.addEventListener("click", () => runTest(btn, main, ftype, a, entryPoint, probe));
    top.appendChild(btn);
  } else {
    const runBtn = el("button", "step-run", a.status === "observed" ? "observed" : "planned");
    runBtn.disabled = true;
    runBtn.title = a.status === "observed"
      ? "Confirmed during analysis"
      : "Guided testing for this step is coming in a later version";
    top.appendChild(runBtn);
  }

  main.appendChild(top);
  main.appendChild(el("div", "step-exp", a.explanation));
  step.appendChild(main);
  return step;
}

const VERDICTS = {
  present: "Confirmed",
  not_present: "Not found",
  inconclusive: "Inconclusive",
  info: "Mapped",
  unsupported: "Not wired",
  error: "Error",
};

async function runTest(btn, main, ftype, a, url, probe) {
  btn.disabled = true;
  btn.textContent = "Testing…";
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
      }),
    });
    data = await res.json();
  } catch (err) {
    data = { verdict: "error", summary: "Could not reach the engine: " + err.message, evidence: "" };
  } finally {
    btn.disabled = false;
    btn.textContent = "Test";
    btn.classList.remove("testing");
  }
  main.appendChild(renderTestResult(data));
}

function renderTestResult(data) {
  const box = el("div", "test-result " + (data.verdict || "error"));

  const head = el("div", "tr-head");
  head.appendChild(el("span", "tr-verdict", VERDICTS[data.verdict] || "Result"));
  if (data.severity) {
    head.appendChild(el("span", "tr-sev sev-" + data.severity.toLowerCase(), data.severity));
  }
  box.appendChild(head);

  box.appendChild(el("div", "tr-summary", data.summary || ""));

  if (data.impact) {
    const imp = el("div", "tr-block");
    imp.appendChild(el("div", "tr-block-label", "What this lets an attacker do"));
    imp.appendChild(el("div", "tr-block-text", data.impact));
    box.appendChild(imp);
  }
  if (data.fix) {
    const fix = el("div", "tr-block tr-fix");
    fix.appendChild(el("div", "tr-block-label", "How to fix it"));
    fix.appendChild(el("div", "tr-block-text", data.fix));
    box.appendChild(fix);
  }

  if (data.reproduce) {
    const rep = el("div", "tr-block tr-repro");
    rep.appendChild(el("div", "tr-block-label", "Reproduce it yourself"));
    if (data.explain) rep.appendChild(el("div", "tr-block-text", data.explain));
    const cmd = el("code", "tr-cmd", data.reproduce);
    rep.appendChild(cmd);
    box.appendChild(rep);
  }

  if (data.evidence) {
    const det = el("details", "tr-log");
    det.appendChild(el("summary", null, "Technical log"));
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
  btn.textContent = "Sending…";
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
      statusEl2.textContent = data.error || "Request failed.";
      statusEl2.classList.add("err");
      return;
    }
    const cls = data.status >= 500 ? "s5" : data.status >= 400 ? "s4" : data.status >= 300 ? "s3" : "s2";
    statusEl2.classList.add(cls);
    statusEl2.textContent = `${data.status} ${data.reason} · ${data.size} bytes · ${data.elapsed_ms} ms`;
    const hdrs = Object.entries(data.headers || {}).map(([k, v]) => `${k}: ${v}`).join("\n");
    out.textContent = hdrs + "\n\n" + (data.body || "") + (data.truncated ? "\n\n[response truncated]" : "");
  } catch (err) {
    statusEl2.textContent = "Could not reach the engine: " + err.message;
    statusEl2.classList.add("err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Send";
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
  const t = data.target;
  summaryEl.appendChild(el("h2", null, t.final_url || t.url));
  const active = (data.stats.tools && Object.values(data.stats.tools).filter(Boolean).length) || 0;
  const engine = data.stats.tech_engine === "webanalyze" ? "webanalyze" : "baseline (no tools installed)";
  const used = (data.stats.tools_used && data.stats.tools_used.length)
    ? ` · using ${data.stats.tools_used.join(", ")}`
    : "";
  summaryEl.appendChild(el("div", "meta",
    `status ${t.status} · ${t.scheme} · ${data.stats.findings} finding(s) · noise: ${data.stats.analysis_noise} · detection: ${engine} · ${active} tool(s) active${used}`));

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
    try { origin = new URL(t.final_url || t.url).origin; } catch (e) { origin = ""; }
    if (origin) {
      const fuzzBtn = el("button", "intruder-open", "Fuzz for hidden paths");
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
  btn.textContent = "Running…";
  st.textContent = "Fuzzing… this fires many requests and can take a minute.";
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
      st.textContent = data.error || "Fuzzing failed.";
      st.classList.add("err");
      return;
    }
    st.textContent = `Tried ${data.tried} payloads · ${data.hits.length} hit(s) that stand out.`;
    if (!data.hits.length) {
      box.appendChild(el("div", "in-empty", "Nothing stood out. Try a bigger wordlist, or a different FUZZ position."));
      return;
    }
    const table = el("div", "in-table");
    const head = el("div", "in-hit in-hit-head");
    head.appendChild(el("span", "in-payload", "Payload"));
    head.appendChild(el("span", "in-code", "Status"));
    head.appendChild(el("span", "in-size", "Size"));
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
    st.textContent = "Could not reach the engine: " + err.message;
    st.classList.add("err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Run";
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
      statusEl.textContent = data.error || "Analysis failed.";
      return;
    }
    statusEl.textContent = `Done. ${data.stats.findings} door(s) to try across ${data.stats.pages_fetched} page(s) fetched.`;
    renderSummary(data);
    grouped = data.findings_by_category || grouped;
    // Auto-open the first category that has findings.
    selected = CATEGORY_ORDER.find((cid) => grouped[cid] && grouped[cid].findings.length) || null;
    renderTiles();
    renderDetail();
  } catch (err) {
    stopScanning();
    statusEl.classList.add("error");
    statusEl.textContent = "Could not reach the engine: " + err.message;
  } finally {
    stopScanning();
    button.disabled = false;
  }
});

loadCatalog();
loadCapabilities();
loadIntruderAvailable();
