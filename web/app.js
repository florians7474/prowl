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
}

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
