"use strict";

const form = document.getElementById("target-form");
const input = document.getElementById("target-url");
const button = document.getElementById("analyze-btn");
const statusEl = document.getElementById("status");
const summaryEl = document.getElementById("summary");
const resultsEl = document.getElementById("results");

const CATEGORY_ORDER = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"];

let owaspMeta = {};

// Load the OWASP catalog up front so all ten categories render even before a scan.
async function loadCatalog() {
  try {
    const res = await fetch("/api/catalog");
    const data = await res.json();
    owaspMeta = data.owasp || {};
    renderEmptyCategories();
  } catch (e) {
    statusEl.textContent = "Could not load the category catalog.";
  }
}

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

function renderEmptyCategories() {
  resultsEl.innerHTML = "";
  for (const cid of CATEGORY_ORDER) {
    const meta = owaspMeta[cid];
    if (!meta) continue;
    resultsEl.appendChild(buildCategory(cid, meta, []));
  }
}

function buildCategory(cid, meta, findings) {
  const cat = el("div", "cat");

  const head = el("div", "cat-head");
  const caret = el("span", "caret", "▶");
  head.appendChild(el("span", "cat-id", meta.id));
  head.appendChild(el("span", "cat-name", meta.name));
  const count = el("span", "cat-count" + (findings.length ? " has" : ""),
    findings.length ? `${findings.length} to test` : "nothing yet");
  head.appendChild(count);
  head.appendChild(caret);
  head.addEventListener("click", () => cat.classList.toggle("open"));
  cat.appendChild(head);

  const body = el("div", "cat-body");
  body.appendChild(el("div", "cat-summary", meta.summary));

  if (!findings.length) {
    body.appendChild(el("div", "empty", "No findings in this category yet. Analyze a target to populate it."));
  } else {
    for (const f of findings) body.appendChild(buildFinding(f));
  }
  cat.appendChild(body);
  return cat;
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
    f.attacks.forEach((a, i) => body.appendChild(buildStep(a, i + 1)));
  }
  wrap.appendChild(body);
  return wrap;
}

function buildStep(a, num) {
  const step = el("div", "step");
  step.appendChild(el("span", "step-num", String(num)));

  const main = el("div", "step-main");
  const top = el("div", "step-top");
  top.appendChild(el("span", "step-name", a.name));
  top.appendChild(el("span", "noise " + a.noise, a.noise));

  const runBtn = el("button", "step-run", a.status === "observed" ? "observed" : "planned");
  runBtn.disabled = true;
  runBtn.title = a.status === "observed"
    ? "Confirmed during analysis"
    : "Guided testing for this step is coming in a later version";
  top.appendChild(runBtn);

  main.appendChild(top);
  main.appendChild(el("div", "step-exp", a.explanation));
  step.appendChild(main);
  return step;
}

function renderSummary(data) {
  summaryEl.classList.remove("hidden");
  summaryEl.innerHTML = "";
  const t = data.target;
  summaryEl.appendChild(el("h2", null, t.final_url || t.url));
  summaryEl.appendChild(el("div", "meta",
    `status ${t.status} · ${t.scheme} · ${data.stats.findings} finding(s) · analysis noise: ${data.stats.analysis_noise}`));

  if (data.technologies && data.technologies.length) {
    const chips = el("div", "chips");
    for (const tech of data.technologies) {
      const chip = el("span", "chip");
      chip.appendChild(document.createTextNode(tech.name + " "));
      if (tech.version) {
        const v = el("span", "ver", tech.version);
        chip.appendChild(v);
      }
      chips.appendChild(chip);
    }
    summaryEl.appendChild(chips);
  }
}

function renderResults(data) {
  resultsEl.innerHTML = "";
  const grouped = data.findings_by_category || {};
  for (const cid of CATEGORY_ORDER) {
    const entry = grouped[cid];
    if (!entry) continue;
    const cat = buildCategory(cid, entry.category, entry.findings);
    if (entry.findings.length) cat.classList.add("open");
    resultsEl.appendChild(cat);
  }
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = input.value.trim();
  if (!url) return;

  button.disabled = true;
  statusEl.classList.remove("error");
  statusEl.textContent = "Analyzing (quiet pass)…";
  summaryEl.classList.add("hidden");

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
      renderEmptyCategories();
      return;
    }
    statusEl.textContent = `Done. ${data.stats.findings} door(s) to try across ${data.stats.pages_fetched} page(s) fetched.`;
    renderSummary(data);
    renderResults(data);
  } catch (err) {
    statusEl.classList.add("error");
    statusEl.textContent = "Could not reach the engine: " + err.message;
  } finally {
    button.disabled = false;
  }
});

loadCatalog();
