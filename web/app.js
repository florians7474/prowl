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

// Authenticated testing: the session cookie the user pasted, sent with each test
// so runners can reach pages behind a login. Stored locally, never leaves the browser
// except on the test requests the user triggers.
function getAuth() {
  try {
    const cookie = (localStorage.getItem("prowl_auth_cookie") || "").trim();
    return cookie ? { cookie } : null;
  } catch (e) { return null; }
}
function saveAuthCookie(v) {
  try { localStorage.setItem("prowl_auth_cookie", (v || "").trim()); } catch (e) {}
}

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
  if (window.__refreshAuthState) window.__refreshAuthState();
  if (!document.getElementById("repeater").classList.contains("hidden")) renderRepeaterExamples();
  if (typeof CAP_OPEN !== "undefined" && CAP_OPEN) applyCaptureState();
  if (tourActive) renderTourStep();
  if (historyEl && !historyEl.classList.contains("hidden")) loadHistory();
}

function scanPhases() {
  return [t("phase_fetch"), t("phase_fingerprint"), t("phase_crawl"), t("phase_nuclei"), t("phase_map")];
}
let phaseTimer = null;
let elapsedTimer = null;
let lastData = null;
const TEST_RESULTS = {}; // "entryPoint||attackId" -> verdict, to build the report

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

// ---- Site map (org-chart) view: a second lens over the Phase 1 pages ----

let SITE_TREE = null;
let SITE_PAGE_FINDINGS = {};
let SITE_SELECTED = null;
let SM_CANVAS = null;
let SM_ZOOM = 1, SM_TX = 20, SM_TY = 20, SM_FITTED = false;
let SM_MODE = "surface";       // "surface" = only pages with a door to test; "all" = every page
let SITE_PAGES_ALL = [];
let SITE_PAGE_FACETS = {};     // pageKey -> Set of facet keys present on that page
let SM_FACET = null;           // the facet currently lit up, or null
const FACET_DEFS = [
  { key: "form", types: ["form", "login_form"] },
  { key: "param", types: ["query_param"] },
  { key: "admin", types: ["admin_endpoint"] },
  { key: "upload", types: ["file_upload"] },
];

function pageKey(u) {
  try { const p = new URL(u); const path = p.pathname.replace(/\/+$/, ""); return p.origin + (path || "/"); }
  catch (e) { return null; }
}

// Which page a finding sits on, as a normalized key (no query, no fragment).
function findingPageUrl(f) {
  let u = null;
  if (f.probe) u = f.probe.page || f.probe.target || f.probe.base || null;
  if (!u) { const m = (f.entry_point || "").match(/https?:\/\/\S+/); if (m) u = m[0]; }
  return u ? pageKey(u) : null;
}

function buildTree(keys) {
  const root = { children: {}, page: null, label: null };
  for (const k of keys) {
    let p; try { p = new URL(k); } catch (e) { continue; }
    if (root.label === null) root.label = p.host;
    const segs = p.pathname.split("/").filter(Boolean);
    if (!segs.length) { root.page = k; continue; }
    let node = root;
    for (const s of segs) { if (!node.children[s]) node.children[s] = { children: {}, page: null }; node = node.children[s]; }
    node.page = k;
  }
  return root;
}

function setupSitemap(data) {
  const vs = document.getElementById("view-switch");
  SITE_PAGES_ALL = (data.pages || []).map(pageKey).filter(Boolean);
  SITE_PAGE_FINDINGS = {};
  for (const cid in grouped) {
    const e = grouped[cid];
    if (!e || !e.findings) continue;
    for (const f of e.findings) {
      const k = findingPageUrl(f);
      if (!k) continue;
      (SITE_PAGE_FINDINGS[k] = SITE_PAGE_FINDINGS[k] || []).push(f);
    }
  }
  // Which facets (form, parameter, admin, upload) each page carries.
  SITE_PAGE_FACETS = {};
  for (const k in SITE_PAGE_FINDINGS) {
    const set = new Set();
    for (const f of SITE_PAGE_FINDINGS[k]) {
      for (const def of FACET_DEFS) if (def.types.includes(f.type)) set.add(def.key);
    }
    if (set.size) SITE_PAGE_FACETS[k] = set;
  }
  if (!SITE_PAGES_ALL.length && !Object.keys(SITE_PAGE_FINDINGS).length) { vs.classList.add("hidden"); return; }
  vs.classList.remove("hidden");
  SITE_SELECTED = null;
  SM_FACET = null;
  renderFacetButtons();
  buildAndRenderSitemap();
  renderSitemapDetail();
}

// Build one facet button per facet that actually exists on this site. Clicking a
// facet lights up the pages that carry it; the rest dim but stay visible.
function renderFacetButtons() {
  const host = document.getElementById("sm-facets");
  if (!host) return;
  host.innerHTML = "";
  const avail = new Set();
  for (const k in SITE_PAGE_FACETS) SITE_PAGE_FACETS[k].forEach((x) => avail.add(x));
  for (const def of FACET_DEFS) {
    if (!avail.has(def.key)) continue;
    const b = el("button", "sm-facet-btn", t("facet_" + def.key));
    b.type = "button";
    b.dataset.facet = def.key;
    b.addEventListener("click", () => toggleFacet(def.key));
    host.appendChild(b);
  }
  host.hidden = !host.children.length;
}

function toggleFacet(key) {
  SM_FACET = SM_FACET === key ? null : key;
  document.querySelectorAll("#sm-facets .sm-facet-btn").forEach((b) =>
    b.classList.toggle("active", b.dataset.facet === SM_FACET));
  applyFacetHighlight();
}

function applyFacetHighlight() {
  if (!SM_CANVAS) return;
  SM_CANVAS.classList.toggle("facet-active", !!SM_FACET);
  SM_CANVAS.querySelectorAll(".sm-box.facet-hit").forEach((b) => b.classList.remove("facet-hit"));
  if (!SM_FACET) return;
  SM_CANVAS.querySelectorAll(".sm-box[data-page]").forEach((box) => {
    const set = SITE_PAGE_FACETS[box.dataset.page];
    if (set && set.has(SM_FACET)) box.classList.add("facet-hit");
  });
}

// Build the tree from the pages the current mode wants, then render it.
// "surface" keeps only pages that carry a door to test (buildTree still adds the
// structural parents needed to connect them); "all" keeps every discovered page.
function buildAndRenderSitemap() {
  let keys;
  if (SM_MODE === "surface") {
    keys = new Set(Object.keys(SITE_PAGE_FINDINGS));
  } else {
    keys = new Set(SITE_PAGES_ALL);
    for (const k in SITE_PAGE_FINDINGS) keys.add(k);
  }
  SITE_TREE = buildTree([...keys]);
  SM_FITTED = false;
  renderSitemapTree();
}

function setSitemapMode(mode) {
  if (mode === SM_MODE) return;
  SM_MODE = mode;
  const bs = document.getElementById("sm-mode-surface"), ba = document.getElementById("sm-mode-all");
  if (bs) bs.classList.toggle("active", mode === "surface");
  if (ba) ba.classList.toggle("active", mode === "all");
  buildAndRenderSitemap();
  requestAnimationFrame(() => { drawSitemapConnectors(); smFit(); SM_FITTED = true; });
}

function renderSitemapTree() {
  const host = document.getElementById("sitemap-tree");
  if (!host || !SITE_TREE) return;
  host.innerHTML = "";
  SM_CANVAS = el("div", "sm-canvas");
  SM_CANVAS.appendChild(sitemapNode(SITE_TREE, SITE_TREE.label || "/"));
  host.appendChild(SM_CANVAS);
  smApplyTransform();
  applyFacetHighlight();
  requestAnimationFrame(drawSitemapConnectors);
}

// Draw one smooth curve per parent→child link, measured from layout offsets
// (transform-independent) so connectors stay aligned at any zoom level.
function drawSitemapConnectors() {
  const view = document.getElementById("sitemap-view");
  if (!SM_CANVAS || (view && view.classList.contains("hidden"))) return;
  const NS = "http://www.w3.org/2000/svg";
  let svg = SM_CANVAS.querySelector("svg.sm-links");
  if (!svg) { svg = document.createElementNS(NS, "svg"); svg.setAttribute("class", "sm-links"); SM_CANVAS.insertBefore(svg, SM_CANVAS.firstChild); }
  const W = SM_CANVAS.scrollWidth, H = SM_CANVAS.scrollHeight;
  svg.setAttribute("width", W); svg.setAttribute("height", H); svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  const local = (elm) => {
    let x = 0, y = 0, n = elm;
    while (n && n !== SM_CANVAS) { x += n.offsetLeft; y += n.offsetTop; n = n.offsetParent; }
    return { x: x, y: y, w: elm.offsetWidth, h: elm.offsetHeight };
  };
  let d = "";
  SM_CANVAS.querySelectorAll(".sm-node").forEach((node) => {
    if (node.classList.contains("collapsed")) return;
    const kidsWrap = node.querySelector(":scope > .sm-kids");
    const pbox = node.querySelector(":scope > .sm-box");
    if (!kidsWrap || !pbox) return;
    const pr = local(pbox);
    const px = pr.x + pr.w / 2, py = pr.y + pr.h;
    kidsWrap.querySelectorAll(":scope > .sm-node > .sm-box").forEach((cbox) => {
      const cr = local(cbox);
      const cx = cr.x + cr.w / 2, cy = cr.y;
      const dy = Math.max(14, (cy - py) / 2);
      d += "M" + px + "," + py + " C" + px + "," + (py + dy) + " " + cx + "," + (cy - dy) + " " + cx + "," + cy + " ";
    });
  });
  while (svg.firstChild) svg.removeChild(svg.firstChild);
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", d);
  svg.appendChild(path);
}

// ---- pan / zoom (drag the canvas, wheel or buttons to zoom, Fit to recenter) ----

function smApplyTransform() {
  if (SM_CANVAS) SM_CANVAS.style.transform = "translate(" + SM_TX + "px," + SM_TY + "px) scale(" + SM_ZOOM + ")";
  const pct = document.getElementById("sm-zoom-pct");
  if (pct) pct.textContent = Math.round(SM_ZOOM * 100) + "%";
}

function smZoomAt(nz, fx, fy) {
  const frame = document.getElementById("sitemap-tree");
  if (!frame) return;
  const r = frame.getBoundingClientRect();
  if (fx == null) { fx = r.width / 2; fy = r.height / 2; }
  nz = Math.max(0.2, Math.min(2.5, nz));
  const contentX = (fx - SM_TX) / SM_ZOOM, contentY = (fy - SM_TY) / SM_ZOOM;
  SM_ZOOM = nz;
  SM_TX = fx - contentX * nz;
  SM_TY = fy - contentY * nz;
  smApplyTransform();
}

function smFit() {
  const frame = document.getElementById("sitemap-tree");
  if (!frame || !SM_CANVAS) return;
  const cw = SM_CANVAS.scrollWidth, ch = SM_CANVAS.scrollHeight;
  if (!cw || !ch) return;
  const r = frame.getBoundingClientRect();
  const z = Math.max(0.2, Math.min(1, Math.min(r.width / cw, r.height / ch)));
  SM_ZOOM = z;
  SM_TX = Math.max(8, (r.width - cw * z) / 2);
  SM_TY = Math.max(8, (r.height - ch * z) / 2);
  smApplyTransform();
}

(function initSitemapNav() {
  const frame = document.getElementById("sitemap-tree");
  if (!frame) return;
  let dragging = false, lx = 0, ly = 0;
  frame.addEventListener("mousedown", (e) => {
    if (e.target.closest(".sm-box") || e.target.closest(".sm-zoom")) return;
    dragging = true; lx = e.clientX; ly = e.clientY; frame.classList.add("grabbing");
  });
  window.addEventListener("mousemove", (e) => {
    if (!dragging) return;
    SM_TX += e.clientX - lx; SM_TY += e.clientY - ly; lx = e.clientX; ly = e.clientY;
    smApplyTransform();
  });
  window.addEventListener("mouseup", () => { dragging = false; frame.classList.remove("grabbing"); });
  frame.addEventListener("wheel", (e) => {
    e.preventDefault();
    const r = frame.getBoundingClientRect();
    smZoomAt(SM_ZOOM * (e.deltaY < 0 ? 1.1 : 1 / 1.1), e.clientX - r.left, e.clientY - r.top);
  }, { passive: false });
  const zi = document.getElementById("sm-zoom-in");
  const zo = document.getElementById("sm-zoom-out");
  const zf = document.getElementById("sm-zoom-fit");
  if (zi) zi.addEventListener("click", () => smZoomAt(SM_ZOOM * 1.2));
  if (zo) zo.addEventListener("click", () => smZoomAt(SM_ZOOM / 1.2));
  if (zf) zf.addEventListener("click", smFit);
})();

window.addEventListener("resize", () => requestAnimationFrame(drawSitemapConnectors));

function sitemapNode(node, label) {
  const wrap = el("div", "sm-node");
  const box = el("div", "sm-box");
  const kids = Object.keys(node.children).sort();

  const tg = el("span", "sm-toggle", kids.length ? "▾" : "");
  if (kids.length) {
    tg.addEventListener("click", (e) => {
      e.stopPropagation();
      const c = wrap.classList.toggle("collapsed");
      tg.textContent = c ? "▸" : "▾";
      requestAnimationFrame(drawSitemapConnectors);
    });
  }
  box.appendChild(tg);
  box.appendChild(el("span", "sm-label", label));

  if (node.page) {
    box.classList.add("is-page");
    box.dataset.page = node.page;
    const n = (SITE_PAGE_FINDINGS[node.page] || []).length;
    if (n) box.appendChild(el("span", "sm-count", String(n)));
    if (SITE_SELECTED === node.page) box.classList.add("active");
    box.addEventListener("click", () => {
      SITE_SELECTED = node.page;
      if (SM_CANVAS) SM_CANVAS.querySelectorAll(".sm-box.active").forEach((b) => b.classList.remove("active"));
      box.classList.add("active");
      renderSitemapDetail();
    });
  }
  wrap.appendChild(box);

  if (kids.length) {
    const k = el("div", "sm-kids");
    for (const s of kids) k.appendChild(sitemapNode(node.children[s], s));
    wrap.appendChild(k);
  }
  return wrap;
}

function renderSitemapDetail() {
  const d = document.getElementById("sitemap-detail");
  if (!d) return;
  if (!SITE_SELECTED) { d.classList.add("hidden"); d.innerHTML = ""; return; }
  d.classList.remove("hidden");
  d.innerHTML = "";
  d.appendChild(el("div", "detail-head", SITE_SELECTED));
  const fs = SITE_PAGE_FINDINGS[SITE_SELECTED] || [];
  if (!fs.length) { d.appendChild(el("div", "empty", t("sm_nothing"))); return; }
  for (const f of fs) d.appendChild(buildFinding(f));
}

function showView(which) {
  const views = { owasp: "owasp-view", sitemap: "sitemap-view", server: "server-view" };
  const tabs = { owasp: "view-owasp", sitemap: "view-sitemap", server: "view-server" };
  for (const k in views) {
    const v = document.getElementById(views[k]);
    const t = document.getElementById(tabs[k]);
    if (v) v.classList.toggle("hidden", k !== which);
    if (t) t.classList.toggle("active", k === which);
  }
  if (which === "sitemap") requestAnimationFrame(() => {
    drawSitemapConnectors();
    if (!SM_FITTED) { smFit(); SM_FITTED = true; }
  });
}
(function initViewSwitch() {
  const bo = document.getElementById("view-owasp");
  const bs = document.getElementById("view-sitemap");
  const bv = document.getElementById("view-server");
  if (bo) bo.addEventListener("click", () => showView("owasp"));
  if (bs) bs.addEventListener("click", () => showView("sitemap"));
  if (bv) bv.addEventListener("click", () => showView("server"));
  const ms = document.getElementById("sm-mode-surface");
  const ma = document.getElementById("sm-mode-all");
  if (ms) ms.addEventListener("click", () => setSitemapMode("surface"));
  if (ma) ma.addEventListener("click", () => setSitemapMode("all"));
})();

// ---- Server view: the host's open ports and services (nmap) ----
function renderServer(data) {
  const tab = document.getElementById("view-server");
  const view = document.getElementById("server-view");
  if (!tab || !view) return;
  const srv = data && data.server;
  if (!srv || !srv.scanned) { tab.classList.add("hidden"); view.innerHTML = ""; return; }
  tab.classList.remove("hidden");
  view.innerHTML = "";

  const services = srv.services || [];
  const web = services.filter((s) => s.web);
  const sensitive = services.filter((s) => s.sensitive && !s.web);

  const head = el("div", "sv-head");
  head.appendChild(el("span", "sv-host", srv.host));
  const loud = srv.mode === "rapide" ? "moderate" : "noisy";
  head.appendChild(el("span", "noise " + loud, t("noise_" + loud)));
  head.appendChild(el("span", "sv-count", t("sv_count", services.length)));
  view.appendChild(head);

  if (!services.length) { view.appendChild(el("p", "sv-empty", t("sv_empty"))); return; }

  if (web.length) {
    view.appendChild(el("div", "sv-section-title", t("sv_web")));
    web.forEach((s) => view.appendChild(serviceItem(s, "sv-web")));
  }

  if (sensitive.length) {
    view.appendChild(el("div", "sv-section-title", t("sv_exposed")));
    sensitive.forEach((s) => view.appendChild(serviceItem(s, "sv-exposed")));
  }

  view.appendChild(el("div", "sv-section-title", t("sv_all")));
  const table = el("div", "sv-table");
  services.forEach((s) => {
    const r = el("div", "sv-trow");
    r.appendChild(el("span", "sv-tport", s.port + "/" + (s.proto || "tcp")));
    r.appendChild(el("span", "sv-tservice", s.service || "?"));
    r.appendChild(el("span", "sv-tversion", [s.product, s.version].filter(Boolean).join(" ")));
    table.appendChild(r);
  });
  view.appendChild(table);
}

// One service row, expandable to its CVE list when CVEs were found.
function serviceItem(s, kind) {
  const wrap = el("div", "sv-item");
  const row = el("div", "sv-row " + kind);
  const info = el("div", "sv-info");
  info.appendChild(el("span", "sv-port", ":" + s.port));
  info.appendChild(el("span", "sv-name", svcLabel(s)));
  const cb = cveBadge(s);
  if (cb) info.appendChild(cb);
  row.appendChild(info);
  const note = (LANG === "fr" && s.note_fr) ? s.note_fr : s.note;
  if (note) row.appendChild(el("div", "sv-note", note));
  wrap.appendChild(row);

  if (s.cves && s.cves.length) {
    const chev = el("span", "sv-chev", "▸");
    info.appendChild(chev);
    row.classList.add("sv-clickable");
    const list = buildCveList(s.cves, s.cve_total);
    list.classList.add("hidden");
    wrap.appendChild(list);
    row.addEventListener("click", () => {
      const nowHidden = list.classList.toggle("hidden");
      row.classList.toggle("sv-open", !nowHidden);
    });
  }
  return wrap;
}

function buildCveList(cves, total) {
  const box = el("div", "sv-cve-list");
  cves.forEach((c) => {
    const item = el("div", "sv-cve-item");
    const head = el("div", "sv-cve-head");
    const a = document.createElement("a");
    a.className = "sv-cve-id";
    a.href = "https://nvd.nist.gov/vuln/detail/" + encodeURIComponent(c.id || "");
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = c.id || "CVE";
    head.appendChild(a);
    const sev = (c.severity || "").toLowerCase();
    if (c.severity) {
      const label = c.severity + (c.score ? " · " + c.score : "");
      head.appendChild(el("span", "sv-cve-sev sev-" + (sev || "unknown"), label));
    }
    item.appendChild(head);
    if (c.summary) item.appendChild(el("div", "sv-cve-desc", c.summary));
    box.appendChild(item);
  });
  if (total && total > cves.length) {
    box.appendChild(el("div", "sv-cve-more", t("sv_cve_more", total - cves.length)));
  }
  return box;
}

function cveBadge(s) {
  if (!s.cve_total) return null;
  const sev = (s.cve_severity || "").toLowerCase();
  const b = el("span", "sv-cve sev-" + (sev || "unknown"), t("sv_cve", s.cve_total));
  b.title = t("sv_cve_title");
  return b;
}

function svcLabel(s) {
  const v = [s.product, s.version].filter(Boolean).join(" ");
  const name = s.service && s.service !== "unknown" ? s.service : t("sv_unknown");
  return v ? `${name} — ${v}` : name;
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
  if (runnable && String(a.id).startsWith("sqli")) {
    main.appendChild(buildLevelRow());
  }
  step.appendChild(main);
  return step;
}

// The SQL-injection strength lives on the test step itself: it is a property of
// how hard to test this entry point, decided when you launch the attack.
function buildLevelRow() {
  const row = el("div", "step-level");
  const lab = el("label", "step-level-lab", t("sql_depth"));
  const sel = document.createElement("select");
  sel.className = "lvl-select";
  sel.setAttribute("aria-label", "sqlmap level");
  [1, 2, 3, 4, 5].forEach((n) => {
    const o = document.createElement("option");
    o.value = String(n);
    o.textContent = t("sql_" + n);
    if (n === 2) o.selected = true;
    sel.appendChild(o);
  });
  const id = "lvl-" + Math.random().toString(36).slice(2, 8);
  sel.id = id;
  lab.setAttribute("for", id);
  row.appendChild(lab);
  row.appendChild(sel);
  row.appendChild(el("span", "step-level-note", t("options_note")));
  return row;
}

function verdictLabel(v) {
  return t("v_" + (v || "result"));
}

async function runTest(btn, main, ftype, a, url, probe, extraProbe) {
  btn.disabled = true;
  btn.textContent = t("testing");
  btn.classList.add("testing");
  const old = main.querySelector(".test-result");
  if (old) old.remove();

  // extraProbe lets a result's confirm button re-run the same step with added
  // probe fields (e.g. Metasploit launch confirmation), without rebuilding state.
  const sentProbe = extraProbe ? Object.assign({}, probe || {}, extraProbe) : (probe || null);

  let data;
  try {
    const res = await fetch("/api/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        finding_type: ftype,
        attack_id: a.id,
        url,
        probe: sentProbe,
        level: parseInt((main.querySelector(".lvl-select") || {}).value || "2", 10),
        lang: LANG,
        auth: getAuth(),
        oob_override: oobBase(),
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
  TEST_RESULTS[url + "||" + a.id] = { attack: a, data };
  main.appendChild(renderTestResult(data, (confirmProbe) =>
    runTest(btn, main, ftype, a, url, probe, confirmProbe)));
}

function renderTestResult(data, onConfirm) {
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

  // A live Metasploit session was opened: give the user a real terminal on the target.
  if (data.session && data.session.id) {
    box.appendChild(renderTerminal(data.session));
  }

  // A confirm-before-launch action (e.g. launching the exploit): render an
  // explicit button that re-runs the step with the extra probe the backend asked for.
  if (data.confirm && typeof onConfirm === "function") {
    const label = (LANG === "fr" && data.confirm.label_fr) ? data.confirm.label_fr : data.confirm.label_en;
    const cbtn = el("button", "tr-confirm", label || "Confirm");
    cbtn.type = "button";
    cbtn.addEventListener("click", () => {
      cbtn.disabled = true;
      onConfirm(data.confirm.probe || {});
    });
    box.appendChild(cbtn);
  }
  return box;
}

// A live interactive shell on the exploited target, driven through the Metasploit session
// the exploit opened. The user types a command, Prowl runs it in the session over RPC and
// shows the output, so a beginner sees exactly what the access gives them.
function renderTerminal(session) {
  const wrap = el("div", "tr-terminal");
  const title = session.access
    ? t("term_title_login", String(session.access).toUpperCase(), session.host, session.user || "")
    : t("term_title", session.host, session.port);
  wrap.appendChild(el("div", "tr-term-title", title));
  const out = el("pre", "tr-term-out");
  out.textContent = t("term_hint");
  wrap.appendChild(out);

  const row = el("div", "tr-term-row");
  row.appendChild(el("span", "tr-term-prompt", "$"));
  const inp = el("input", "tr-term-input");
  inp.type = "text";
  inp.setAttribute("placeholder", t("term_placeholder"));
  inp.autocomplete = "off";
  inp.spellcheck = false;
  const send = el("button", "tr-term-run", t("term_run"));
  send.type = "button";
  row.appendChild(inp);
  row.appendChild(send);
  wrap.appendChild(row);

  async function run() {
    const cmd = inp.value.trim();
    if (!cmd) return;
    inp.value = "";
    out.textContent += "\n$ " + cmd + "\n";
    out.scrollTop = out.scrollHeight;
    send.disabled = true;
    inp.disabled = true;
    try {
      const res = await fetch("/api/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: String(session.id), cmd }),
      });
      const data = await res.json();
      out.textContent += data.ok ? (data.output || "") : ("[" + (data.error || t("term_closed")) + "]\n");
    } catch (err) {
      out.textContent += "[" + t("term_closed") + "]\n";
    } finally {
      send.disabled = false;
      inp.disabled = false;
      inp.focus();
      out.scrollTop = out.scrollHeight;
    }
  }
  send.addEventListener("click", run);
  inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); run(); } });
  return wrap;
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
  renderRepeaterExamples();
  document.getElementById("repeater").classList.remove("hidden");
}

function closeRepeater() {
  document.getElementById("repeater").classList.add("hidden");
}

// A few classic payloads the user can drop into the body to experiment, so they
// don't have to know the syntax by heart. Clicking inserts at the cursor; the "i"
// opens a how-to with variants to try.
const RP_EXAMPLES = [
  { k: "sqli_bypass", v: "admin'-- -",
    variants: ["admin'-- -", "' OR '1'='1' -- -", "administrator'#", "') OR ('1'='1"] },
  { k: "sqli_true", v: "' OR '1'='1",
    variants: ["' OR '1'='1", "' OR 1=1-- -", "\" OR \"1\"=\"1", "' OR 'a'='a"] },
  { k: "xss", v: "<script>alert(1)</script>",
    variants: ["<script>alert(1)</script>", "\"><script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>"] },
  { k: "traversal", v: "../../../../etc/passwd",
    variants: ["../../../../etc/passwd", "....//....//....//etc/passwd", "..%2f..%2f..%2fetc%2fpasswd", "/etc/passwd"] },
];

function insertIntoField(ta, text) {
  if (!ta) return;
  ta.focus();
  const s = ta.selectionStart != null ? ta.selectionStart : ta.value.length;
  const e = ta.selectionEnd != null ? ta.selectionEnd : ta.value.length;
  ta.value = ta.value.slice(0, s) + text + ta.value.slice(e);
  const pos = s + text.length;
  ta.setSelectionRange(pos, pos);
}

function insertIntoBody(text) {
  insertIntoField(document.getElementById("rp-body"), text);
}

function _resolveTa(target) {
  return typeof target === "function" ? target() : target;
}

function showExampleDetailInto(box, ex, targetTa) {
  if (!box) return;
  if (box._openKey === ex.k) { box.hidden = true; box._openKey = null; return; }
  box._openKey = ex.k;
  box.hidden = false;
  box.innerHTML = "";
  box.appendChild(el("div", "rp-ex-head", t("rp_ex_" + ex.k)));
  box.appendChild(el("p", "rp-ex-use", t("rp_ex_" + ex.k + "_use")));
  box.appendChild(el("div", "rp-ex-varlabel", t("rp_ex_variants")));
  const row = el("div", "rp-ex-variants");
  for (const vv of ex.variants) {
    const c = el("button", "rp-ex-code rp-ex-var");
    c.type = "button";
    c.textContent = vv;
    c.title = t("rp_ex_insert");
    c.addEventListener("click", () => insertIntoField(_resolveTa(targetTa), vv));
    row.appendChild(c);
  }
  box.appendChild(row);
}

// Build the clickable payload examples (with per-example how-to) into `wrap`,
// inserting into `targetTa`, with details shown in `detailBox`. Shared by the
// Repeater and the capture Interceptor's edit box.
function buildExamplesInto(wrap, targetTa, detailBox) {
  if (!wrap) return;
  wrap.innerHTML = "";
  if (detailBox) { detailBox.hidden = true; detailBox._openKey = null; }
  for (const ex of RP_EXAMPLES) {
    const group = el("span", "rp-ex-group");
    const b = el("button", "rp-ex");
    b.type = "button";
    b.title = t("rp_ex_" + ex.k + "_h");
    b.appendChild(document.createTextNode(t("rp_ex_" + ex.k) + " "));
    b.appendChild(el("span", "rp-ex-code", ex.v));
    b.addEventListener("click", () => insertIntoField(_resolveTa(targetTa), ex.v));
    const info = el("button", "rp-ex-info");
    info.type = "button";
    info.textContent = "i";
    info.setAttribute("aria-label", t("rp_ex_howto"));
    info.title = t("rp_ex_howto");
    info.addEventListener("click", () => showExampleDetailInto(detailBox, ex, targetTa));
    group.appendChild(b);
    group.appendChild(info);
    wrap.appendChild(group);
  }
}

function renderRepeaterExamples() {
  buildExamplesInto(document.getElementById("rp-examples"),
                    document.getElementById("rp-body"),
                    document.getElementById("rp-ex-detail"));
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
  const h2 = el("h2", null, tg.final_url || tg.url);
  if (tg.authenticated) {
    h2.appendChild(document.createTextNode(" "));
    h2.appendChild(el("span", "auth-badge", t("meta_authenticated")));
  }
  summaryEl.appendChild(h2);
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

  // Ask the local model where to start.
  const gbBtn = el("button", "gb-open", t("gb_start"));
  gbBtn.type = "button";
  gbBtn.addEventListener("click", runGuidance);
  summaryEl.appendChild(gbBtn);

  // Turn the session into a shareable, printable report.
  const repBtn = el("button", "report-open", t("export_report"));
  repBtn.type = "button";
  repBtn.addEventListener("click", exportReport);
  summaryEl.appendChild(repBtn);
}

// ---- Exportable report ----

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"]/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function exportReport() {
  if (!lastData) return;
  const tg = lastData.target;
  const url = tg.final_url || tg.url;
  const when = new Date().toLocaleString(LANG === "fr" ? "fr-FR" : "en-US");

  const techChips = (lastData.technologies || [])
    .map((x) => `<span class="tech">${esc(x.name)}${x.version ? " " + esc(x.version) : ""}</span>`)
    .join("");

  let body = "";
  for (const cid of CATEGORY_ORDER) {
    const entry = grouped[cid];
    if (!entry || !entry.findings.length) continue;
    const meta = entry.category;
    body += `<section class="cat"><h2>${esc(meta.id)} &middot; ${esc(owaspField(cid, meta, "name"))}</h2>`;
    for (const f of entry.findings) {
      body += `<div class="finding"><div class="f-title">${esc(findingText(f, "title"))}</div>`;
      body += `<div class="f-entry">${esc(f.entry_point)}</div>`;
      body += `<div class="f-desc">${esc(findingText(f, "description"))}</div>`;
      let tested = "";
      for (const a of f.attacks || []) {
        const r = TEST_RESULTS[f.entry_point + "||" + a.id];
        if (!r) continue;
        const d = r.data;
        tested += `<div class="verdict v-${esc(d.verdict)}">`;
        tested += `<span class="v-head">${esc(attackField(a, "name"))} — <strong>${esc(verdictLabel(d.verdict))}</strong>`;
        if (d.severity) tested += ` <span class="sev sev-${esc(d.severity.toLowerCase())}">${esc(t("sev_" + d.severity.toLowerCase()))}</span>`;
        tested += `</span>`;
        if (d.summary) tested += `<div class="v-sum">${esc(d.summary)}</div>`;
        if (d.impact) tested += `<div class="v-block"><em>${esc(t("block_impact"))}</em> ${esc(d.impact)}</div>`;
        if (d.fix) tested += `<div class="v-block"><em>${esc(t("block_fix"))}</em> ${esc(d.fix)}</div>`;
        tested += `</div>`;
      }
      body += tested || `<div class="no-test">${esc(t("rep_no_tests"))}</div>`;
      body += `</div>`;
    }
    body += `</section>`;
  }
  if (!body) body = `<p>${esc(t("rep_no_findings"))}</p>`;

  // ---- Aggregates for the executive summary and the surface sections ----
  const services = (lastData.server && lastData.server.services) || [];
  const pages = (lastData.pages || []).slice().sort();
  // Count services by their worst known-CVE severity (the full per-service CVE
  // counts live in the services table; the embedded cves list is only a sample).
  const cveSev = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const s of services) {
    if (!s.cve_total) continue;
    const k = (s.cve_severity || "").toLowerCase();
    if (cveSev[k] !== undefined) cveSev[k]++;
  }
  let present = 0, notPresent = 0, inconclusive = 0;
  const sessions = [];
  for (const key in TEST_RESULTS) {
    const d = (TEST_RESULTS[key] || {}).data || {};
    if (d.verdict === "present") present++;
    else if (d.verdict === "not_present") notPresent++;
    else if (d.verdict === "inconclusive") inconclusive++;
    if (d.session) sessions.push(d.session);
  }

  const tile = (n, lab) => `<div class="tile"><div class="tnum">${esc(n)}</div><div class="tlab">${esc(lab)}</div></div>`;
  let totalCve = 0;
  for (const s of services) totalCve += s.cve_total || 0;
  const sevCount = cveSev.critical + cveSev.high + cveSev.medium + cveSev.low;
  let sevRow = "";
  if (sevCount) {
    sevRow = `<div class="srow"><span class="slab">${esc(t("rep_cve_known"))}:</span> ${totalCve} ${esc(t("rep_cve_unit"))}`;
    for (const k of ["critical", "high", "medium", "low"]) {
      if (cveSev[k]) sevRow += ` <span class="sev sev-${k}">${cveSev[k]} ${esc(t("sev_" + k))}</span>`;
    }
    sevRow += `</div>`;
  }
  let outRow = "";
  if (present + notPresent + inconclusive) {
    outRow = `<div class="srow"><span class="slab">${esc(t("rep_outcomes"))}:</span>`;
    if (present) outRow += ` <span class="pill p-present">${present} ${esc(verdictLabel("present"))}</span>`;
    if (notPresent) outRow += ` <span class="pill p-not">${notPresent} ${esc(verdictLabel("not_present"))}</span>`;
    if (inconclusive) outRow += ` <span class="pill p-inc">${inconclusive} ${esc(verdictLabel("inconclusive"))}</span>`;
    outRow += `</div>`;
  }
  const exec = `<section class="exec"><div class="tiles">`
    + tile(lastData.stats.findings, t("rep_doors"))
    + tile(pages.length, t("rep_pages"))
    + tile(services.length, t("rep_services"))
    + tile(sessions.length, t("rep_sessions_k"))
    + `</div>${sevRow}${outRow}</section>`;

  // ---- Exploitation and credential sessions obtained ----
  let sessHtml = `<h2>${esc(t("rep_sessions_h"))}</h2>`;
  if (sessions.length) {
    for (const s of sessions) {
      const who = (s.user ? esc(s.user) + "@" : "") + esc(s.host || "") + (s.port ? ":" + esc(s.port) : "");
      sessHtml += `<div class="sess"><strong>${esc(s.access || s.type || t("rep_session_shell"))}</strong>`
        + ` — <span class="mono">${who}</span>${s.module ? ` &middot; <span class="mono">${esc(s.module)}</span>` : ""}</div>`;
    }
  } else {
    sessHtml += `<p class="muted">${esc(t("rep_sessions_none"))}</p>`;
  }

  // ---- Analyzed surface: server services (nmap) then the site map ----
  let surface = `<h2>${esc(t("rep_surface_h"))}</h2>`;
  if (services.length) {
    surface += `<h3>${esc(t("rep_server_h"))}</h3><table class="svc"><thead><tr>`
      + `<th>${esc(t("rep_col_port"))}</th><th>${esc(t("rep_col_service"))}</th>`
      + `<th>${esc(t("rep_col_product"))}</th><th>${esc(t("rep_col_version"))}</th><th>${esc(t("rep_col_cves"))}</th></tr></thead><tbody>`;
    for (const s of services) {
      const cves = s.cve_total ? `${s.cve_total}${s.cve_severity ? ` <span class="sev sev-${esc((s.cve_severity || "").toLowerCase())}">${esc(t("sev_" + (s.cve_severity || "").toLowerCase()))}</span>` : ""}` : "&mdash;";
      surface += `<tr><td class="mono">${esc(s.port)}/${esc(s.proto || "tcp")}</td><td>${esc(s.service || "")}</td>`
        + `<td>${esc(s.product || "—")}</td><td class="mono">${esc(s.version || "—")}</td><td>${cves}</td></tr>`;
    }
    surface += `</tbody></table>`;
  }
  surface += `<h3>${esc(t("rep_sitemap_h"))}</h3><div class="sub">${esc(t("rep_sitemap_sub", pages.length))}</div>`;
  // Breadth: pages per host.
  const byHost = {};
  for (const u of pages) {
    try { const h = new URL(u).host; byHost[h] = (byHost[h] || 0) + 1; } catch (e) {}
  }
  const hosts = Object.keys(byHost).sort((a, b) => byHost[b] - byHost[a]);
  if (hosts.length) {
    surface += `<ul class="hosts">`
      + hosts.map((h) => `<li><span class="mono">${esc(h)}</span><span class="hc">${byHost[h]}</span></li>`).join("")
      + `</ul>`;
  }
  // Meaningful surface: drop static assets and crawl/encoding noise, then cap.
  const isAsset = (u) => /\.(?:js|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|mp4|webm|zip)(?:[?#]|$)/i.test(u);
  // Drop crawl/encoding noise: encoded quotes and separators, double-encoded
  // params, truncated &amp artifacts, and JavaScript captured as a URL.
  const isNoise = (u) => /%27|%60|%5c|%26|%3d|%2b|&quot|&amp(?![a-z])|[{}();"'`]/i.test(u);
  const clean = pages.filter((u) => !isAsset(u) && !isNoise(u));
  // Surface the testable pages first (query parameters, admin/login paths) so the
  // capped list shows what matters, not an alphabetical slice.
  const notable = (u) => /[?&][^=]+=/.test(u) || /\/(?:wp-admin|admin|login|signin|connexion|register|inscription|account|compte)\b/i.test(u);
  clean.sort((a, b) => (notable(b) ? 1 : 0) - (notable(a) ? 1 : 0));
  const CAP = 60;
  const shown = clean.slice(0, CAP);
  if (shown.length) {
    surface += `<div class="sub2">${esc(t("rep_sitemap_surface", clean.length))}</div>`;
    surface += `<ul class="pages">` + shown.map((p) => `<li>${esc(p)}</li>`).join("") + `</ul>`;
    if (clean.length > shown.length) {
      surface += `<div class="muted">+ ${clean.length - shown.length} ${esc(t("rep_sitemap_more"))}</div>`;
    }
  }

  // ---- Discovery trail ----
  const toolsUsed = (lastData.stats.tools_used || []).join(", ") || "—";
  const trail = `<h2>${esc(t("rep_trail_h"))}</h2>`
    + `<div class="meta"><b>${esc(t("rep_trail_tools"))}:</b> ${esc(toolsUsed)}</div>`
    + `<div class="meta"><b>${esc(t("rep_trail_noise"))}:</b> ${esc(t("noise_" + lastData.stats.analysis_noise))}</div>`
    + `<div class="meta"><b>${esc(t("rep_trail_fetched"))}:</b> ${esc(lastData.stats.pages_fetched)}</div>`;

  const html = `<!doctype html><html lang="${LANG}"><head><meta charset="utf-8">
<title>${esc(t("rep_doc_title"))} — ${esc(url)}</title>
<style>
:root{--ink:#1b2127;--muted:#697582;--line:#e3e7ec;--accent:#9a3412;--red:#b91c1c;--green:#166534;--amber:#a16207}
*{box-sizing:border-box}body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:var(--ink);max-width:880px;margin:0 auto;padding:40px 24px;line-height:1.5}
h1{color:var(--accent);margin:0 0 4px}h2{border-bottom:2px solid var(--line);padding-bottom:6px;margin-top:34px;font-size:18px}
h3{font-size:14px;margin:20px 0 8px;color:#44505c}
.meta{color:var(--muted);font-size:14px;margin-bottom:6px}.meta b{color:var(--ink)}
.tech{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:2px 10px;margin:3px 4px 0 0;font-size:12px}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.exec{margin-top:16px}
.tiles{display:flex;gap:10px;flex-wrap:wrap}
.tile{flex:1;min-width:120px;border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:#f8fafb}
.tnum{font-size:26px;font-weight:700;color:var(--accent)}.tlab{font-size:12px;color:var(--muted)}
.srow{margin-top:12px;font-size:13px}.slab{color:var(--muted);margin-right:4px}
.pill{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600;margin:2px 3px 0 0;border:1px solid var(--line)}
.p-present{color:var(--red);border-color:var(--red);background:#fdf0f0}.p-not{color:var(--green);border-color:var(--green);background:#f0faf2}.p-inc{color:var(--amber);border-color:var(--amber);background:#fdf8ec}
.finding{border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:12px 0}
.f-title{font-weight:600}.f-entry{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:var(--muted);margin:2px 0 6px;word-break:break-all}
.f-desc{font-size:13px;color:#44505c}
.no-test{font-size:12px;color:var(--muted);font-style:italic;margin-top:8px}
.verdict{border-left:3px solid var(--line);padding:8px 11px;margin-top:10px;border-radius:6px;background:#f6f8fa}
.verdict.v-present{border-left-color:var(--red);background:#fdf0f0}
.verdict.v-not_present{border-left-color:var(--green);background:#f0faf2}
.verdict.v-inconclusive{border-left-color:var(--amber);background:#fdf8ec}
.v-head{font-size:13px}.v-sum{font-size:13px;margin-top:4px}
.v-block{font-size:12.5px;margin-top:5px}.v-block em{color:var(--muted);font-style:normal;text-transform:uppercase;font-size:10.5px;letter-spacing:.4px;font-weight:700}
.sev{font-size:10px;font-weight:700;text-transform:uppercase;border:1px solid;border-radius:999px;padding:1px 7px}
.sev-critical{color:#fff;background:var(--red);border-color:var(--red)}.sev-high{color:var(--red);border-color:var(--red)}
.sev-medium{color:#b5651d;border-color:#b5651d}.sev-low{color:var(--amber);border-color:var(--amber)}.sev-info{color:var(--muted);border-color:var(--line)}
.sess{border-left:3px solid var(--accent);background:#fdf2ec;padding:7px 11px;margin-top:8px;border-radius:6px;font-size:13px}
.svc{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:4px}
.svc th{text-align:left;border-bottom:2px solid var(--line);padding:5px 8px;color:var(--muted)}
.svc td{border-bottom:1px solid var(--line);padding:5px 8px;vertical-align:top}
.sub{font-size:12px;color:var(--muted);margin-bottom:6px}
.sub2{font-size:12px;color:var(--muted);margin:16px 0 6px}
.hosts{list-style:none;padding:0;margin:4px 0 0;font-size:13px}
.hosts li{display:flex;justify-content:space-between;max-width:440px;border-bottom:1px solid var(--line);padding:4px 2px}
.hc{color:var(--accent);font-weight:700}
.pages{columns:2;column-gap:28px;list-style:none;padding:0;margin:0;font-family:ui-monospace,Consolas,monospace;font-size:11.5px}
.pages li{break-inside:avoid;color:#44505c;margin:1px 0;word-break:break-all}
.muted{color:var(--muted);font-size:13px}
.printbtn{position:fixed;top:16px;right:16px;background:var(--accent);color:#fff;border:0;border-radius:8px;padding:9px 16px;font-size:13px;font-weight:600;cursor:pointer}
footer{margin-top:34px;border-top:1px solid var(--line);padding-top:12px;color:var(--muted);font-size:12px}
@media print{body{padding:0}.finding,.sess,.tile,.svc tr{break-inside:avoid}.printbtn{display:none}.pages{columns:2}}
</style></head><body>
<h1>${esc(t("rep_doc_title"))}</h1>
<div class="meta"><b>${esc(t("rep_target"))}:</b> ${esc(url)}</div>
<div class="meta"><b>${esc(t("rep_generated"))}:</b> ${esc(when)}</div>
<div class="meta"><b>${esc(t("rep_tech"))}:</b></div><div>${techChips}</div>
<h2 style="border:0;margin-top:26px">${esc(t("rep_summary_h"))}</h2>
${exec}
<h2>${esc(t("rep_findings_h"))}</h2>
${body}
${sessHtml}
${surface}
${trail}
<footer>${esc(t("rep_footer"))}</footer>
</body></html>`;

  // Show the report inside the app (isolated in an iframe) instead of downloading
  // an HTML file. Saving to PDF is done from the Print button in the report bar.
  const frame = document.getElementById("report-frame");
  if (frame) frame.srcdoc = html;
  const modal = document.getElementById("report");
  if (modal) modal.classList.remove("hidden");
}

function closeReport() {
  const m = document.getElementById("report");
  if (m) m.classList.add("hidden");
}

(function initReport() {
  const printBtn = document.getElementById("report-print");
  const frame = document.getElementById("report-frame");
  if (printBtn) printBtn.addEventListener("click", () => {
    if (frame && frame.contentWindow) { frame.contentWindow.focus(); frame.contentWindow.print(); }
  });
  for (const id of ["report-back", "report-close"]) {
    const b = document.getElementById(id);
    if (b) b.addEventListener("click", closeReport);
  }
  // Escape returns to Prowl.
  document.addEventListener("keydown", (e) => {
    const m = document.getElementById("report");
    if (e.key === "Escape" && m && !m.classList.contains("hidden")) closeReport();
  });
})();

// ---- Guidance brain: a local model prioritises findings and chains scenarios ----
const GB_KEY = "prowl_gb_config";

function gbGetConfig() {
  try { return JSON.parse(localStorage.getItem(GB_KEY) || "{}"); } catch (e) { return {}; }
}

// Minimal, safe Markdown → HTML (headings, lists, bold, inline code). Text is
// escaped first, so the model's output can never inject markup.
function gbMarkdown(md) {
  const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  const inline = (s) => esc(s)
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");
  let html = "", inList = false;
  for (const raw of String(md || "").split("\n")) {
    const line = raw.replace(/\s+$/, "");
    let m;
    if ((m = line.match(/^#{1,6}\s+(.*)/))) {
      if (inList) { html += "</ul>"; inList = false; }
      html += "<h4>" + inline(m[1]) + "</h4>";
    } else if ((m = line.match(/^\s*(?:[-*]|\d+\.)\s+(.*)/))) {
      if (!inList) { html += "<ul>"; inList = true; }
      html += "<li>" + inline(m[1]) + "</li>";
    } else if (line.trim() === "") {
      if (inList) { html += "</ul>"; inList = false; }
    } else {
      if (inList) { html += "</ul>"; inList = false; }
      html += "<p>" + inline(line) + "</p>";
    }
  }
  if (inList) html += "</ul>";
  return html;
}

async function runGuidance() {
  const panel = document.getElementById("guidance");
  if (!panel || !lastData) return;
  const cfg = gbGetConfig();
  panel.classList.remove("hidden");
  if (!cfg.base_url || !cfg.model) {
    panel.innerHTML = "";
    panel.appendChild(el("div", "gb-msg", t("gb_no_config")));
    const gc = document.getElementById("guidance-config");
    if (gc) gc.open = true;
    panel.scrollIntoView({ block: "nearest", behavior: "smooth" });
    return;
  }
  panel.innerHTML = "";
  panel.appendChild(el("div", "gb-loading", t("gb_loading")));
  let data;
  try {
    const res = await fetch("/api/guidance", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        analysis_id: lastData.id || "",
        result: lastData.id ? null : lastData,
        config: cfg,
        lang: LANG,
      }),
    });
    data = await res.json();
  } catch (e) {
    data = { ok: false, error: "unreachable" };
  }
  if (!data || !data.ok) {
    panel.innerHTML = "";
    const msg = data && data.error === "unreachable" ? t("gb_err_unreachable") : t("gb_err_generic");
    const box = el("div", "gb-msg gb-err", msg);
    if (data && data.detail) box.appendChild(el("div", "gb-err-detail", String(data.detail)));
    panel.appendChild(box);
    return;
  }
  panel.innerHTML = "";
  const head = el("div", "gb-head");
  head.appendChild(el("span", "gb-h-title", t("gb_title")));
  if (data.model) head.appendChild(el("span", "gb-model-tag", t("gb_via", data.model)));
  panel.appendChild(head);
  const body = document.createElement("div");
  body.className = "gb-body";
  body.innerHTML = gbMarkdown(data.guidance);
  panel.appendChild(body);
  const regen = el("button", "gb-regen", t("gb_regenerate"));
  regen.type = "button";
  regen.addEventListener("click", runGuidance);
  panel.appendChild(regen);
  panel.appendChild(el("div", "gb-foot", t("gb_disclaimer")));
  panel.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

(function initGuidanceConfig() {
  const c = gbGetConfig();
  const set = (id, v) => { const e = document.getElementById(id); if (e) e.value = v || ""; };
  set("gb-url", c.base_url);
  set("gb-model", c.model);
  set("gb-key", c.api_key);
  const save = document.getElementById("gb-save");
  if (save) save.addEventListener("click", () => {
    const val = (id) => (document.getElementById(id).value || "").trim();
    try { localStorage.setItem(GB_KEY, JSON.stringify({ base_url: val("gb-url"), model: val("gb-model"), api_key: val("gb-key") })); } catch (e) {}
    const saved = document.getElementById("gb-saved");
    if (saved) { saved.hidden = false; setTimeout(() => { saved.hidden = true; }, 2000); }
  });
})();

// ---- Out-of-band callback address (for SSRF/XXE against internet targets) ----
const OOB_KEY = "prowl_oob_base";

function oobBase() {
  // Empty by default: the engine then uses its own address, which a target on the
  // same network can reach. Set only to aim at an internet target via a public
  // callback server the operator controls.
  try { return (localStorage.getItem(OOB_KEY) || "").trim(); } catch (e) { return ""; }
}

(function initOobConfig() {
  const field = document.getElementById("oob-url");
  if (field) field.value = oobBase();
  const save = document.getElementById("oob-save");
  if (save) save.addEventListener("click", () => {
    const v = (document.getElementById("oob-url").value || "").trim();
    try { localStorage.setItem(OOB_KEY, v); } catch (e) {}
    const saved = document.getElementById("oob-saved");
    if (saved) { saved.hidden = false; setTimeout(() => { saved.hidden = true; }, 2000); }
  });
})();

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

form.addEventListener("submit", (e) => {
  e.preventDefault();
  const url = input.value.trim();
  if (!url) return;
  runAnalysis(url);
});

// Read the chosen discovery techniques from the options panel, and remember them.
function readDiscovery() {
  const disc = {};
  document.querySelectorAll("[data-disc]").forEach((cb) => {
    disc[cb.getAttribute("data-disc")] = !!cb.checked;
  });
  const nm = document.getElementById("nmap-mode");
  disc.nmap_mode = nm ? nm.value : "rapide";
  try { localStorage.setItem("prowl_discovery", JSON.stringify(disc)); } catch (e) {}
  return disc;
}

// Put back the saved discovery choices on load (quiet defaults the first time).
function restoreDiscovery() {
  let saved;
  try { saved = JSON.parse(localStorage.getItem("prowl_discovery") || "null"); } catch (e) { saved = null; }
  if (!saved) return;
  document.querySelectorAll("[data-disc]").forEach((cb) => {
    const k = cb.getAttribute("data-disc");
    if (k in saved) cb.checked = !!saved[k];
  });
  const nm = document.getElementById("nmap-mode");
  if (nm && saved.nmap_mode) nm.value = saved.nmap_mode;
}

// One analysis run, with the discovery techniques the user ticked.
async function runAnalysis(url) {
  const discovery = readDiscovery();
  button.disabled = true;
  summaryEl.classList.add("hidden");
  startScanning();

  // Refresh the live test list so a freshly deployed test shows "Test", not "coming".
  await loadCapabilities();

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, auth: getAuth(), discovery }),
    });
    const data = await res.json();
    if (!data.ok) {
      statusEl.classList.add("error");
      statusEl.textContent = data.error || t("analysis_failed");
      return;
    }
    // A fresh analysis always lands on its findings, not on whatever tab (e.g. the
    // Server view) was open when it was launched — otherwise a re-scan looks like
    // nothing happened.
    renderAnalysis(url, data);
    // It is now saved on the server; refresh the history so it shows at the top.
    loadHistory();
  } catch (err) {
    stopScanning();
    statusEl.classList.add("error");
    statusEl.textContent = t("engine_unreachable") + err.message;
  } finally {
    stopScanning();
    button.disabled = false;
  }
}

// Render one analysis into the main view. Shared by a fresh analysis and by
// reopening a saved one from the history.
function renderAnalysis(url, data, focusView = true) {
  lastData = data;
  if (url && input) input.value = url;
  const wrap = document.querySelector("main.wrap");
  if (wrap) wrap.classList.remove("home-empty");
  const guidancePanel = document.getElementById("guidance");
  if (guidancePanel) { guidancePanel.classList.add("hidden"); guidancePanel.innerHTML = ""; }
  const legend = document.querySelector(".legend");
  if (legend) legend.classList.remove("hidden");
  statusEl.classList.remove("error");
  statusEl.textContent = t("done", data.stats.findings, data.stats.pages_fetched);
  renderSummary(data);
  grouped = data.findings_by_category || grouped;
  // Auto-open the first category that has findings.
  selected = CATEGORY_ORDER.find((cid) => grouped[cid] && grouped[cid].findings.length) || null;
  renderTiles();
  renderDetail();
  setupSitemap(data);
  renderServer(data);
  if (focusView) showView("owasp");
  // If the walkthrough is waiting on the Analyse step, advance to the results.
  if (typeof tourOnAnalysis === "function") tourOnAnalysis();
}

// Clear the view back to an empty home: used on first load and by "New analysis".
function clearHome() {
  lastData = null;
  selected = null;
  if (input) input.value = "";
  statusEl.textContent = "";
  statusEl.classList.remove("error");
  summaryEl.classList.add("hidden");
  summaryEl.innerHTML = "";
  const vs = document.getElementById("view-switch");
  if (vs) vs.classList.add("hidden");
  const tiles = document.getElementById("tiles");
  if (tiles) tiles.innerHTML = "";
  if (detailEl) { detailEl.classList.add("hidden"); detailEl.innerHTML = ""; }
  const smv = document.getElementById("sitemap-view");
  if (smv) smv.classList.add("hidden");
  const srv = document.getElementById("server-view");
  if (srv) srv.classList.add("hidden");
  const ov = document.getElementById("owasp-view");
  if (ov) ov.classList.add("hidden");
  const legend = document.querySelector(".legend");
  if (legend) legend.classList.add("hidden");
  const guidancePanel = document.getElementById("guidance");
  if (guidancePanel) { guidancePanel.classList.add("hidden"); guidancePanel.innerHTML = ""; }
  const wrap = document.querySelector("main.wrap");
  if (wrap) wrap.classList.add("home-empty");
}

// ---- History: saved analyses, listed from the server ----
const historyEl = document.getElementById("history");

function toggleHistory(open) {
  if (!historyEl) return;
  const show = open === undefined ? historyEl.classList.contains("hidden") : open;
  historyEl.classList.toggle("hidden", !show);
}

async function loadHistory() {
  let list = [];
  try {
    const res = await fetch("/api/analyses");
    list = (await res.json()).analyses || [];
  } catch (e) { list = []; }
  renderHistory(list);
  return list;
}

function renderHistory(list) {
  const wrap = document.getElementById("history-list");
  const empty = document.getElementById("history-empty");
  if (!wrap) return;
  wrap.innerHTML = "";
  if (empty) empty.hidden = list.length > 0;
  for (const m of list) {
    const row = el("div", "hist-row");
    const main = el("button", "hist-main");
    main.type = "button";
    main.appendChild(el("span", "hist-url", m.url || m.host || "—"));
    let when = "";
    try { when = new Date(m.created_at).toLocaleString(LANG, { dateStyle: "medium", timeStyle: "short" }); } catch (e) {}
    main.appendChild(el("span", "hist-meta", `${when} · ${t("hist_meta", m.findings || 0, m.pages || 0)}`));
    main.addEventListener("click", () => openAnalysis(m.id));
    row.appendChild(main);
    const del = el("button", "hist-del");
    del.type = "button";
    del.textContent = "×";
    del.title = t("hist_delete");
    del.setAttribute("aria-label", t("hist_delete"));
    del.addEventListener("click", (ev) => { ev.stopPropagation(); deleteAnalysis(m.id, m.url); });
    row.appendChild(del);
    wrap.appendChild(row);
  }
}

async function openAnalysis(id) {
  try {
    const res = await fetch("/api/analyses/" + encodeURIComponent(id));
    if (!res.ok) return;
    const entry = await res.json();
    if (!entry || !entry.data || !entry.data.ok) return;
    entry.data.id = entry.id;  // so a later delete can tell if this one is open
    renderAnalysis(entry.url, entry.data);
    toggleHistory(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  } catch (e) {}
}

async function deleteAnalysis(id, url) {
  if (!confirm(t("hist_confirm", url || ""))) return;
  try { await fetch("/api/analyses/" + encodeURIComponent(id), { method: "DELETE" }); } catch (e) {}
  const list = await loadHistory();
  if (lastData && lastData.id === id) clearHome();  // the open one was deleted
  if (!list.length) toggleHistory(false);
}

(function initHistory() {
  const openBtn = document.getElementById("history-open");
  const closeBtn = document.getElementById("history-close");
  const newBtn = document.getElementById("history-new");
  if (openBtn) openBtn.addEventListener("click", () => toggleHistory());
  if (closeBtn) closeBtn.addEventListener("click", () => toggleHistory(false));
  if (newBtn) newBtn.addEventListener("click", () => { clearHome(); toggleHistory(false); if (input) input.focus(); });
})();

// ---- Guide: an interactive walkthrough that points at the real interface ----
// Each step highlights a real element and the callout is placed next to it.
// Two parts: PRE (before an analysis, on the empty home) teaches what a target
// is and how to launch; POST (after results exist) teaches reading the map, the
// noise levels and running a test — it starts on its own once results appear.
const TOUR_PRE = [
  { sel: "#target-url", key: "g1" },
  { sel: "#analyze-btn", key: "g2" },
];
const TOUR_POST = [
  { sel: "#tiles", key: "g3" },
  { sel: ".legend", key: "g4" },
  { sel: "#detail", key: "g5" },
];
let tourList = TOUR_PRE;
let tourPhase = null;
let tourIdx = 0;
let tourActive = false;
const guideEl = document.getElementById("guide");
const calloutEl = document.getElementById("tour-callout");
let tourSpot = null;

function clearSpot() {
  if (tourSpot) { tourSpot.classList.remove("guide-spot"); tourSpot = null; }
}

function positionCallout(target) {
  if (!calloutEl) return;
  const cw = calloutEl.offsetWidth, ch = calloutEl.offsetHeight;
  const vw = window.innerWidth, vh = window.innerHeight;
  if (!target) {
    calloutEl.style.left = Math.max(10, (vw - cw) / 2) + "px";
    calloutEl.style.top = Math.max(10, (vh - ch) / 2) + "px";
    return;
  }
  const r = target.getBoundingClientRect();
  const gap = 14;
  let top;
  if (vh - r.bottom >= ch + gap + 8) {
    top = r.bottom + gap;                 // below, with room
  } else if (r.top >= ch + gap + 8) {
    top = r.top - ch - gap;               // above, with room
  } else if (vw - r.right >= cw + gap + 8) {
    top = Math.max(12, Math.min(r.top, vh - ch - 12));  // to the right
    calloutEl.style.left = (r.right + gap) + "px";
    calloutEl.style.top = top + "px";
    return;
  } else {
    top = Math.max(12, (vh - ch) / 2);    // last resort: centred vertically
  }
  const left = Math.min(Math.max(12, r.left), vw - cw - 12);
  calloutEl.style.top = top + "px";
  calloutEl.style.left = left + "px";
}

function renderTourStep() {
  const total = tourList.length;
  const step = tourList[tourIdx];
  const no = document.getElementById("guide-stepno");
  const title = document.getElementById("guide-title");
  const body = document.getElementById("guide-body");
  const dots = document.getElementById("guide-dots");
  const prev = document.getElementById("guide-prev");
  const next = document.getElementById("guide-next");
  if (no) no.textContent = t("g_step", tourIdx + 1, total);
  if (title) title.textContent = t(step.key + "_title");
  if (body) body.textContent = t(step.key + "_body");
  if (prev) prev.disabled = tourIdx === 0;
  if (next) next.textContent = tourIdx === total - 1 ? t("g_start") : t("g_next");
  if (dots) {
    dots.innerHTML = "";
    for (let i = 0; i < total; i++) dots.appendChild(el("span", "guide-dot" + (i === tourIdx ? " on" : "")));
  }
  clearSpot();
  const target = step.sel ? document.querySelector(step.sel) : null;
  const visible = target && target.offsetParent !== null;
  if (visible) {
    tourSpot = target;
    target.classList.add("guide-spot");
    target.scrollIntoView({ block: "center" });
  }
  // No spotlight element → dim the whole layer ourselves so every step feels the same.
  if (guideEl) guideEl.classList.toggle("tour-dim", !visible);
  // Let scroll settle, then measure and place the callout.
  requestAnimationFrame(() => requestAnimationFrame(() => positionCallout(visible ? target : null)));
}

function tourSeen(phase) {
  try { return localStorage.getItem("prowl_tour_" + phase + "_seen") === "1"; } catch (e) { return false; }
}

function startTour(phase) {
  tourPhase = phase;
  tourList = phase === "post" ? TOUR_POST : TOUR_PRE;
  tourIdx = 0;
  tourActive = true;
  if (guideEl) guideEl.classList.remove("hidden");
  renderTourStep();
}

function closeTour() {
  tourActive = false;
  clearSpot();
  if (guideEl) { guideEl.classList.add("hidden"); guideEl.classList.remove("tour-dim"); }
  if (tourPhase) {
    try { localStorage.setItem("prowl_tour_" + tourPhase + "_seen", "1"); } catch (e) {}
  }
  tourPhase = null;
}

function tourNext() {
  if (tourIdx >= tourList.length - 1) { closeTour(); return; }
  tourIdx++;
  renderTourStep();
}

function tourPrev() {
  if (tourIdx <= 0) return;
  tourIdx--;
  renderTourStep();
}

// Called right after an analysis renders. The first time results ever appear,
// start the results walkthrough on its own — picking up where the pre-analysis
// part left off.
function tourOnAnalysis() {
  if (tourPhase === "pre" || !tourSeen("post")) {
    try { localStorage.setItem("prowl_tour_pre_seen", "1"); } catch (e) {}
    startTour("post");
  }
}

function tourReposition() {
  if (!tourActive) return;
  const step = tourList[tourIdx];
  const target = step && step.sel ? document.querySelector(step.sel) : null;
  positionCallout(target && target.offsetParent !== null ? target : null);
}

(function initTour() {
  const openBtn = document.getElementById("guide-open");
  const closeBtn = document.getElementById("guide-close");
  const prev = document.getElementById("guide-prev");
  const next = document.getElementById("guide-next");
  // The Guide button replays the part that fits the screen: results → the POST
  // walkthrough, empty home → the PRE walkthrough.
  if (openBtn) openBtn.addEventListener("click", () => startTour(lastData ? "post" : "pre"));
  if (closeBtn) closeBtn.addEventListener("click", closeTour);
  if (prev) prev.addEventListener("click", tourPrev);
  if (next) next.addEventListener("click", tourNext);
  window.addEventListener("resize", tourReposition);
  window.addEventListener("scroll", tourReposition, true);
  // First visit: start the pre-analysis part automatically.
  if (!tourSeen("pre")) startTour("pre");
})();

// Language: apply the stored choice to the static UI and wire the two buttons.
document.documentElement.lang = LANG;
document.querySelectorAll(".lang-btn").forEach((b) => {
  b.addEventListener("click", () => setLang(b.getAttribute("data-lang")));
});
updateLangButtons();
applyStaticI18n();

// Authenticated session panel: restore the stored cookie, reflect on/off state,
// and persist edits as the user types.
(function initAuthPanel() {
  const toggle = document.getElementById("auth-toggle");
  const panel = document.getElementById("auth-panel");
  const input = document.getElementById("auth-cookie");
  const state = document.getElementById("auth-state");
  if (!toggle || !panel || !input || !state) return;

  function refreshState() {
    const on = !!(input.value || "").trim();
    state.classList.toggle("on", on);
    state.classList.toggle("off", !on);
    state.textContent = t(on ? "auth_on" : "auth_off");
  }

  try { input.value = localStorage.getItem("prowl_auth_cookie") || ""; } catch (e) {}
  window.__refreshAuthState = refreshState;
  refreshState();

  toggle.addEventListener("click", () => {
    const show = panel.hasAttribute("hidden");
    if (show) panel.removeAttribute("hidden"); else panel.setAttribute("hidden", "");
    toggle.setAttribute("aria-expanded", show ? "true" : "false");
  });
  input.addEventListener("input", () => {
    saveAuthCookie(input.value);
    refreshState();
  });

  const sweepBtn = document.getElementById("authz-sweep");
  const sweepOut = document.getElementById("authz-sweep-out");
  if (sweepBtn && sweepOut) {
    sweepBtn.addEventListener("click", () => runAuthzSweep(sweepBtn, sweepOut));
  }
})();

// Chaining: run the authorization check across every id-bearing endpoint at once,
// under the captured session, and surface only the ones that leak another user's data.
async function runAuthzSweep(btn, out) {
  const cookie = (localStorage.getItem("prowl_auth_cookie") || "").trim();
  out.hidden = false;
  out.innerHTML = "";
  if (!cookie) { out.textContent = t("authz_sweep_need_session"); return; }

  const seen = new Set();
  const targets = [];
  for (const cid in (grouped || {})) {
    const entry = grouped[cid];
    if (!entry || !entry.findings) continue;
    for (const f of entry.findings) {
      if (!CAPS.has(f.type + "|authz_check")) continue;
      const url = f.entry_point || "";
      if (!/^https?:/.test(url) || !/[?&][^=&]+=\d+/.test(url)) continue;
      if (seen.has(url)) continue;
      seen.add(url);
      targets.push(f);
    }
  }
  if (!targets.length) { out.textContent = t("authz_sweep_none"); return; }
  const capped = targets.slice(0, 40);

  btn.disabled = true;
  const leaks = [];
  for (let i = 0; i < capped.length; i++) {
    const f = capped[i];
    btn.textContent = t("authz_sweep_running", i + 1, capped.length);
    let data;
    try {
      const res = await fetch("/api/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          finding_type: f.type, attack_id: "authz_check", url: f.entry_point,
          probe: f.probe || null, level: 2, lang: LANG, auth: getAuth(),
        }),
      });
      data = await res.json();
    } catch (e) { data = { verdict: "error" }; }
    TEST_RESULTS[f.entry_point + "||authz_check"] = { attack: { id: "authz_check" }, data };
    if (data.verdict === "present") leaks.push({ f, data });
  }
  btn.disabled = false;
  btn.textContent = t("authz_sweep");

  out.innerHTML = "";
  out.appendChild(el("div", "authz-sweep-summary", t("authz_sweep_result", leaks.length, capped.length)));
  for (const { f, data } of leaks) {
    const row = el("div", "authz-sweep-leak");
    if (data.severity) {
      const sv = data.severity.toLowerCase();
      row.appendChild(el("span", "tr-sev sev-" + sv, t("sev_" + sv)));
    }
    row.appendChild(el("span", "authz-sweep-url", f.entry_point));
    out.appendChild(row);
  }
}

restoreDiscovery();
// Empty home by default: load the catalog, then the history list (opening the
// drawer when there is something to reopen). No analysis is shown until the user
// runs one or picks one from the history.
loadCatalog().then(() => {
  // loadCatalog paints the empty OWASP skeleton; clear it so the home starts blank.
  clearHome();
  loadHistory().then((list) => { if (list.length) toggleHistory(true); });
});
loadCapabilities();
loadIntruderAvailable();

// ------------------------------------------------------------------ Live capture

let CAP_OPEN = false;
let CAP_RUNNING = false;
let CAP_MODE = "observe";
let CAP_POLL = null;
const CAP_ROWS = {};          // id -> <tr>
let CAP_SELECTED = null;
let CAP_FILTER = "";
let CAP_HIDE_TUNNELS = false;

function capEl(id) { return document.getElementById(id); }

function openCapture() {
  CAP_OPEN = true;
  capEl("capture").classList.remove("hidden");
  capEl("cap-host").textContent = location.hostname || "127.0.0.1";
  refreshCaptureStatus().then(() => { if (CAP_RUNNING) startCapPolling(); });
}

function closeCapture() {
  CAP_OPEN = false;
  stopCapPolling();
  capEl("capture").classList.add("hidden");
}

async function refreshCaptureStatus() {
  try {
    const s = await (await fetch("/api/capture/status")).json();
    CAP_RUNNING = s.running;
    CAP_MODE = s.intercept ? "intercept" : "observe";
    capEl("cap-port").textContent = s.port;
    applyCaptureState();
  } catch (e) {}
}

function applyCaptureState() {
  const power = capEl("cap-power");
  power.setAttribute("aria-pressed", CAP_RUNNING ? "true" : "false");
  power.classList.toggle("on", CAP_RUNNING);
  capEl("cap-power-label").textContent = t(CAP_RUNNING ? "cap_on" : "cap_off");
  capEl("cap-setup").hidden = !CAP_RUNNING;
  capEl("cap-controls").hidden = !CAP_RUNNING;
  capEl("cap-body").hidden = !CAP_RUNNING;
  document.querySelectorAll(".cap-mode").forEach((b) =>
    b.classList.toggle("active", b.getAttribute("data-mode") === CAP_MODE));
  capEl("cap-mode-note").textContent =
    t(CAP_MODE === "intercept" ? "cap_intercept_note" : "cap_observe_note");
  const ih = capEl("cap-intercept-help");
  if (ih) ih.hidden = !(CAP_RUNNING && CAP_MODE === "intercept");
}

async function toggleCapturePower() {
  try {
    if (CAP_RUNNING) {
      await fetch("/api/capture/stop", { method: "POST" });
      CAP_RUNNING = false;
      stopCapPolling();
    } else {
      await fetch("/api/capture/start", { method: "POST" });
      CAP_RUNNING = true;
      startCapPolling();
    }
    applyCaptureState();
  } catch (e) {}
}

async function setCaptureMode(mode) {
  CAP_MODE = mode;
  applyCaptureState();
  try {
    await fetch("/api/capture/intercept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ on: mode === "intercept" }),
    });
  } catch (e) {}
}

function startCapPolling() {
  stopCapPolling();
  pollCapture();
  CAP_POLL = setInterval(pollCapture, 1200);
}
function stopCapPolling() {
  if (CAP_POLL) { clearInterval(CAP_POLL); CAP_POLL = null; }
}

async function pollCapture() {
  if (!CAP_OPEN || !CAP_RUNNING) return;
  try {
    const data = await (await fetch("/api/capture/flows?since=0")).json();
    renderCapFlows(data.flows || []);
    renderCapPending((data.status && data.status.pending) || []);
  } catch (e) {}
}

function methodBadge(m) {
  const b = el("span", "cap-m cap-m-" + (m || "GET").toLowerCase(), m || "GET");
  return b;
}

function renderCapFlows(flows) {
  const tbody = capEl("cap-rows");
  for (const f of flows) {
    let tr = CAP_ROWS[f.id];
    if (!tr) {
      tr = el("tr", "cap-row");
      tr.addEventListener("click", () => showCapFlow(f.id));
      const tdM = el("td"); tdM.appendChild(methodBadge(f.method));
      const tdH = el("td", "cap-host-cell", f.host);
      const tdP = el("td", "cap-path-cell"); tdP.textContent = f.path;
      const tdS = el("td", "cap-status-cell");
      tr._cells = { s: tdS, p: tdP };
      tr.appendChild(tdM); tr.appendChild(tdH); tr.appendChild(tdP); tr.appendChild(tdS);
      CAP_ROWS[f.id] = tr;
      tbody.insertBefore(tr, tbody.firstChild);
    }
    tr._flow = f;
    updateCapRow(tr, f);
    applyRowFilter(tr);
  }
  capEl("cap-empty").hidden = Object.keys(CAP_ROWS).length > 0;
}

function applyRowFilter(tr) {
  const f = tr._flow;
  if (!f) return;
  const q = (CAP_FILTER || "").toLowerCase();
  const isTunnel = f.state === "tunnel";
  let show = true;
  if (CAP_HIDE_TUNNELS && isTunnel) show = false;
  if (show && q) {
    const hay = ((f.host || "") + " " + (f.path || "") + " " + (f.method || "")).toLowerCase();
    show = hay.indexOf(q) !== -1;
  }
  tr.style.display = show ? "" : "none";
}

function applyCapFilter() {
  for (const id in CAP_ROWS) applyRowFilter(CAP_ROWS[id]);
}

function updateCapRow(tr, f) {
  const s = tr._cells.s;
  if (f.state === "tunnel") { s.textContent = "HTTPS"; s.className = "cap-status-cell cap-tunnel"; }
  else if (f.state === "held") { s.textContent = "⏸"; s.className = "cap-status-cell cap-held"; }
  else if (f.state === "dropped") { s.textContent = t("cap_dropped"); s.className = "cap-status-cell cap-drop"; }
  else if (f.status != null) {
    s.textContent = f.status;
    const c = f.status >= 500 ? "s5" : f.status >= 400 ? "s4" : f.status >= 300 ? "s3" : "s2";
    s.className = "cap-status-cell " + c;
  } else { s.textContent = "…"; s.className = "cap-status-cell"; }
}

const CAP_HOLD = {};          // id -> held card element

function buildHoldCard(p) {
  const card = el("div", "cap-hold");
  const top = el("div", "cap-hold-top");
  top.appendChild(methodBadge(p.method));
  top.appendChild(el("span", "cap-hold-url", p.host + p.path));
  card.appendChild(top);
  const btns = el("div", "cap-hold-btns");
  const pass = el("button", "cap-hold-pass", t("cap_forward")); pass.type = "button";
  pass.addEventListener("click", () => resolveCap(p.id, "forward"));
  const drop = el("button", "cap-hold-drop", t("cap_drop")); drop.type = "button";
  drop.addEventListener("click", () => resolveCap(p.id, "drop"));
  const edit = el("button", "cap-hold-edit", t("cap_modify")); edit.type = "button";
  edit.addEventListener("click", () => editCap(p.id, card));
  btns.appendChild(pass); btns.appendChild(drop); btns.appendChild(edit);
  card.appendChild(btns);
  return card;
}

// Reconcile the held list instead of rebuilding it: keep each card across polls
// so an open "Edit" editor is not wiped out every refresh.
function renderCapPending(pending) {
  const wrap = capEl("cap-pending");
  const ids = new Set(pending.map((p) => String(p.id)));
  for (const id in CAP_HOLD) {
    if (!ids.has(id)) { CAP_HOLD[id].remove(); delete CAP_HOLD[id]; }
  }
  for (const p of pending) {
    if (CAP_HOLD[String(p.id)]) continue;
    const card = buildHoldCard(p);
    CAP_HOLD[String(p.id)] = card;
    wrap.appendChild(card);
  }
}

async function resolveCap(id, action, raw) {
  try {
    await fetch("/api/capture/resolve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, action, raw: raw || null }),
    });
  } catch (e) {}
  pollCapture();
}

async function editCap(id, card) {
  let f;
  try { f = await (await fetch("/api/capture/flow/" + id)).json(); } catch (e) { return; }
  if (card.querySelector(".cap-edit")) { card.querySelector(".cap-edit").remove(); return; }
  const box = el("div", "cap-edit");
  const reqLabel = el("label", "rp-label", t("cap_edit_req"));
  const reqTa = el("textarea", "rp-area"); reqTa.rows = 5;
  reqTa.value = (f.req_line || "") + "\n" + (f.req_headers || "");
  const bodyLabel = el("label", "rp-label", t("cap_edit_body"));
  const bodyTa = el("textarea", "rp-area"); bodyTa.rows = 3; bodyTa.value = f.req_body || "";
  const send = el("button", "cap-edit-send", t("cap_send_modified")); send.type = "button";
  send.addEventListener("click", () => {
    const raw = (reqTa.value.replace(/\r?\n/g, "\r\n")) + "\r\n\r\n" + bodyTa.value;
    resolveCap(id, "forward", raw);
  });
  box.appendChild(reqLabel); box.appendChild(reqTa);
  box.appendChild(bodyLabel); box.appendChild(bodyTa);

  // Same payload examples as the Repeater, inserted into whichever field has the
  // cursor (the request line/URL for GET params, or the body for POST).
  let lastField = (f.req_body ? bodyTa : reqTa);
  reqTa.addEventListener("focus", () => { lastField = reqTa; });
  bodyTa.addEventListener("focus", () => { lastField = bodyTa; });
  const hint = el("div", "rp-hint");
  hint.appendChild(el("span", "rp-hint-title", t("rp_examples_title")));
  const exWrap = el("div", "rp-examples");
  const exDetail = el("div", "rp-ex-detail"); exDetail.hidden = true;
  hint.appendChild(exWrap); hint.appendChild(exDetail);
  buildExamplesInto(exWrap, () => lastField, exDetail);
  box.appendChild(hint);

  box.appendChild(send);
  card.appendChild(box);
}

async function showCapFlow(id) {
  let f;
  try { f = await (await fetch("/api/capture/flow/" + id)).json(); } catch (e) { return; }
  CAP_SELECTED = f;
  const d = capEl("cap-detail");
  d.hidden = false;
  d.innerHTML = "";
  const url = (f.scheme || "http") + "://" + f.host + f.path;
  const head = el("div", "cap-detail-head");
  head.appendChild(methodBadge(f.method));
  head.appendChild(el("span", "cap-detail-url", url));
  if (f.editable) {
    const toRep = el("button", "cap-torep", t("cap_to_repeater")); toRep.type = "button";
    toRep.addEventListener("click", () => {
      closeCapture();
      openRepeater({ method: f.method, url, headers: f.req_headers || "", body: f.req_body || "" });
    });
    head.appendChild(toRep);
  }
  // Chaining: if this captured request carries a session cookie, let it become the
  // authenticated session in one click, so the user never copies it by hand.
  const cookieLine = (f.req_headers || "").match(/cookie:\s*([^\r\n]+)/i);
  if (cookieLine) {
    const useBtn = el("button", "cap-use-session", t("cap_use_session")); useBtn.type = "button";
    useBtn.addEventListener("click", () => {
      const cookie = cookieLine[1].trim();
      saveAuthCookie(cookie);
      const input = document.getElementById("auth-cookie");
      if (input) input.value = cookie;
      if (window.__refreshAuthState) window.__refreshAuthState();
      useBtn.textContent = t("cap_use_session_done");
      useBtn.classList.add("done");
      useBtn.disabled = true;
    });
    head.appendChild(useBtn);
  }
  d.appendChild(head);
  if (f.state === "tunnel") {
    d.appendChild(el("p", "cap-help", t("cap_tunnel_note")));
    return;
  }
  d.appendChild(el("div", "cap-detail-label", t("cap_request")));
  d.appendChild(el("pre", "cap-pre", (f.req_line || "") + "\n" + (f.req_headers || "") +
    (f.req_body ? "\n\n" + f.req_body : "")));
  d.appendChild(el("div", "cap-detail-label", t("cap_response")));
  d.appendChild(el("pre", "cap-pre", (f.resp_headers || "") +
    (f.resp_body ? "\n\n" + f.resp_body : "")));
}

async function clearCapture() {
  try { await fetch("/api/capture/clear", { method: "POST" }); } catch (e) {}
  for (const k in CAP_ROWS) delete CAP_ROWS[k];
  for (const k in CAP_HOLD) delete CAP_HOLD[k];
  capEl("cap-rows").innerHTML = "";
  capEl("cap-detail").hidden = true;
  capEl("cap-pending").innerHTML = "";
  capEl("cap-empty").hidden = false;
}

(function wireCapture() {
  const open = capEl("capture-open");
  if (!open) return;
  open.addEventListener("click", openCapture);
  capEl("cap-close").addEventListener("click", closeCapture);
  capEl("cap-power").addEventListener("click", toggleCapturePower);
  capEl("cap-clear").addEventListener("click", clearCapture);
  document.querySelectorAll(".cap-mode").forEach((b) =>
    b.addEventListener("click", () => setCaptureMode(b.getAttribute("data-mode"))));
  const filt = capEl("cap-filter");
  if (filt) filt.addEventListener("input", () => { CAP_FILTER = filt.value; applyCapFilter(); });
  const hide = capEl("cap-hide-tunnels");
  if (hide) hide.addEventListener("change", () => { CAP_HIDE_TUNNELS = hide.checked; applyCapFilter(); });
  capEl("cap-copy").addEventListener("click", () => {
    const text = (capEl("cap-host").textContent) + ":" + (capEl("cap-port").textContent);
    try { navigator.clipboard.writeText(text); } catch (e) {}
    const b = capEl("cap-copy"); const old = b.textContent;
    b.textContent = t("cap_copied"); setTimeout(() => { b.textContent = old; }, 1200);
  });
})();
