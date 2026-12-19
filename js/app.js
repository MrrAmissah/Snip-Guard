import {
  analyzeUrl,
  analyzeBulk,
  parseBulkInput,
  resultsToCsv,
  DEFAULT_POLICY,
} from "./analyzer.js";

const POLICY_KEY = "snipguard.policy.v1";
const HISTORY_KEY = "snipguard.history.v1";
const HISTORY_LIMIT = 200;

/* Sample display lines are set by hand so the list wraps deliberately,
   never ragged: one line where it fits, a chosen break where it does not. */
const EXAMPLES = [
  { label: "Official domain", url: "https://www.mtn.com.gh/momo", display: ["www.mtn.com.gh/momo"] },
  { label: "Brand impersonation", url: "https://mtn-momo-verify.example/login?otp=confirm", display: ["mtn-momo-verify.example/login"] },
  { label: "Lookalike letters", url: "https://paypa1.example/secure", display: ["paypa1.example/secure"] },
  { label: "@ address trick", url: "https://stanbicbank.com.gh@evil.example/login", display: ["stanbicbank.com.gh", "@evil.example/login"] },
  { label: "Nested shortener", url: "https://bit.ly/example", display: ["bit.ly/example"] },
  { label: "Plain small business", url: "https://accrabakery.com.gh/menu", display: ["accrabakery.com.gh/menu"] },
];

const BULK_SAMPLE = [
  "https://www.mtn.com.gh/momo",
  "https://www.stanbicbank.com.gh",
  "mtn-momo-verify.example/login?otp=confirm",
  "https://telecel-cash-claim.example/bonus",
  "https://paypa1.example/secure",
  "https://bit.ly/example",
  "http://192.0.2.10/login",
  "https://accrabakery.com.gh/menu",
].join("\n");

const VERDICT_SIGN = {
  allow: {
    word: "ALLOWED",
    stamp: "ENTRY GRANTED",
    order: "This link may resolve.",
    reason: "No strong warning signs in the address.",
  },
  warn: {
    word: "WARNING",
    stamp: "WARN THE VISITOR",
    order: "Stop and warn first.",
    reason: "Show an interstitial naming the destination, with a way back.",
  },
  block: {
    word: "BLOCKED",
    stamp: "ENTRY REFUSED",
    order: "This link does not resolve.",
    reason: "The charge sheet below is the reason on record.",
  },
};

/* ---------- State ---------- */

function loadPolicy() {
  try {
    const saved = JSON.parse(localStorage.getItem(POLICY_KEY));
    if (saved && typeof saved === "object") {
      return {
        warnAt: saved.warnAt ?? DEFAULT_POLICY.warnAt,
        blockAt: saved.blockAt ?? DEFAULT_POLICY.blockAt,
        allowlist: Array.isArray(saved.allowlist) ? saved.allowlist : [],
        blocklist: Array.isArray(saved.blocklist) ? saved.blocklist : [],
      };
    }
  } catch { /* corrupted storage falls back to defaults */ }
  return { ...DEFAULT_POLICY, allowlist: [], blocklist: [] };
}

function savePolicy() {
  localStorage.setItem(POLICY_KEY, JSON.stringify(policy));
}

function loadHistory() {
  try {
    const saved = JSON.parse(localStorage.getItem(HISTORY_KEY));
    return Array.isArray(saved) ? saved : [];
  } catch {
    return [];
  }
}

let policy = loadPolicy();
let history = loadHistory();
let lastResult = null;
let lastBulk = [];

const $ = (selector) => document.querySelector(selector);
const params = new URLSearchParams(location.search);
const demoMode = params.has("demo");

function recordHistory(results) {
  if (demoMode) return; // screenshot/demo runs stay out of real history
  const stamp = new Date().toISOString();
  const entries = results.map((r) => ({
    input: r.input,
    host: r.host,
    score: r.score,
    verdict: r.verdict,
    override: r.override,
    findings: r.findings,
    checkedAt: stamp,
  }));
  history = [...entries.reverse(), ...history].slice(0, HISTORY_LIMIT);
  localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
  renderHistory();
}

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/* ---------- Tabs ---------- */

const tabs = [...document.querySelectorAll('[role="tab"]')];

function showView(name, focusTab = false) {
  for (const tab of tabs) {
    const selected = tab.dataset.view === name;
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
    if (selected && focusTab) tab.focus();
    document.getElementById(`view-${tab.dataset.view}`).hidden = !selected;
  }
}

tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => showView(tab.dataset.view));
  tab.addEventListener("keydown", (event) => {
    let next = null;
    if (event.key === "ArrowRight") next = tabs[(index + 1) % tabs.length];
    if (event.key === "ArrowLeft") next = tabs[(index - 1 + tabs.length) % tabs.length];
    if (event.key === "Home") next = tabs[0];
    if (event.key === "End") next = tabs[tabs.length - 1];
    if (next) {
      event.preventDefault();
      showView(next.dataset.view, true);
    }
  });
});

/* ---------- Shared sign pieces ---------- */

function verdictPlate(verdict, extra = "") {
  const word = { allow: "ALLOWED", warn: "WARNING", block: "BLOCKED" }[verdict];
  return el("span", `plate plate-${verdict}`, extra ? `${word} ${extra}` : word);
}

function roadScale(score) {
  const wrap = el("div");
  const road = el("div", "road");
  road.setAttribute("role", "img");
  road.setAttribute("aria-label",
    `Score ${score} of 100. Warn at ${policy.warnAt}, block at ${policy.blockAt}.`);
  const pin = el("span", "pin");
  pin.style.left = `${Math.min(100, Math.max(0, score))}%`;
  road.append(pin);
  const scale = el("div", "road-scale");
  for (const [label, at] of [
    ["0", 0],
    [`${policy.warnAt} warn`, policy.warnAt],
    [`${policy.blockAt} block`, policy.blockAt],
    ["100", 100],
  ]) {
    const tick = el("span", "", label);
    tick.style.left = `${at}%`;
    scale.append(tick);
  }
  wrap.append(road, scale);
  return wrap;
}

/* ---------- Single check: the sign ---------- */

function renderSign(result) {
  const sign = VERDICT_SIGN[result.verdict];
  const rawTotal = result.findings.reduce((sum, f) => sum + f.points, 0);

  const plate = el("div", `sign sign-${result.verdict}`);
  const plateRow = el("div", "plate-row");
  const context = result.override
    ? `Decided by your ${result.override}`
    : result.officialBrand
      ? `Official ${result.officialBrand} domain`
      : result.verdict === "block" ? `Block at ${policy.blockAt}`
      : result.verdict === "warn" ? `Warn at ${policy.warnAt}`
      : `Warn at ${policy.warnAt}, not reached`;
  plateRow.append(
    el("span", "plate-host", result.host || result.input),
    el("span", "", context),
  );
  const word = el("h2", "verdict-word", sign.word);
  word.tabIndex = -1;
  const stamp = el("div", "stamp", sign.stamp);
  stamp.setAttribute("aria-hidden", "true");

  const scoreRow = el("div", "score-row");
  const scoreBlock = el("div");
  const num = el("p", "score-num", String(result.score));
  num.append(el("small", "", " /100"));
  scoreBlock.append(num, el("p", "score-cap",
    rawTotal > 100 ? "risk score, capped" : "risk score"));
  scoreRow.append(scoreBlock, roadScale(result.score));

  plate.append(
    plateRow, word,
    el("p", "sign-order", sign.order),
    el("p", "sign-reason", sign.reason),
    stamp, scoreRow,
  );
  return { plate, word };
}

/* ---------- Single check: evidence unit ---------- */

/* Dissect the address into the parts an officer would mark.
   Each part may carry a marker number; the dissection rows below
   use the same numbers, and the charge sheet numbers its counts
   separately, so the two halves read as one document. */
function dissect(result) {
  const parts = [];
  const ids = new Set(result.findings.filter((f) => f.points > 0).map((f) => f.id));
  let url = null;
  try { url = new URL(result.normalizedUrl); } catch { /* not a URL */ }

  if (!url) {
    parts.push({
      label: "As presented", value: result.input, cls: "seg-bad", tone: "bad",
      note: "This is not a web address a short link can resolve to.",
    });
    return parts;
  }

  parts.push({
    label: "Scheme", value: `${url.protocol}//`, cls: "dim", tone: "neutral",
    note: "Not https. Anything typed on that page travels in the open.",
    row: url.protocol !== "https:",
  });

  if (url.username) {
    parts.push({
      label: "Name before the @", value: `${decodeURIComponent(url.username)}@`, cls: "seg-bad", tone: "bad",
      note: "Decoration. The browser ignores it and loads the host after it.",
    });
  }

  const hostBad = [...ids].some((id) => [
    "brand-in-domain", "brand-in-subdomain", "brand-lookalike", "brand-typosquat",
    "punycode-host", "unicode-host", "ip-host", "invalid-host", "nested-shortener",
    "free-hosting", "encoded-host", "double-encoding", "random-looking-host",
    "many-hyphens", "many-digits", "suspicious-tld", "excessive-subdomains",
    "nonstandard-port", "blocklisted",
  ].includes(id));
  parts.push({
    label: "Real host", value: url.host,
    cls: result.officialBrand ? "seg-good" : hostBad ? "seg-bad" : "seg-host",
    tone: result.officialBrand ? "good" : hostBad ? "bad" : "neutral",
    note: result.officialBrand
      ? `Official ${result.officialBrand} domain.`
      : "Where the visitor actually lands.",
  });

  const path = `${url.pathname}${url.search}`;
  if (path && path !== "/") {
    const pathBad = ids.has("suspicious-keywords") || ids.has("credential-harvest-path")
      || ids.has("brand-in-path") || ids.has("open-redirect");
    parts.push({
      label: "Path and query", value: path,
      cls: pathBad ? "seg-path" : "", tone: pathBad ? "bad" : "neutral",
      note: pathBad
        ? "Urgency and credential words, where real services rarely put them."
        : "Nothing here asks for a PIN or code.",
    });
  }
  return parts;
}

function renderEvidence(result) {
  const wrap = el("div");
  wrap.append(el("div", "barrier"));

  const evidence = el("section", "evidence");
  evidence.setAttribute("aria-label", "Evidence: marked address and charge sheet");

  /* Left: the address, marked up */
  const left = el("div", "evidence-left");
  const head = el("div", "evidence-head");
  head.append(
    el("h2", "", "The address, marked up."),
    el("p", "sub", result.verdict === "allow"
      ? "The name and the address agree."
      : "Deceptive parts are underlined in red."),
  );
  left.append(head);

  const parts = dissect(result);
  const marked = el("p", "marked-url");
  parts.forEach((part, index) => {
    const seg = el("span", part.cls, part.value);
    marked.append(seg);
    if (part.cls !== "dim") {
      const sup = el("sup", part.tone === "good" ? "good" : part.tone === "neutral" ? "neutral" : "", String(index));
      marked.append(sup);
    }
  });
  left.append(marked);

  const dissection = el("div", "dissection");
  parts.forEach((part, index) => {
    if (part.row === false) return;
    const row = el("div", "dissect-row");
    row.append(
      el("span", `no${part.tone === "good" ? " good" : part.tone === "neutral" ? " neutral" : ""}`, part.cls === "dim" ? "·" : String(index)),
      el("span", "part", part.label),
      el("p", "note", part.note),
    );
    dissection.append(row);
  });
  left.append(dissection);

  /* Right: the charge sheet */
  const charge = el("div", "charge");
  const scored = result.findings.filter((f) => f.points > 0);
  const chargeHead = el("div", "charge-head");
  chargeHead.append(
    el("h2", "", "CHARGE SHEET"),
    el("span", "", scored.length
      ? `${scored.length} count${scored.length === 1 ? "" : "s"}`
      : "No counts"),
  );
  charge.append(chargeHead);

  if (!scored.length) {
    charge.append(el("p", "charge-clean", "Nothing to charge."));
  }
  scored.forEach((item, index) => {
    const row = el("div", "count-row");
    const text = el("div");
    text.append(el("h3", "", item.title), el("p", "", item.detail));
    row.append(
      el("span", "no", String(index + 1).padStart(2, "0")),
      text,
      el("span", "pts", `+${item.points}`),
    );
    charge.append(row);
  });

  const info = result.findings.filter((f) => f.points === 0);
  if (info.length) {
    charge.append(el("p", "charge-info", info.map((f) => f.title).join(" · ")));
  }
  const rawTotal = result.findings.reduce((sum, f) => sum + f.points, 0);
  const total = el("p", "charge-total");
  total.append(el("span", "",
    rawTotal > 100 ? `Total ${rawTotal} · capped at 100` : `Total ${rawTotal}`));
  charge.append(total);
  evidence.append(left, charge);
  wrap.append(evidence);

  /* Foot: report actions */
  const foot = el("div", "result-foot");
  const acts = el("div", "acts");
  const copyBtn = el("button", "btn-ghost", "Copy report");
  copyBtn.type = "button";
  copyBtn.addEventListener("click", async () => {
    const report = [
      `Snip-Guard verdict: ${result.verdict.toUpperCase()} (score ${result.score}/100)`,
      `Checked: ${result.normalizedUrl || result.input}`,
      ...result.findings.map((f) => `- ${f.title}${f.points ? ` (+${f.points})` : ""}: ${f.detail}`),
    ].join("\n");
    try {
      await navigator.clipboard.writeText(report);
      copyBtn.textContent = "Copied";
    } catch {
      copyBtn.textContent = "Copy failed";
    }
    setTimeout(() => { copyBtn.textContent = "Copy report"; }, 2000);
  });
  const downloadBtn = el("button", "btn-ghost", "Download JSON");
  downloadBtn.type = "button";
  downloadBtn.addEventListener("click", () => {
    download("snip-guard-report.json", JSON.stringify(result, null, 2), "application/json");
  });
  acts.append(copyBtn, downloadBtn);
  foot.append(acts);
  wrap.append(foot);
  return wrap;
}

function renderResult(result) {
  lastResult = result;
  $("#result-empty").hidden = true;
  const body = $("#result-body");
  const { plate, word } = renderSign(result);
  body.replaceChildren(plate);
  body.hidden = false;

  const evidence = $("#evidence-body");
  evidence.replaceChildren(renderEvidence(result));
  evidence.hidden = false;
  word.focus({ preventScroll: true });
}

function runCheck(raw) {
  const input = $("#url-input");
  const error = $("#url-error");
  if (!raw.trim()) {
    error.textContent = "Enter a destination first.";
    error.hidden = false;
    input.setAttribute("aria-invalid", "true");
    input.focus();
    return;
  }
  error.hidden = true;
  input.removeAttribute("aria-invalid");
  const result = analyzeUrl(raw.trim(), policy);
  renderResult(result);
  recordHistory([result]);
}

$("#check-form").addEventListener("submit", (event) => {
  event.preventDefault();
  runCheck($("#url-input").value);
});

$("#clear-check").addEventListener("click", () => {
  $("#url-input").value = "";
  $("#url-error").hidden = true;
  $("#result-body").hidden = true;
  $("#evidence-body").hidden = true;
  $("#result-empty").hidden = false;
  lastResult = null;
  $("#url-input").focus();
});

const exampleList = $("#example-list");
for (const example of EXAMPLES) {
  const item = el("li");
  const button = el("button", "sample-btn");
  button.type = "button";
  const url = el("span", "sample-url");
  for (const line of example.display) {
    url.append(el("span", "sample-line", line));
  }
  button.append(el("span", "sample-label", example.label), url);
  button.addEventListener("click", () => {
    $("#url-input").value = example.url;
    runCheck(example.url);
  });
  item.append(button);
  exampleList.append(item);
}

/* ---------- Bulk: the checkpoint manifest ---------- */

function renderBulk(results) {
  lastBulk = results;
  const wrap = $("#bulk-results");
  wrap.replaceChildren();
  if (!results.length) return;

  const counts = { allow: 0, warn: 0, block: 0 };
  results.forEach((r) => { counts[r.verdict] += 1; });

  const manifest = el("div", "manifest");
  const head = el("div", "manifest-head");
  head.append(el("h2", "", "CHECKPOINT MANIFEST"));
  const tally = el("div", "tally");
  for (const verdict of ["allow", "warn", "block"]) {
    tally.append(verdictPlate(verdict, String(counts[verdict])));
  }
  const csvBtn = el("button", "btn-ghost", "Export CSV");
  csvBtn.type = "button";
  csvBtn.addEventListener("click", () =>
    download("snip-guard-bulk.csv", resultsToCsv(lastBulk), "text/csv"));
  const jsonBtn = el("button", "btn-ghost", "Export JSON");
  jsonBtn.type = "button";
  jsonBtn.addEventListener("click", () =>
    download("snip-guard-bulk.json", JSON.stringify(lastBulk, null, 2), "application/json"));
  tally.append(csvBtn, jsonBtn);
  head.append(tally);
  manifest.append(head);

  const table = el("table", "manifest-table");
  const thead = el("thead");
  const headRow = el("tr");
  for (const [label, className] of [
    ["Verdict", ""], ["Score", ""], ["Destination", ""],
    ["Top count", "col-findings"],
  ]) {
    const th = el("th", className, label);
    th.scope = "col";
    headRow.append(th);
  }
  thead.append(headRow);
  const tbody = el("tbody");
  for (const result of results) {
    const row = el("tr");
    const verdictCell = el("td");
    verdictCell.append(verdictPlate(result.verdict));
    const findings = result.findings.filter((f) => f.points > 0);
    row.append(
      verdictCell,
      el("td", "num", String(result.score)),
      el("td", "cell-url", result.normalizedUrl || result.input),
      el("td", "cell-findings col-findings", findings.length
        ? findings[0].title + (findings.length > 1 ? ` · +${findings.length - 1} more` : "")
        : "No warning signs"),
    );
    tbody.append(row);
  }
  table.append(thead, tbody);
  manifest.append(table);
  wrap.append(manifest);
}

$("#bulk-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const urls = parseBulkInput($("#bulk-input").value);
  const results = analyzeBulk($("#bulk-input").value, policy);
  renderBulk(results);
  if (urls.length) recordHistory(results);
});

$("#bulk-sample").addEventListener("click", () => {
  $("#bulk-input").value = BULK_SAMPLE;
  const results = analyzeBulk(BULK_SAMPLE, policy);
  renderBulk(results);
  recordHistory(results);
});

$("#bulk-clear").addEventListener("click", () => {
  $("#bulk-input").value = "";
  renderBulk([]);
  $("#bulk-input").focus();
});

/* ---------- Policy: gate rules and registers ---------- */

function renderPolicy() {
  $("#warn-at").value = policy.warnAt;
  $("#block-at").value = policy.blockAt;
  renderDomainList("allowlist", $("#allow-list"), $("#allow-count"));
  renderDomainList("blocklist", $("#block-list"), $("#block-count"));
}

function renderDomainList(kind, listEl, countEl) {
  const domains = policy[kind];
  countEl.textContent = domains.length ? `(${domains.length})` : "";
  listEl.replaceChildren();
  if (!domains.length) {
    listEl.append(el("li", "list-empty",
      kind === "allowlist" ? "No domains admitted yet." : "No domains refused yet."));
    return;
  }
  for (const domain of domains) {
    const row = el("li");
    row.append(el("span", "", domain));
    const remove = el("button", "remove-btn", "Remove");
    remove.type = "button";
    remove.setAttribute("aria-label", `Remove ${domain} from the ${kind}`);
    remove.addEventListener("click", () => {
      policy[kind] = policy[kind].filter((d) => d !== domain);
      savePolicy();
      renderPolicy();
    });
    row.append(remove);
    listEl.append(row);
  }
}

$("#policy-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const warnAt = Number($("#warn-at").value);
  const blockAt = Number($("#block-at").value);
  const error = $("#policy-error");
  if (!Number.isInteger(warnAt) || !Number.isInteger(blockAt)
      || warnAt < 1 || blockAt > 100 || warnAt >= blockAt) {
    error.textContent = "Use whole numbers from 1 to 100, with the warn score below the block score.";
    error.hidden = false;
    return;
  }
  error.hidden = true;
  policy.warnAt = warnAt;
  policy.blockAt = blockAt;
  savePolicy();
  const saved = $("#policy-saved");
  saved.hidden = false;
  setTimeout(() => { saved.hidden = true; }, 2500);
});

$("#policy-reset").addEventListener("click", () => {
  policy.warnAt = DEFAULT_POLICY.warnAt;
  policy.blockAt = DEFAULT_POLICY.blockAt;
  savePolicy();
  renderPolicy();
});

$("#list-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const raw = $("#list-domain").value.trim().toLowerCase()
    .replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/^\*\./, "");
  const kind = $("#list-kind").value;
  const error = $("#list-error");
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(raw)) {
    error.textContent = "Enter a domain like partner.example.com, without a path.";
    error.hidden = false;
    return;
  }
  error.hidden = true;
  const other = kind === "allowlist" ? "blocklist" : "allowlist";
  policy[other] = policy[other].filter((d) => d !== raw);
  if (!policy[kind].includes(raw)) policy[kind] = [...policy[kind], raw].sort();
  savePolicy();
  $("#list-domain").value = "";
  renderPolicy();
});

/* ---------- History: the gate logbook ---------- */

function renderHistory() {
  const body = $("#history-body");
  body.replaceChildren();
  $("#history-actions").hidden = !history.length;
  if (!history.length) {
    const state = el("div", "empty-state");
    state.append(
      el("strong", "", "Logbook is blank"),
      document.createTextNode("Screen a link and it will be entered here."),
    );
    body.append(state);
    return;
  }
  const list = el("ul", "history-list");
  for (const entry of history) {
    const row = el("li");
    row.append(verdictPlate(entry.verdict));
    const text = el("div");
    text.append(el("div", "history-url", entry.input));
    const when = new Date(entry.checkedAt);
    text.append(el("div", "history-meta", when.toLocaleString()));
    row.append(text, el("span", "history-score", `${entry.score}/100`));
    list.append(row);
  }
  body.append(list);
}

$("#history-clear").addEventListener("click", () => {
  history = [];
  localStorage.removeItem(HISTORY_KEY);
  renderHistory();
});

$("#history-export-json").addEventListener("click", () =>
  download("snip-guard-history.json", JSON.stringify(history, null, 2), "application/json"));

$("#history-export-csv").addEventListener("click", () =>
  download("snip-guard-history.csv", resultsToCsv(history.map((h) => ({
    input: h.input,
    normalizedUrl: h.input,
    host: h.host,
    score: h.score,
    verdict: h.verdict,
    override: h.override,
    findings: h.findings || [],
  }))), "text/csv"));

/* ---------- Boot, including shareable demo states ---------- */

renderPolicy();
renderHistory();
renderBulk([]);

const requestedView = params.get("view");
if (["check", "bulk", "policy", "history"].includes(requestedView)) {
  showView(requestedView);
}
if (demoMode) {
  const demo = params.get("demo");
  if (demo === "bulk") {
    showView("bulk");
    $("#bulk-input").value = BULK_SAMPLE;
    renderBulk(analyzeBulk(BULK_SAMPLE, policy));
  } else if (demo === "policy") {
    showView("policy");
    // Sample entries so the registers read as they will in real use.
    policy.allowlist = ["partner.example.com"];
    policy.blocklist = ["mtn-momo-verify.example"];
    renderPolicy();
  } else if (demo === "allow") {
    const sample = EXAMPLES[0].url;
    $("#url-input").value = sample;
    renderResult(analyzeUrl(sample, policy));
  } else if (demo === "warn") {
    const sample = EXAMPLES[4].url;
    $("#url-input").value = sample;
    renderResult(analyzeUrl(sample, policy));
  } else {
    const sample = EXAMPLES[1].url;
    $("#url-input").value = sample;
    renderResult(analyzeUrl(sample, policy));
  }
}
