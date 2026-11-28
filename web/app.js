const form = document.getElementById("filters");
let query;

function loadFromUrl() {
  const params = new URLSearchParams(location.search);
  form.elements.q.value = params.get("q") || "";
  form.elements.remote.checked = params.get("remote") === "1";
  form.elements.critical.checked = params.get("critical") === "1";
  form.elements.kev.checked = params.get("kev") === "kev";
  form.elements.runs.checked = params.get("runs") === "1";
  query = new URLSearchParams(new FormData(form));
  if (params.has("page")) query.set("page", params.get("page"));
  loadCatalog();
}

form.onchange = ({target}) => {
  if (target === form.elements.q) return;
  const filters = new URLSearchParams(new FormData(form));
  filters.set("q", query.get("q"));
  history.pushState(null, "", "?" + filters);
  query = filters;
  loadCatalog();
};

async function request(url, options) {
  const response = await fetch(url, options);
  const result = await response.json();
  if (!response.ok) {
    const error = new Error(result.error || `Request failed (${response.status})`);
    error.sync = result.sync;
    throw error;
  }
  return result;
}

function addDetail(cell, text) {
  if (!text) return;
  const detail = document.createElement("div");
  detail.textContent = text;
  cell.append(detail);
}

function runState(run) {
  const states = {completed: "Completed", failed: "Failed", running: "Running", timeout: "Timed out"};
  const state = states[run.state];
  if (!state) return "Outcome unreported";
  return run.stage ? `${state} · ${run.stage}` : state;
}

const unreportedCause = "원인 미기록";

function shortFailureReason(run) {
  const reason = run.failureReason || unreportedCause;
  if (run.agent === "claude" && reason === "Failed to authenticate: OAuth session expired and could not be refreshed") {
    return "Claude OAuth session expired";
  }
  const cyberRisk = "This content was flagged for possible cybersecurity risk.";
  if (run.agent === "codex" && reason.startsWith(cyberRisk)) return cyberRisk;
  const chars = Array.from(reason);
  return chars.length > 80 ? chars.slice(0, 79).join("").trimEnd() + "…" : reason;
}

function addHistory(cell, entry, expanded) {
  if (!entry.runs?.length) {
    cell.textContent = entry.runsError || "—";
    return;
  }
  const details = document.createElement("details");
  details.open = expanded.has(entry.cveId);
  details.dataset.cve = entry.cveId;
  const summary = document.createElement("summary");
  summary.id = "history-" + entry.cveId;
  const count = entry.runs.length;
  const latest = entry.runs[0];
  const status = latest.state === "completed" ? "SUCCESS" : runState(latest);
  summary.textContent = `${count} ${count === 1 ? "run" : "runs"} · ${status}`;
  if (latest.state === "failed") summary.textContent += ` · ${shortFailureReason(latest)}`;
  const list = document.createElement("ul");
  for (const run of entry.runs) {
    const item = document.createElement("li");
    if (run.filesUrl) {
      const link = document.createElement("a");
      link.id = "files-" + run.filesUrl;
      link.href = run.filesUrl;
      link.textContent = run.id;
      link.setAttribute("aria-label", `Browse files for ${entry.cveId} run ${run.id}`);
      item.append(link);
    } else {
      item.append(run.id);
    }
    item.append(` · ${runState(run)}`);
    if (run.state === "failed") addDetail(item, run.failureReason || unreportedCause);
    addDetail(item, run.agent);
    if (run.elapsedSeconds !== null) addDetail(item, `Recorded duration · ${run.elapsedSeconds} s`);
    if (run.callsSucceeded || run.callsFailed) {
      addDetail(item, `Recorded agent calls · ${run.callsSucceeded} succeeded, ${run.callsFailed} failed`);
    }
    if (run.callSeconds !== null) addDetail(item, `Recorded agent time · ${run.callSeconds.toFixed(1)} s`);
    if (run.llmCostUsd !== null) addDetail(item, `Recorded cost · $${run.llmCostUsd.toFixed(4)}`);
    list.append(item);
  }
  details.append(summary, list);
  cell.append(details);
}

function addRow(body, entry, expanded) {
  const row = body.insertRow();
  const identity = row.insertCell();
  const link = document.createElement("a");
  link.id = "cve-" + entry.cveId;
  link.href = "https://www.cve.org/CVERecord?id=" + encodeURIComponent(entry.cveId);
  link.textContent = entry.cveId;
  identity.append(link);
  row.insertCell().textContent = entry.dateUpdated?.slice(0, 10) || "—";
  const summary = row.insertCell();
  summary.textContent = entry.title;
  addDetail(summary, entry.bugClass);
  const product = row.insertCell();
  product.textContent = entry.vendor;
  addDetail(product, entry.product);
  const severity = row.insertCell();
  severity.textContent = entry.score === null ? entry.severity : `${entry.severity} · ${entry.score}`;
  row.insertCell().textContent = entry.attackVector || "—";
  row.insertCell().textContent = entry.kev ? "Listed" : "—";
  addHistory(row.insertCell(), entry, expanded);
  addRunButton(row.insertCell(), entry);
}

const agentSelect = document.getElementById("agent");
const agentNames = {codex: "Codex", claude: "Claude"};
const runRequests = new Set();
const runErrors = new Map();

function addRunButton(cell, entry) {
  const {cveId} = entry;
  const status = entry.run || {state: "idle", error: null};
  const running = runRequests.has(cveId) || status.state === "running";
  const error = runErrors.get(cveId) || status.error;
  const button = document.createElement("button");
  button.type = "button";
  button.id = "run-" + cveId;
  button.textContent = running ? "Running…" : "Run";
  button.disabled = running;
  button.setAttribute("aria-busy", String(running));
  button.setAttribute("aria-label", `Run pipeline for ${cveId}`);
  button.onclick = () => startRun(cveId);
  cell.append(button);
  let text = "";
  if (running) text = `${agentNames[status.agent] || "Pipeline"} running`;
  else if (error) text = error;
  const note = document.createElement("div");
  note.setAttribute("role", "status");
  note.textContent = text;
  cell.append(note);
}

async function startRun(cveId) {
  if (runRequests.has(cveId)) return;
  runRequests.add(cveId);
  runErrors.delete(cveId);
  const button = document.getElementById("run-" + cveId);
  if (button) {
    button.disabled = true;
    button.textContent = "Starting…";
  }
  try {
    await request(`/api/run/${encodeURIComponent(cveId)}`, {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({agent: agentSelect.value}),
    });
  } catch (error) {
    runErrors.set(cveId, error.message === "Not found"
      ? "Run API not found. Restart the dashboard server and refresh this page." : error.message);
  }
  runRequests.delete(cveId);
  await loadCatalog();
}

let displayedEntries = "";
function renderRows(entries) {
  const content = JSON.stringify([entries, [...runRequests], [...runErrors]]);
  if (content === displayedEntries) return;
  const rows = document.getElementById("rows");
  const expanded = new Set(Array.from(rows.querySelectorAll("details[open]"), details => details.dataset.cve));
  const focusId = rows.contains(document.activeElement) ? document.activeElement.id : "";
  rows.replaceChildren();
  for (const entry of entries) addRow(rows, entry, expanded);
  if (focusId) document.getElementById(focusId)?.focus({preventScroll: true});
  displayedEntries = content;
}

function pageButton(id, destination, pages) {
  const button = document.getElementById(id);
  button.disabled = destination < 0 || destination >= pages;
  button.onclick = () => {
    const url = new URL(location.href);
    url.searchParams.set("page", destination);
    location.assign(url);
  };
}

const sync = document.getElementById("sync");
const syncTimeFormat = new Intl.DateTimeFormat("sv-SE", {
  timeZone: "Asia/Seoul", dateStyle: "short", timeStyle: "medium",
});
let syncingHere = false;
function renderSync(status) {
  if (!status) return;
  const running = syncingHere || status.state === "running";
  sync.disabled = running;
  sync.setAttribute("aria-busy", String(running));
  let text = "";
  if (running) text = "Syncing upstream catalogs…";
  else if (status.state === "failed") text = status.error;
  else if (status.state === "succeeded") text = `Sync complete · ${status.processed.toLocaleString()} changes processed.`;
  const message = document.getElementById("sync-status");
  if (message.textContent !== text) message.textContent = text;
}

let catalogRequest;
let refreshTimer;
async function loadCatalog() {
  clearTimeout(refreshTimer);
  catalogRequest?.abort();
  const controller = new AbortController();
  catalogRequest = controller;
  const summary = document.getElementById("summary");
  try {
    const {entries, count, page, pages, pageSize, syncedAt, sync} = await request("/api/cves?" + query, {signal: controller.signal});
    renderSync(sync);
    renderRows(entries);
    const text = count
      ? `${count.toLocaleString()} CVEs · ${page * pageSize + 1}–${page * pageSize + entries.length}`
      : "No matching CVEs.";
    if (summary.textContent !== text) summary.textContent = text;
    const syncedTime = new Date(syncedAt.replace(" ", "T") + "Z");
    document.getElementById("synced").textContent = `Last sync ${syncTimeFormat.format(syncedTime)} KST`;
    document.getElementById("page").textContent = pages ? `${page + 1} / ${pages}` : "";
    pageButton("prev", page - 1, pages);
    pageButton("next", page + 1, pages);
  } catch (error) {
    if (controller.signal.aborted) return;
    if (summary.textContent !== error.message) summary.textContent = error.message;
    renderSync(error.sync);
  }
  refreshTimer = setTimeout(loadCatalog, 5000);
}

sync.onclick = async () => {
  syncingHere = true;
  renderSync({state: "running"});
  try {
    const result = await request("/api/sync", {method: "POST"});
    syncingHere = false;
    renderSync(result.sync);
    await loadCatalog();
  } catch (error) {
    syncingHere = false;
    renderSync(error.sync || {state: "failed", error: error.message});
  }
};

window.addEventListener("popstate", loadFromUrl);
loadFromUrl();
