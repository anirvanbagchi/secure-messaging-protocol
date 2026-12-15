"use strict";

const VERDICT_TEXT = {
  waiting: "Waiting for the first run.",
  running: "Run in progress.",
  pass: "Every stage behaved as expected.",
  fail: "A stage did not behave as expected.",
};
const STATUS_LABEL = { pending: "pending", running: "running", pass: "pass", fail: "fail" };
const TRIGGER_LABEL = { deploy: "deploy", schedule: "hourly", button: "button", manual: "manual" };

const state = {
  selectedRun: null,
  openStages: new Map(),
  timer: null,
  startedAt: null,
  lastRunsKey: "",
  timingLoadedAt: 0,
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

function pill(status, label) {
  return el("span", `pill pill-${status}`, label || STATUS_LABEL[status] || status);
}

function clock(t) {
  return t ? new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "";
}

function dateTime(t) {
  return t ? new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
}

function relTime(t) {
  if (state.startedAt === null) return "";
  return `+${Math.max(0, t - state.startedAt).toFixed(1)}s`;
}

function humanWait(seconds) {
  if (seconds < 60) return `${Math.ceil(seconds)}s`;
  const minutes = Math.round(seconds / 60);
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

function chips(items, emptyText) {
  const wrap = el("div", "outcomes");
  if (!items.length) {
    wrap.append(el("span", "outcome outcome-none", emptyText || "nothing yet"));
    return wrap;
  }
  for (const item of items) {
    let kind = "rejected";
    if (item.startsWith("ACCEPTED")) kind = "accepted";
    else if (item === "DECRYPTED") kind = "exposed";
    else if (item === "LOCKED") kind = "protected";
    wrap.append(el("span", `outcome outcome-${kind}`, item));
  }
  return wrap;
}

function logList(lines) {
  const list = el("ol", "log");
  if (!lines.length) {
    const li = el("li");
    li.append(el("span", "empty", "No log lines yet."));
    list.append(li);
    return list;
  }
  for (const line of lines) {
    const li = el("li", `kind-${line.kind}`);
    li.append(el("span", "time", relTime(line.t)), el("span", `src src-${line.source}`, line.source), el("span", "text", line.line));
    list.append(li);
  }
  return list;
}

function renderButtons(report) {
  const box = document.getElementById("run-buttons");
  const runner = report.runner || { enabled: false };
  if (!box.childElementCount) {
    for (const scenario of report.scenarios || []) {
      const button = el("button", scenario.id === "full" ? "btn btn-primary" : "btn", scenario.title);
      button.type = "button";
      button.dataset.scenario = scenario.id;
      button.addEventListener("click", () => requestRun(scenario.id, scenario.title));
      box.append(button);
    }
  }
  for (const button of box.querySelectorAll("button")) {
    button.disabled = !runner.can_run;
  }
  const status = document.getElementById("runner-status");
  if (!runner.enabled) status.textContent = "Runs can't be started from this page.";
  else if (runner.busy) status.textContent = "A run is in progress.";
  else if (runner.queued) status.textContent = "A run is queued and will start in a moment.";
  else if (runner.retry_after > 0) status.textContent = `Cooling down: next run possible in ${humanWait(runner.retry_after)}.`;
  else if (runner.next_scheduled) status.textContent = `Idle. Next scheduled run in ${humanWait(Math.max(0, runner.next_scheduled - Date.now() / 1000))}.`;
  else status.textContent = "Idle.";
}

function renderHistory(report) {
  const select = document.getElementById("run-select");
  const runs = report.runs || [];
  const key = runs.map((r) => `${r.id}:${r.verdict}`).join("|") + `#${state.selectedRun}`;
  if (key === state.lastRunsKey) return;
  state.lastRunsKey = key;
  const options = [];
  const latest = el("option", null, "Latest run (follow live)");
  latest.value = "";
  options.push(latest);
  for (const run of runs) {
    const option = el("option", null, `${dateTime(run.started)} · ${run.title} · ${TRIGGER_LABEL[run.trigger] || run.trigger} · ${run.verdict}`);
    option.value = run.id;
    options.push(option);
  }
  select.replaceChildren(...options);
  select.value = state.selectedRun || "";
}

function renderVerdict(report) {
  const verdict = document.getElementById("verdict");
  verdict.className = `pill pill-${report.verdict}`;
  verdict.textContent = report.verdict;
  const run = report.run;
  const prefix = run ? `${run.title}, started ${clock(run.started)} (${TRIGGER_LABEL[run.trigger] || run.trigger}). ` : "";
  document.getElementById("verdict-text").textContent = prefix + (VERDICT_TEXT[report.verdict] || "");
}

function renderMatrix(report) {
  const rows = (report.matrix || []).map((row) => {
    const tr = el("tr");
    tr.append(el("th", "attack-name", row.title));
    for (const version of ["v1", "v2"]) {
      const cell = row.cells[version];
      const td = el("td");
      if (cell) {
        const head = el("div", "cell-head");
        head.append(pill(cell.status));
        td.append(head, chips(cell.observed_bob));
        if (cell.observed_attacker.length || row.attack === "leak") {
          const attacker = el("div", "cell-attacker");
          attacker.append(el("span", "cell-label", "attacker with leaked key:"), chips(cell.observed_attacker, "waiting"));
          td.append(attacker);
        }
        td.append(el("p", "why", cell.why));
      }
      tr.append(td);
    }
    return tr;
  });
  if (!rows.length) {
    const tr = el("tr");
    const td = el("td", "muted", "No run yet.");
    td.colSpan = 3;
    tr.append(td);
    rows.push(tr);
  }
  document.getElementById("matrix-body").replaceChildren(...rows);
}

function renderStages(report) {
  const container = document.getElementById("stages");
  const cards = report.stages.map((stage) => {
    const card = el("details", "stage-card");
    const remembered = state.openStages.get(stage.id);
    card.open = remembered !== undefined ? remembered : stage.status === "running" || stage.status === "fail";
    card.addEventListener("toggle", () => state.openStages.set(stage.id, card.open));
    const summary = el("summary");
    summary.append(
      el("span", "stage-version", `v${stage.version}`),
      el("span", "stage-title", stage.title),
      pill(stage.status),
      el("span", "stage-count", `${stage.lines.length} lines`),
    );
    card.append(summary);
    const body = el("div", "stage-body");
    body.append(el("p", "stage-explain", `${stage.explain} ${stage.why}`));
    const expect = el("div", "stage-expect");
    expect.append(el("span", "cell-label", "expected at bob:"), chips(stage.expected_bob));
    if (stage.expected_attacker.length) {
      expect.append(el("span", "cell-label", "expected for attacker:"), chips(stage.expected_attacker));
    }
    body.append(expect);
    if (stage.attacker_saw_plaintext) {
      body.append(el("p", "stage-alert", "The attacker log contains message plaintext. Encryption failed in this stage."));
    }
    body.append(logList(stage.lines));
    card.append(body);
    return card;
  });
  container.replaceChildren(...cards);
  const finish = document.getElementById("finish");
  if (report.finish.length) {
    const card = el("div", "stage-card");
    const head = el("div", "stage-head");
    head.append(el("span", "stage-title", "Finished"));
    card.append(head, logList(report.finish));
    finish.replaceChildren(card);
  } else {
    finish.replaceChildren();
  }
}

function renderSetup(report) {
  document.getElementById("setup-count").textContent = `${report.setup.length} lines`;
  const list = logList(report.setup);
  list.id = "setup-lines";
  document.getElementById("setup-lines").replaceWith(list);
}

function render(report) {
  state.startedAt = report.started_at;
  renderButtons(report);
  renderHistory(report);
  renderVerdict(report);
  renderMatrix(report);
  renderSetup(report);
  renderStages(report);
}

function timingRow(name, data, keyA, keyB, labelA, labelB, lesson) {
  const tr = el("tr");
  tr.append(
    el("th", null, name),
    el("td", null, `${labelA}: ${data[keyA]} µs`),
    el("td", null, `${labelB}: ${data[keyB]} µs`),
    el("td", "ratio", data.ratio === null ? "" : `×${data.ratio}`),
    el("td", "muted", lesson),
  );
  return tr;
}

async function loadTiming() {
  if (Date.now() - state.timingLoadedAt < 60000) return;
  try {
    const response = await fetch("/api/timing", { cache: "no-store" });
    const data = await response.json();
    if (!data.parameters) return;
    state.timingLoadedAt = Date.now();
    const p = data.parameters;
    const low = `${p.low_weight_ones} one-bits`;
    const high = `${p.high_weight_ones} one-bits`;
    document.getElementById("timing-body").replaceChildren(
      timingRow(`Naive square-and-multiply, ${p.bits}-bit exponent`, data.modexp_naive, "low_weight_us", "high_weight_us", low, high, "Every 1 bit costs an extra multiplication, so runtime tracks the number of 1 bits in the secret exponent. An RSA private key leaks through timing."),
      timingRow("Python's built-in pow()", data.modexp_builtin, "low_weight_us", "high_weight_us", low, high, "CPython uses a windowed method, so the bit pattern matters much less and the gap may be lost in noise. It is still not designed to be constant time; real libraries add blinding or constant-time ladders."),
      timingRow(`Early-exit compare (${p.compare_bytes} bytes)`, data.compare_naive, "mismatch_first_byte_us", "mismatch_last_byte_us", "differs at byte 1", "differs at last byte", "Returns as soon as a byte differs, so the time reveals how many leading bytes of a MAC were correct."),
      timingRow("hmac.compare_digest", data.compare_constant_time, "mismatch_first_byte_us", "mismatch_last_byte_us", "differs at byte 1", "differs at last byte", "Constant time: a ratio near 1. This is what the protocol uses to check hashes and tags."),
    );
  } catch (error) {
    return;
  }
}

function schedule(report) {
  clearTimeout(state.timer);
  const runner = report && report.runner;
  const live = report && (report.verdict === "running" || (runner && (runner.busy || runner.queued)));
  state.timer = setTimeout(refresh, live ? 2000 : 10000);
}

async function refresh() {
  try {
    const query = state.selectedRun ? `?run=${encodeURIComponent(state.selectedRun)}` : "";
    const response = await fetch(`/api/report${query}`, { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const report = await response.json();
    render(report);
    loadTiming();
    schedule(report);
  } catch (error) {
    const verdict = document.getElementById("verdict");
    verdict.className = "pill pill-waiting";
    verdict.textContent = "offline";
    document.getElementById("verdict-text").textContent = "Could not reach the viewer. Retrying.";
    clearTimeout(state.timer);
    state.timer = setTimeout(refresh, 5000);
  }
}

async function requestRun(scenario, title) {
  const message = document.getElementById("run-message");
  for (const button of document.querySelectorAll("#run-buttons button")) button.disabled = true;
  message.className = "run-message";
  message.textContent = `Requesting: ${title}…`;
  try {
    const response = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-SMP-Request": "run" },
      body: JSON.stringify({ scenario }),
    });
    const data = await response.json();
    if (response.status === 202) {
      message.className = "run-message ok";
      message.textContent = `Queued: ${title}. It starts within a few seconds.`;
      state.selectedRun = null;
      state.openStages.clear();
    } else {
      message.className = "run-message error";
      const wait = data.retry_after ? ` Try again in ${humanWait(data.retry_after)}.` : "";
      message.textContent = `${data.error || "Request refused"}.${wait}`;
    }
  } catch (error) {
    message.className = "run-message error";
    message.textContent = "Could not reach the viewer.";
  }
  setTimeout(refresh, 1500);
}

document.getElementById("run-select").addEventListener("change", (event) => {
  state.selectedRun = event.target.value || null;
  state.openStages.clear();
  state.lastRunsKey = "";
  refresh();
});

document.addEventListener("visibilitychange", () => {
  if (!document.hidden) refresh();
});

refresh();
