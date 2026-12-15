"use strict";

const VERDICT_TEXT = {
  waiting: "Waiting for the demo to start.",
  running: "Demo in progress.",
  pass: "Demo complete. Every stage behaved as expected.",
  fail: "A stage did not behave as expected. See the scoreboard.",
};

const STATUS_LABEL = { pending: "Pending", running: "Running", pass: "Pass", fail: "Fail" };

let startedAt = null;
let timer = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

function pill(status, label) {
  return el("span", `pill pill-${status}`, label);
}

function relTime(t) {
  if (startedAt === null) return "";
  const seconds = Math.max(0, t - startedAt);
  return `+${seconds.toFixed(1)}s`;
}

function outcomeList(items) {
  const wrap = el("div", "outcomes");
  if (!items.length) {
    wrap.append(el("span", "outcome outcome-none", "nothing yet"));
    return wrap;
  }
  for (const item of items) {
    const kind = item.startsWith("ACCEPTED") ? "accepted" : "rejected";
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
    li.append(el("span", "time", relTime(line.t)));
    li.append(el("span", `src src-${line.source}`, line.source));
    li.append(el("span", "text", line.line));
    list.append(li);
  }
  return list;
}

function renderScoreboard(stages) {
  const body = document.getElementById("scoreboard-body");
  const rows = stages.map((stage) => {
    const tr = el("tr");
    const name = el("td");
    name.append(el("span", "stage-id", stage.id), el("span", "stage-name", stage.title));
    const expected = el("td");
    expected.append(outcomeList(stage.expected));
    const observed = el("td");
    observed.append(outcomeList(stage.observed));
    const result = el("td");
    result.append(pill(stage.status, STATUS_LABEL[stage.status] || stage.status));
    tr.append(name, expected, observed, result);
    return tr;
  });
  body.replaceChildren(...rows);
}

function renderStages(stages) {
  const container = document.getElementById("stages");
  const cards = stages.map((stage) => {
    const card = el("article", "stage-card");
    const head = el("div", "stage-head");
    head.append(
      el("span", "stage-title", `Stage ${stage.id}: ${stage.title}`),
      el("span", "stage-route", stage.route),
      pill(stage.status, STATUS_LABEL[stage.status] || stage.status),
    );
    card.append(head, el("p", "stage-explain", stage.explain));
    if (stage.attacker_saw_plaintext) {
      card.append(el("p", "stage-alert", "The attacker log contains message plaintext. Encryption failed for this stage."));
    }
    card.append(logList(stage.lines));
    return card;
  });
  container.replaceChildren(...cards);
}

function renderFinish(lines) {
  const container = document.getElementById("finish");
  if (!lines.length) {
    container.replaceChildren();
    return;
  }
  const card = el("article", "stage-card");
  const head = el("div", "stage-head");
  head.append(el("span", "stage-title", "Finished"));
  card.append(head, logList(lines));
  container.replaceChildren(card);
}

function render(report) {
  startedAt = report.started_at;
  const verdict = document.getElementById("verdict");
  verdict.className = `pill pill-${report.verdict}`;
  verdict.textContent = report.verdict;
  document.getElementById("verdict-text").textContent = VERDICT_TEXT[report.verdict] || "";
  document.getElementById("updated").textContent = `Updated ${new Date().toLocaleTimeString()}`;
  document.getElementById("setup-count").textContent = `${report.setup.length} lines`;
  document.getElementById("setup-lines").replaceWith(Object.assign(logList(report.setup), { id: "setup-lines" }));
  renderScoreboard(report.stages);
  renderStages(report.stages);
  renderFinish(report.finish);
}

function schedule(ms) {
  clearTimeout(timer);
  timer = setTimeout(refresh, ms);
}

async function refresh() {
  try {
    const response = await fetch("/api/report", { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const report = await response.json();
    render(report);
    schedule(report.complete ? 15000 : 2000);
  } catch (error) {
    document.getElementById("verdict").className = "pill pill-waiting";
    document.getElementById("verdict").textContent = "offline";
    document.getElementById("verdict-text").textContent = "Could not reach the viewer. Retrying.";
    schedule(5000);
  }
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden) refresh();
});

refresh();
