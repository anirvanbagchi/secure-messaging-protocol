"use strict";

const TABS = ["live", "compare", "timeline", "lessons"];
const SVG_NS = "http://www.w3.org/2000/svg";
const MOTION_REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)");

const SCENARIO_ICON = {
  full: "play",
  normal: "user",
  passive: "eye",
  tamper: "pencil-simple",
  forge: "seal-warning",
  replay: "arrows-clockwise",
  leak: "key",
};

const ROUTES = {
  normal: { proxy: null, action: "not on the path", taint: false },
  passive: { proxy: ":9101 passive", action: "reads every frame", taint: false },
  tamper: { proxy: ":9102 tamper", action: "flips one ciphertext bit", taint: true },
  forge: { proxy: ":9103 forge", action: "flips a bit, fixes the checksum", taint: true },
  replay: { proxy: ":9104 replay", action: "sends every message twice", taint: true },
  leak: { proxy: ":9105 record", action: "records, then uses a stolen key", taint: false },
};

const STATUS_META = {
  pass: { icon: "check-circle", label: "pass" },
  fail: { icon: "x-circle", label: "fail" },
  running: { icon: "circle-notch", label: "running" },
  pending: { icon: "hourglass-medium", label: "pending" },
  waiting: { icon: "hourglass-medium", label: "waiting" },
};

const VERDICT_TEXT = {
  waiting: "Waiting for the first run",
  running: "Run in progress",
  pass: "Every stage behaved as expected",
  fail: "A stage did not behave as expected",
};

const TRIGGER_LABEL = { deploy: "deploy", schedule: "hourly", button: "button", manual: "manual" };

const state = {
  report: null,
  selectedRun: null,
  pinnedStage: null,
  tab: "live",
  openStages: new Map(),
  timer: null,
  lastRunsKey: "",
  lastVerdict: null,
  lastRunId: null,
  timingLoadedAt: 0,
  pendingScenario: null,
  updatedAt: null,
  offline: false,
};

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

function icon(name, className) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", `icon ${className || ""}`.trim());
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  const use = document.createElementNS(SVG_NS, "use");
  use.setAttribute("href", `#i-${name}`);
  svg.append(use);
  return svg;
}

function statusPill(status, label) {
  const meta = STATUS_META[status] || STATUS_META.pending;
  const pill = el("span", `pill pill-${status}`);
  pill.append(icon(meta.icon, status === "running" ? "spin" : ""), el("span", null, label || meta.label));
  return pill;
}

function outcomeChip(outcome, index) {
  const n = index + 1;
  if (outcome === "ACCEPTED") {
    const chip = el("span", "chip chip-ok");
    chip.append(icon("check-circle"), el("span", null, `msg ${n} delivered`));
    return chip;
  }
  if (outcome === "DECRYPTED") {
    const chip = el("span", "chip chip-bad");
    chip.append(icon("lock-simple-open"), el("span", null, `msg ${n} read`));
    return chip;
  }
  if (outcome === "LOCKED") {
    const chip = el("span", "chip chip-ok");
    chip.append(icon("lock-simple"), el("span", null, `msg ${n} locked`));
    return chip;
  }
  if (outcome === "FAILED") {
    const chip = el("span", "chip chip-warn");
    chip.append(icon("warning"), el("span", null, `msg ${n} key failed`));
    return chip;
  }
  const reason = outcome.replace(/^REJECTED\s*/, "");
  const chip = el("span", "chip chip-warn");
  chip.append(icon("shield-check"), el("span", null, `blocked: ${reason}`));
  return chip;
}

function pendingChip(expected, index) {
  const chip = el("span", "chip chip-pending");
  const text = expected === "ACCEPTED" ? `msg ${index + 1}: expect delivered` : expected.startsWith("REJECTED") ? `expect ${expected.replace("REJECTED ", "")}` : `msg ${index + 1}: expect ${expected.toLowerCase()}`;
  chip.append(icon("hourglass-medium"), el("span", null, text));
  return chip;
}

function chipList(observed, expected) {
  const wrap = el("div", "chips");
  observed.forEach((item, i) => wrap.append(outcomeChip(item, i)));
  for (let i = observed.length; i < expected.length; i += 1) wrap.append(pendingChip(expected[i], i));
  if (!wrap.childElementCount) wrap.append(el("span", "chip chip-pending", "nothing yet"));
  return wrap;
}

function clock(t) {
  return t ? new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "";
}

function dateTime(t) {
  return t ? new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
}

function humanWait(seconds) {
  if (seconds < 60) return `${Math.max(1, Math.ceil(seconds))}s`;
  const minutes = Math.round(seconds / 60);
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

function announce(text, tone) {
  const node = $("announcer");
  node.className = `run-message${tone ? ` is-${tone}` : ""}`;
  node.textContent = text;
}

function currentUrl() {
  const url = new URL(window.location.href);
  url.search = "";
  if (state.selectedRun) url.searchParams.set("run", state.selectedRun);
  url.hash = state.tab;
  return url;
}

function syncUrl() {
  const url = currentUrl();
  if (url.href !== window.location.href) history.replaceState(null, "", url);
}

function readUrl() {
  const url = new URL(window.location.href);
  const run = url.searchParams.get("run");
  state.selectedRun = run && /^[0-9]{1,12}-[0-9]{1,9}$/.test(run) ? run : null;
  const tab = url.hash.replace("#", "");
  state.tab = TABS.includes(tab) ? tab : "live";
}

function activateTab(name, options = {}) {
  if (!TABS.includes(name)) return;
  state.tab = name;
  for (const tab of document.querySelectorAll('[role="tab"]')) {
    const selected = tab.dataset.tab === name;
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
    if (selected && options.focusTab) tab.focus();
  }
  for (const panelName of TABS) $(`panel-${panelName}`).hidden = panelName !== name;
  if (options.focusPanel) $(`panel-${name}`).focus({ preventScroll: true });
  syncUrl();
  if (name === "live") requestAnimationFrame(sizeWires);
  if (name === "lessons") loadTiming(true);
}

function stageList() {
  return state.report ? state.report.stages : [];
}

function selectedStage() {
  const stages = stageList();
  if (!stages.length) return null;
  if (state.pinnedStage) {
    const pinned = stages.find((s) => s.id === state.pinnedStage);
    if (pinned) return pinned;
  }
  const running = stages.find((s) => s.status === "running");
  if (running) return running;
  const started = stages.filter((s) => s.status !== "pending");
  return started.length ? started[started.length - 1] : stages[0];
}

function moveStage(delta) {
  const stages = stageList();
  if (!stages.length) return;
  const current = selectedStage();
  const index = Math.max(0, stages.findIndex((s) => s.id === current.id));
  const next = stages[Math.min(stages.length - 1, Math.max(0, index + delta))];
  state.pinnedStage = next.id;
  renderLive();
  const button = document.querySelector(`.step[data-stage="${next.id}"]`);
  if (button && document.activeElement && document.activeElement.classList.contains("step")) button.focus();
}

function renderBadge(report) {
  const badge = $("live-badge");
  const text = $("live-text");
  const runner = report && report.runner;
  if (state.offline) {
    badge.className = "live-badge is-offline";
    text.textContent = "offline";
  } else if (report && (report.verdict === "running" || (runner && runner.busy))) {
    badge.className = "live-badge is-live";
    text.textContent = "live run";
  } else {
    badge.className = "live-badge is-idle";
    text.textContent = "idle";
  }
  badge.title = state.updatedAt ? `Updated ${clock(state.updatedAt / 1000)}` : "";
}

function renderRunner(report) {
  const runner = report.runner || { enabled: false };
  const status = $("runner-status");
  status.replaceChildren();
  let iconName = "clock-counter-clockwise";
  let text = "Idle";
  if (!runner.enabled) {
    iconName = "warning";
    text = "Runs can't be started from this page";
  } else if (runner.busy) {
    iconName = "broadcast";
    text = "A run is in progress";
  } else if (runner.queued) {
    iconName = "hourglass-medium";
    text = "A run is queued and starts in a moment";
  } else if (runner.retry_after > 0) {
    iconName = "hourglass-medium";
    text = `Cooling down, next run possible in ${humanWait(runner.retry_after)}`;
  } else if (runner.next_scheduled) {
    text = `Ready. Next scheduled run in ${humanWait(Math.max(0, runner.next_scheduled - Date.now() / 1000))}`;
  }
  status.append(icon(iconName, "icon-sm"), el("span", null, text));
  const box = $("run-buttons");
  if (!box.childElementCount) {
    for (const scenario of report.scenarios || []) {
      const button = el("button", scenario.id === "full" ? "btn btn-primary" : "btn");
      button.type = "button";
      button.dataset.scenario = scenario.id;
      button.append(icon(SCENARIO_ICON[scenario.id] || "play", "icon-sm"), el("span", null, scenario.title));
      if (scenario.id === "full") button.setAttribute("aria-keyshortcuts", "R");
      button.addEventListener("click", () => requestRun(scenario.id, scenario.title, button));
      box.append(button);
    }
  }
  for (const button of box.querySelectorAll("button")) {
    const busy = state.pendingScenario === button.dataset.scenario;
    button.disabled = !runner.can_run || state.pendingScenario !== null;
    button.setAttribute("aria-busy", String(busy));
  }
}

function renderHistory(report) {
  const select = $("run-select");
  const runs = report.runs || [];
  const key = runs.map((r) => `${r.id}:${r.verdict}`).join("|") + `#${state.selectedRun}`;
  if (key === state.lastRunsKey) return;
  state.lastRunsKey = key;
  const latest = el("option", null, "Latest run (follow live)");
  latest.value = "";
  const options = [latest];
  for (const run of runs) {
    const option = el("option", null, `${dateTime(run.started)} · ${run.title} · ${TRIGGER_LABEL[run.trigger] || run.trigger} · ${run.verdict}`);
    option.value = run.id;
    options.push(option);
  }
  if (state.selectedRun && !runs.some((r) => r.id === state.selectedRun)) {
    const missing = el("option", null, `Run ${state.selectedRun} (no longer in history)`);
    missing.value = state.selectedRun;
    options.push(missing);
  }
  select.replaceChildren(...options);
  select.value = state.selectedRun || "";
}

function renderVerdict(report) {
  const holder = $("verdict");
  const pill = statusPill(report.verdict, report.verdict);
  pill.id = "verdict";
  pill.title = VERDICT_TEXT[report.verdict] || "";
  holder.replaceWith(pill);
  const runId = report.run ? report.run.id : null;
  if (runId && runId === state.lastRunId && state.lastVerdict === "running" && report.verdict !== "running") {
    announce(`Run finished: ${report.verdict}. ${VERDICT_TEXT[report.verdict]}.`, report.verdict === "pass" ? "ok" : "error");
  }
  state.lastRunId = runId;
  state.lastVerdict = report.verdict;
}

function count(stages, field, predicate) {
  return stages.reduce((total, s) => total + s[field].filter(predicate).length, 0);
}

function stat(label, iconName, value, sub, tone) {
  const card = el("div", `stat${tone ? ` is-${tone}` : ""}`);
  const head = el("p", "stat-label");
  head.append(icon(iconName, "icon-sm"), el("span", null, label));
  card.append(head, el("p", "stat-value", value), el("p", "stat-sub", sub));
  return card;
}

function renderStats(report) {
  const stages = report.stages;
  const runs = report.runs || [];
  const passed = runs.filter((r) => r.verdict === "pass").length;
  const failed = runs.filter((r) => r.verdict === "fail").length;
  const delivered = count(stages, "observed_bob", (o) => o === "ACCEPTED");
  const blocked = count(stages, "observed_bob", (o) => o.startsWith("REJECTED"));
  const leak = (version) => stages.find((s) => s.attack === "leak" && s.version === version);
  const leakText = (stage) => {
    if (!stage) return { value: "n/a", sub: "not part of this run" };
    const read = stage.observed_attacker.filter((o) => o === "DECRYPTED").length;
    const total = stage.expected_attacker.length;
    return { value: stage.observed_attacker.length ? `${read}/${total}` : "…", sub: stage.observed_attacker.length ? `messages read with the stolen key` : "waiting for this stage" };
  };
  const v1 = leakText(leak(1));
  const v2 = leakText(leak(2));
  const runner = report.runner || {};
  let next = "n/a";
  let nextSub = "scheduled full run";
  if (runner.busy) {
    next = "now";
    nextSub = "a run is in progress";
  } else if (runner.next_scheduled) {
    next = humanWait(Math.max(0, runner.next_scheduled - Date.now() / 1000));
  }
  $("stats").replaceChildren(
    stat("History", "clock-counter-clockwise", String(runs.length), `${passed} passed, ${failed} failed`, failed ? "warn" : "ok"),
    stat("Delivered", "check-circle", String(delivered), "messages Bob accepted in this run", "ok"),
    stat("Attacks blocked", "shield-check", String(blocked), "tampered, forged or replayed copies", "warn"),
    stat("Key leak, v1", "lock-simple-open", v1.value, v1.sub, "bad"),
    stat("Key leak, v2", "lock-simple", v2.value, v2.sub, "ok"),
    stat("Next run", "timer", next, nextSub),
  );
}

function renderStepper(report, current) {
  const list = $("stepper");
  const ids = report.stages.map((s) => s.id).join(",");
  if (list.dataset.ids !== ids) {
    list.dataset.ids = ids;
    const items = report.stages.map((stage) => {
      const li = el("li");
      const button = el("button", "step");
      button.type = "button";
      button.dataset.stage = stage.id;
      button.addEventListener("click", () => {
        state.pinnedStage = stage.id;
        renderLive();
      });
      li.append(button);
      return li;
    });
    list.replaceChildren(...items);
  }
  for (const stage of report.stages) {
    const button = list.querySelector(`.step[data-stage="${stage.id}"]`);
    const meta = STATUS_META[stage.status] || STATUS_META.pending;
    button.replaceChildren(
      el("span", "step-version", `v${stage.version}`),
      el("span", "step-name", stage.title),
      icon(meta.icon, `step-status status-${stage.status}${stage.status === "running" ? " spin" : ""}`),
    );
    button.setAttribute("aria-current", String(current && current.id === stage.id));
    button.setAttribute("aria-label", `v${stage.version} ${stage.title}: ${meta.label}`);
  }
}

function node(kind, name, sub, iconName, extra) {
  const wrap = el("div", `node node-${kind}${extra ? ` ${extra}` : ""}`);
  const badge = el("div", "node-badge");
  badge.append(icon(iconName, "icon-lg"));
  const text = el("div");
  text.append(el("div", "node-name", name), el("div", "node-sub", sub));
  wrap.append(badge, text);
  return wrap;
}

function wire(active, tainted, flowing) {
  const line = el("div", `wire${active ? " is-active" : ""}${tainted ? " is-tainted" : ""}${flowing ? " is-flowing" : ""}`);
  line.setAttribute("aria-hidden", "true");
  line.append(el("span", "packet"));
  return line;
}

function sizeWires() {
  for (const line of document.querySelectorAll(".wire")) {
    line.style.setProperty("--wire-length", `${Math.max(0, line.clientWidth - 8)}px`);
  }
}

function renderRoute(stage) {
  const title = $("route-title");
  const status = $("route-status");
  const diagram = $("route");
  const messages = $("route-messages");
  const why = $("route-why");
  if (!stage) {
    title.textContent = "No stage yet";
    status.replaceChildren();
    diagram.replaceChildren();
    messages.replaceChildren(el("p", "empty-state", "Waiting for the first run to start."));
    why.textContent = "";
    return;
  }
  const route = ROUTES[stage.attack] || ROUTES.normal;
  const flowing = stage.status === "running" && !MOTION_REDUCED.matches;
  title.textContent = `v${stage.version} · ${stage.title}`;
  status.replaceChildren(statusPill(stage.status));
  const onPath = route.proxy !== null;
  diagram.replaceChildren(
    node("alice", "alice", "sender", "user"),
    wire(true, false, flowing),
    node("attacker", "attacker", onPath ? `${route.proxy} · ${route.action}` : route.action, "detective", onPath ? "" : "is-offline"),
    wire(true, onPath && route.taint, flowing),
    node("bob", "bob", `:9000 · protocol v${stage.version}`, "user"),
  );
  diagram.setAttribute("role", "img");
  diagram.setAttribute("aria-label", onPath ? `Alice sends to Bob through the attacker, who ${route.action}.` : "Alice sends directly to Bob; the attacker is not on the path.");
  const rows = [];
  const bobRow = el("div", "msg-row");
  bobRow.append(el("span", "msg-row-label", "bob logged"), chipList(stage.observed_bob, stage.expected_bob));
  rows.push(bobRow);
  if (stage.expected_attacker.length) {
    const attackerRow = el("div", "msg-row");
    attackerRow.append(el("span", "msg-row-label", "stolen key"), chipList(stage.observed_attacker, stage.expected_attacker));
    rows.push(attackerRow);
  }
  if (stage.attacker_saw_plaintext) {
    rows.push(el("p", "stage-alert", "The attacker's log contains message plaintext. Encryption failed in this stage."));
  }
  messages.replaceChildren(...rows);
  const strong = el("strong", null, "Why: ");
  why.replaceChildren(document.createTextNode(`${stage.explain} `), strong, document.createTextNode(stage.why));
  requestAnimationFrame(sizeWires);
}

function logList(lines, startedAt, limit) {
  const list = el("ol", "log");
  const shown = limit ? lines.slice(-limit) : lines;
  if (!shown.length) {
    const li = el("li");
    li.append(el("span", "empty", "No log lines yet."));
    list.append(li);
    return list;
  }
  for (const line of shown) {
    const li = el("li", `kind-${line.kind}`);
    const offset = startedAt === null ? "" : `+${Math.max(0, line.t - startedAt).toFixed(1)}s`;
    li.append(el("span", "time", offset), el("span", `src src-${line.source}`, line.source), el("span", "text", line.line));
    list.append(li);
  }
  return list;
}

function renderLive() {
  const report = state.report;
  if (!report) return;
  const current = selectedStage();
  renderStepper(report, current);
  renderRoute(current);
  const log = logList(current ? current.lines : [], report.started_at, 40);
  log.id = "stage-log";
  $("stage-log").replaceWith(log);
}

function renderMatrix(report) {
  const rows = report.matrix.map((row) => {
    const card = el("article", "matrix-row");
    const head = el("div", "matrix-attack");
    const name = el("h3", "matrix-attack-name");
    name.append(icon(SCENARIO_ICON[row.attack] || "play", "icon-sm"), el("span", null, row.title));
    head.append(name, el("p", "matrix-attack-text", (ROUTES[row.attack] || ROUTES.normal).proxy ? `attacker ${ROUTES[row.attack].action}` : "no attacker on the path"));
    card.append(head);
    const stagesById = Object.fromEntries(report.stages.map((s) => [s.id, s]));
    for (const version of ["v1", "v2"]) {
      const cell = row.cells[version];
      const td = el("div", "matrix-cell");
      if (cell) {
        const stage = stagesById[cell.stage];
        const top = el("div", "matrix-cell-head");
        top.append(el("span", "matrix-version", version === "v1" ? "v1 · hash + RSA" : "v2 · AEAD + ratchet"), statusPill(cell.status));
        td.append(top, chipList(cell.observed_bob, stage ? stage.expected_bob : []));
        if (stage && stage.expected_attacker.length) {
          td.append(el("span", "cell-label", "with the stolen key:"), chipList(cell.observed_attacker, stage.expected_attacker));
        }
        td.append(el("p", "matrix-why", cell.why));
      }
      card.append(td);
    }
    return card;
  });
  if (!rows.length) rows.push(el("p", "empty-state", "No run yet."));
  $("matrix").replaceChildren(...rows);
}

function renderTimeline(report) {
  $("setup-count").textContent = `${report.setup.length} lines`;
  const setup = logList(report.setup, report.started_at);
  setup.id = "setup-lines";
  $("setup-lines").replaceWith(setup);
  const cards = report.stages.map((stage) => {
    const card = el("details", "stage-card");
    const remembered = state.openStages.get(stage.id);
    card.open = remembered !== undefined ? remembered : stage.status === "running" || stage.status === "fail";
    card.addEventListener("toggle", () => state.openStages.set(stage.id, card.open));
    const summary = el("summary");
    summary.append(el("span", "step-version", `v${stage.version}`), el("span", "stage-name", stage.title), statusPill(stage.status), el("span", "stage-count", `${stage.lines.length} lines`));
    const text = el("p", "stage-body-text", `${stage.explain} ${stage.why}`);
    const expect = el("div", "stage-expect");
    expect.append(el("span", "cell-label", "bob:"), chipList(stage.observed_bob, stage.expected_bob));
    if (stage.expected_attacker.length) expect.append(el("span", "cell-label", "stolen key:"), chipList(stage.observed_attacker, stage.expected_attacker));
    card.append(summary, text, expect);
    if (stage.attacker_saw_plaintext) card.append(el("p", "stage-alert", "The attacker's log contains message plaintext. Encryption failed in this stage."));
    card.append(logList(stage.lines, report.started_at));
    return card;
  });
  $("stages").replaceChildren(...cards);
  if (report.finish.length) {
    const card = el("details", "stage-card");
    card.open = true;
    const summary = el("summary");
    summary.append(el("span", "stage-name", "Finished"), el("span", "stage-count", `${report.finish.length} lines`));
    card.append(summary, logList(report.finish, report.started_at));
    $("finish").replaceChildren(card);
  } else {
    $("finish").replaceChildren();
  }
}

function render(report) {
  state.report = report;
  renderBadge(report);
  renderRunner(report);
  renderHistory(report);
  renderVerdict(report);
  renderStats(report);
  renderLive();
  renderMatrix(report);
  renderTimeline(report);
}

function timingCard(title, data, keys, labels, tone, lesson) {
  const card = el("article", `timing-card is-${tone}`);
  const ratio = data.ratio === null ? "n/a" : `×${data.ratio}`;
  card.append(el("h3", "timing-title", title), el("p", "timing-ratio", ratio));
  const values = keys.map((k) => data[k]);
  const max = Math.max(...values, 0.0001);
  const bars = el("dl", "bars");
  keys.forEach((key, i) => {
    const row = el("div", "bar-row");
    row.append(el("dt", null, labels[i]), el("dd", null, `${data[key]} µs`));
    const track = el("div", "bar-track");
    track.setAttribute("aria-hidden", "true");
    const fill = el("div", "bar-fill");
    fill.style.width = `${Math.max(2, (data[key] / max) * 100)}%`;
    track.append(fill);
    row.append(track);
    bars.append(row);
  });
  card.append(bars, el("p", "timing-lesson", lesson));
  return card;
}

async function loadTiming(force) {
  if (!force && Date.now() - state.timingLoadedAt < 60000) return;
  if (force && Date.now() - state.timingLoadedAt < 5000) return;
  try {
    const response = await fetch("/api/timing", { cache: "no-store" });
    const data = await response.json();
    state.timingLoadedAt = Date.now();
    if (!data.parameters) {
      $("timing").replaceChildren(el("p", "empty-state", "No measurement yet. It runs right after the first demo run."));
      return;
    }
    const p = data.parameters;
    const weights = [`${p.low_weight_ones} one-bits`, `${p.high_weight_ones} one-bits`];
    const positions = ["mismatch at byte 1", `mismatch at byte ${p.compare_bytes}`];
    $("timing").replaceChildren(
      timingCard(`Naive square-and-multiply, ${p.bits}-bit exponent`, data.modexp_naive, ["low_weight_us", "high_weight_us"], weights, "leaky", "Every 1 bit costs an extra multiplication, so runtime tracks the secret exponent. An RSA private key leaks through timing."),
      timingCard("Python's built-in pow()", data.modexp_builtin, ["low_weight_us", "high_weight_us"], weights, "mild", "A windowed method hides most of the pattern, but it is not designed to be constant time. Real libraries add blinding."),
      timingCard(`Early-exit compare, ${p.compare_bytes} bytes`, data.compare_naive, ["mismatch_first_byte_us", "mismatch_last_byte_us"], positions, "leaky", "Stops at the first differing byte, so response time reveals how much of a guessed tag was right."),
      timingCard("hmac.compare_digest", data.compare_constant_time, ["mismatch_first_byte_us", "mismatch_last_byte_us"], positions, "safe", "Constant time, so the ratio stays near 1. The protocol uses this for every hash, tag and nonce check."),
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
  clearTimeout(state.timer);
  if (document.hidden) {
    state.timer = setTimeout(refresh, 10000);
    return;
  }
  try {
    const query = state.selectedRun ? `?run=${encodeURIComponent(state.selectedRun)}` : "";
    const response = await fetch(`/api/report${query}`, { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const report = await response.json();
    state.offline = false;
    state.updatedAt = Date.now();
    render(report);
    if (state.tab === "lessons" || !state.timingLoadedAt) loadTiming(false);
    schedule(report);
  } catch (error) {
    state.offline = true;
    renderBadge(state.report);
    state.timer = setTimeout(refresh, 5000);
  }
}

async function requestRun(scenario, title) {
  if (state.pendingScenario) return;
  state.pendingScenario = scenario;
  if (state.report) renderRunner(state.report);
  announce(`Requesting: ${title}…`);
  try {
    const response = await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-SMP-Request": "run" },
      body: JSON.stringify({ scenario }),
    });
    const data = await response.json();
    if (response.status === 202) {
      announce(`Queued: ${title}. It starts within a few seconds.`, "ok");
      state.selectedRun = null;
      state.pinnedStage = null;
      state.openStages.clear();
      state.lastRunsKey = "";
      if (state.tab !== "live") activateTab("live");
      syncUrl();
    } else {
      const wait = data.retry_after ? ` Try again in ${humanWait(data.retry_after)}.` : "";
      announce(`${data.error ? data.error.charAt(0).toUpperCase() + data.error.slice(1) : "Request refused"}.${wait}`, "error");
    }
  } catch (error) {
    announce("Could not reach the server. Check your connection and try again.", "error");
  } finally {
    state.pendingScenario = null;
    setTimeout(refresh, 1200);
  }
}

async function copyLink() {
  const url = currentUrl().href;
  try {
    await navigator.clipboard.writeText(url);
    announce("Link copied to the clipboard.", "ok");
  } catch (error) {
    announce(`Copy failed. The link is: ${url}`, "error");
  }
}

function followLatest() {
  state.selectedRun = null;
  state.pinnedStage = null;
  state.lastRunsKey = "";
  syncUrl();
  refresh();
}

function openHelp() {
  const dialog = $("help-dialog");
  if (!dialog.open) dialog.showModal();
}

function isTypingTarget(target) {
  return target instanceof HTMLElement && (target.isContentEditable || ["INPUT", "SELECT", "TEXTAREA"].includes(target.tagName));
}

function onKeydown(event) {
  if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
  if ($("help-dialog").open || isTypingTarget(event.target)) return;
  const key = event.key;
  if (["1", "2", "3", "4"].includes(key)) {
    activateTab(TABS[Number(key) - 1], { focusTab: true });
  } else if (key === "?") {
    openHelp();
  } else if (key === "r" || key === "R") {
    const button = document.querySelector('#run-buttons button[data-scenario="full"]');
    if (button && !button.disabled) button.click();
    else announce("A run can't start right now. See the status above the buttons.", "error");
  } else if (key === "j" || key === "J") {
    if (state.tab !== "live") activateTab("live");
    moveStage(-1);
  } else if (key === "k" || key === "K") {
    if (state.tab !== "live") activateTab("live");
    moveStage(1);
  } else if (key === "l" || key === "L") {
    followLatest();
    announce("Following the latest run.");
  } else if (key === "c" || key === "C") {
    copyLink();
  } else {
    return;
  }
  event.preventDefault();
}

function onTabKeydown(event) {
  const index = TABS.indexOf(event.currentTarget.dataset.tab);
  let next = null;
  if (event.key === "ArrowRight") next = TABS[(index + 1) % TABS.length];
  else if (event.key === "ArrowLeft") next = TABS[(index - 1 + TABS.length) % TABS.length];
  else if (event.key === "Home") next = TABS[0];
  else if (event.key === "End") next = TABS[TABS.length - 1];
  if (next) {
    event.preventDefault();
    activateTab(next, { focusTab: true });
  }
}

function init() {
  readUrl();
  for (const tab of document.querySelectorAll('[role="tab"]')) {
    tab.addEventListener("click", () => activateTab(tab.dataset.tab));
    tab.addEventListener("keydown", onTabKeydown);
  }
  for (const link of document.querySelectorAll("[data-goto]")) {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      activateTab(link.dataset.goto, { focusPanel: true });
    });
  }
  $("run-select").addEventListener("change", (event) => {
    state.selectedRun = event.target.value || null;
    state.pinnedStage = null;
    state.openStages.clear();
    state.lastRunsKey = "";
    syncUrl();
    refresh();
  });
  $("copy-link").addEventListener("click", copyLink);
  $("help-button").addEventListener("click", openHelp);
  $("help-close").addEventListener("click", () => $("help-dialog").close());
  $("help-dialog").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) event.currentTarget.close();
  });
  document.addEventListener("keydown", onKeydown);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refresh();
  });
  window.addEventListener("hashchange", () => {
    readUrl();
    activateTab(state.tab);
    state.lastRunsKey = "";
    refresh();
  });
  window.addEventListener("resize", () => requestAnimationFrame(sizeWires));
  activateTab(state.tab);
  refresh();
}

init();
