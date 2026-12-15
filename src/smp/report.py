import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from smp import scenarios

SOURCES: tuple[str, ...] = ("keygen", "alice", "bob", "attacker")
MAX_LINES_PER_SOURCE: int = 20000
GRACE_SECONDS: float = 1.5
DEPLOY_LOOKBACK_SECONDS: float = 120.0

_BOB_OUTCOME_RE = re.compile(r"^\[bob\] (ACCEPTED|REJECTED \w+)")
_LEAK_OUTCOME_RE = re.compile(r"^\[attacker:record\] seq=(\d+) (DECRYPTED|LOCKED|FAILED)\b")
_RUN_COMPLETE = "## RUN COMPLETE"

_cache: dict[Path, tuple[tuple[Any, ...], list[dict[str, Any]]]] = {}


def _signature(paths: list[Path]) -> tuple[Any, ...]:
    parts = []
    for path in paths:
        try:
            stat = path.stat()
            parts.append((str(path), stat.st_mtime_ns, stat.st_size))
        except OSError:
            parts.append((str(path), None, None))
    return tuple(parts)


def _read_source(logs_dir: Path, source: str) -> list[str]:
    lines: list[str] = []
    for path in (logs_dir / f"{source}.jsonl.1", logs_dir / f"{source}.jsonl"):
        try:
            lines.extend(path.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            continue
    return lines[-MAX_LINES_PER_SOURCE:]


def load_events(logs_dir: Path, sources: Iterable[str] = SOURCES) -> list[dict[str, Any]]:
    logs_dir = Path(logs_dir)
    sources = tuple(sources)
    paths = [logs_dir / f"{s}.jsonl{suffix}" for s in sources for suffix in ("", ".1")]
    signature = (sources, _signature(paths))
    cached = _cache.get(logs_dir)
    if cached and cached[0] == signature:
        return cached[1]
    events: list[dict[str, Any]] = []
    order = 0
    for source in sources:
        for raw in _read_source(logs_dir, source):
            try:
                item = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(item, dict):
                continue
            t, line = item.get("t"), item.get("line")
            if not isinstance(t, (int, float)) or isinstance(t, bool) or not isinstance(line, str):
                continue
            events.append({"t": float(t), "source": source, "line": line, "order": order})
            order += 1
    events.sort(key=lambda e: (e["t"], e["order"]))
    _cache[logs_dir] = (signature, events)
    return events


def window(events: list[dict[str, Any]], run: dict[str, Any] | None) -> list[dict[str, Any]]:
    if run is None:
        return events
    start = float(run.get("started") or 0.0)
    if run.get("trigger") == "deploy":
        start -= DEPLOY_LOOKBACK_SECONDS
    finished = run.get("finished")
    end = float(finished) + GRACE_SECONDS if finished else float("inf")
    return [e for e in events if start <= e["t"] <= end]


def classify(source: str, line: str) -> str:
    outcome = _BOB_OUTCOME_RE.match(line) if source == "bob" else None
    if outcome:
        return "accepted" if outcome.group(1) == "ACCEPTED" else "rejected"
    leak = _LEAK_OUTCOME_RE.match(line) if source == "attacker" else None
    if leak:
        return "exposed" if leak.group(2) == "DECRYPTED" else "protected"
    if "CONNECTION ERROR" in line or "HANDSHAKE FAILED" in line or line.startswith("error:") or "stage error" in line:
        return "error"
    if "SIMULATED COMPROMISE" in line:
        return "attack"
    if source == "attacker" and ("modified ciphertext" in line or "replaying seq" in line or "leaked" in line):
        return "attack"
    if "## " in line:
        return "banner"
    if "handshake complete" in line:
        return "handshake"
    return "info"


def _is_divider(line: str) -> bool:
    body = line.split("]", 1)[-1].strip()
    return not body or set(body) <= {"#", "="}


def _status(stage: dict[str, Any], started: bool, active: bool) -> str:
    if not started:
        return "pending"
    if stage["attacker_saw_plaintext"]:
        return "fail"
    pairs = [(stage["observed_bob"], stage["expected_bob"]), (stage["observed_attacker"], stage["expected_attacker"])]
    if all(observed == expected for observed, expected in pairs):
        return "pass"
    if active and all(observed == expected[: len(observed)] for observed, expected in pairs):
        return "running"
    return "fail"


def build_report(events: list[dict[str, Any]], scenario: str = "full") -> dict[str, Any]:
    if scenario not in scenarios.SCENARIOS:
        scenario = "full"
    catalog = scenarios.stages_for(scenario)
    stages = {s["id"]: {**s, "observed_bob": [], "observed_attacker": [], "attacker_saw_plaintext": False, "lines": []} for s in catalog}
    setup: list[dict[str, Any]] = []
    finish: list[dict[str, Any]] = []
    started: list[str] = []
    current: str | None = None
    complete = False
    for event in events:
        source, line = event["source"], event["line"]
        if source == "alice":
            match = scenarios.STAGE_RE.search(line)
            if match and match.group(1) in stages:
                current = match.group(1)
                stage = stages[current]
                stage["observed_bob"], stage["observed_attacker"], stage["lines"] = [], [], []
                stage["attacker_saw_plaintext"] = False
                if current in started:
                    started.remove(current)
                started.append(current)
                complete = False
            elif _RUN_COMPLETE in line:
                current = "finish"
                complete = True
        if _is_divider(line):
            continue
        item = {"t": event["t"], "source": source, "line": line, "kind": classify(source, line)}
        if current is None:
            setup.append(item)
            continue
        if current == "finish":
            finish.append(item)
            continue
        stage = stages[current]
        stage["lines"].append(item)
        bob = _BOB_OUTCOME_RE.match(line) if source == "bob" else None
        if bob:
            stage["observed_bob"].append(bob.group(1))
        leak = _LEAK_OUTCOME_RE.match(line) if source == "attacker" else None
        if leak:
            stage["observed_attacker"].append(leak.group(2))
        if source == "attacker" and not stage["plaintext_allowed"] and scenarios.PLAINTEXT_RE.search(line):
            stage["attacker_saw_plaintext"] = True
    active = started[-1] if started and not complete else None
    ordered = []
    for item in catalog:
        stage = stages[item["id"]]
        stage["status"] = _status(stage, item["id"] in started, item["id"] == active)
        ordered.append(stage)
    statuses = [s["status"] for s in ordered]
    if not events:
        verdict = "waiting"
    elif "fail" in statuses:
        verdict = "fail"
    elif complete and all(s == "pass" for s in statuses):
        verdict = "pass"
    elif complete:
        verdict = "fail"
    else:
        verdict = "running"
    matrix = []
    for attack_id in scenarios.SCENARIOS[scenario]["attacks"]:
        row = {"attack": attack_id, "title": scenarios.attack(attack_id)["title"], "cells": {}}
        for stage in ordered:
            if stage["attack"] == attack_id:
                row["cells"][f"v{stage['version']}"] = {
                    "stage": stage["id"],
                    "status": stage["status"],
                    "observed_bob": stage["observed_bob"],
                    "observed_attacker": stage["observed_attacker"],
                    "why": stage["why"],
                }
        matrix.append(row)
    return {
        "verdict": verdict,
        "complete": complete,
        "scenario": scenario,
        "started_at": events[0]["t"] if events else None,
        "setup": setup,
        "stages": ordered,
        "matrix": matrix,
        "finish": finish,
    }
