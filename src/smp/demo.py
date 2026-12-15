import argparse
import json
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from smp import channel, cli, report, scenarios, timing
from smp.rsa import RSAPrivateKey, RSAPublicKey

RUNS_FILE = "runs.json"
STATE_FILE = "runner.json"
TIMING_FILE = "timing.json"
REQUEST_FILE = "pending.json"
STALE_RUNNING_SECONDS = 900.0


def atomic_write_json(path: Path, data: Any) -> None:
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, path)


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def read_runs(logs_dir: Path) -> list[dict[str, Any]]:
    runs = read_json(Path(logs_dir) / RUNS_FILE, [])
    return [r for r in runs if isinstance(r, dict) and isinstance(r.get("id"), str)] if isinstance(runs, list) else []


def read_state(logs_dir: Path) -> dict[str, Any]:
    state = read_json(Path(logs_dir) / STATE_FILE, {})
    return state if isinstance(state, dict) else {}


def is_busy(state: dict[str, Any], now: float) -> bool:
    if state.get("state") != "running":
        return False
    updated = state.get("updated")
    return isinstance(updated, (int, float)) and now - updated < STALE_RUNNING_SECONDS


def take_request(requests_dir: Path) -> str | None:
    path = Path(requests_dir) / REQUEST_FILE
    data = read_json(path, None)
    try:
        path.unlink()
    except OSError:
        pass
    if isinstance(data, dict) and data.get("scenario") in scenarios.SCENARIOS:
        return data["scenario"]
    return None


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class RunnerConfig:
    keys_dir: Path
    logs_dir: Path
    requests_dir: Path
    leak_dir: Path
    bob_host: str = "bob"
    bob_port: int = channel.DEFAULT_BOB_PORT
    attacker_host: str = "attacker"
    proxy_ports: dict[str, int] = field(default_factory=lambda: dict(scenarios.PROXY_PORTS))
    rerun_minutes: float = 60.0
    cooldown_seconds: float = 30.0
    history: int = 24
    stage_pause: float = 3.0
    start_delay: float = 3.0
    my_id: str = "alice"
    peer_id: str = "bob"


class Runner:
    def __init__(self, config: RunnerConfig, log: Callable[[str], None] | None = None, clock: Callable[[], float] = time.time) -> None:
        self.config = config
        self.log = log or (lambda line: print(line, flush=True))
        self.clock = clock
        self.counter = 0
        self.cooldown_until = 0.0
        self.next_scheduled = 0.0
        self._keys: tuple[RSAPrivateKey, RSAPublicKey] | None = None

    def keys(self) -> tuple[RSAPrivateKey, RSAPublicKey]:
        if self._keys is None:
            self._keys = (
                cli.load_private_key(self.config.keys_dir, self.config.my_id),
                cli.load_public_key(self.config.keys_dir, self.config.peer_id),
            )
        return self._keys

    def write_state(self, state: str, current: str | None = None) -> None:
        atomic_write_json(
            Path(self.config.logs_dir) / STATE_FILE,
            {
                "state": state,
                "current_run": current,
                "next_scheduled": self.next_scheduled or None,
                "cooldown_until": self.cooldown_until,
                "rerun_minutes": self.config.rerun_minutes,
                "cooldown_seconds": self.config.cooldown_seconds,
                "updated": self.clock(),
            },
        )

    def _save_run(self, meta: dict[str, Any]) -> None:
        runs = [r for r in read_runs(self.config.logs_dir) if r.get("id") != meta["id"]]
        runs.append(meta)
        atomic_write_json(Path(self.config.logs_dir) / RUNS_FILE, runs[-self.config.history :])

    def _banner(self, text: str) -> None:
        self.log("")
        self.log("[demo] " + "#" * 66)
        self.log(f"[demo] ## {text}")
        self.log("[demo] " + "#" * 66)

    def _target(self, attack: dict[str, Any]) -> tuple[str, int]:
        if attack["proxy"] is None:
            return self.config.bob_host, self.config.bob_port
        return self.config.attacker_host, self.config.proxy_ports[attack["proxy"]]

    def run_stage(self, stage: dict[str, Any]) -> None:
        attack = scenarios.attack(stage["attack"])
        host, port = self._target(attack)
        self._banner(f"STAGE {stage['id']} | {stage['title']} | protocol v{stage['version']}")
        self.log(f"[demo] route:  alice -> {host}:{port}" + ("" if attack["proxy"] is None else f" -> {self.config.bob_host}:{self.config.bob_port}"))
        expectation = ", ".join(stage["expected_bob"])
        if stage["expected_attacker"]:
            expectation += "; attacker with leaked key: " + ", ".join(stage["expected_attacker"])
        self.log(f"[demo] expect: bob {expectation}")
        self.log(f"[demo] why:    {stage['why']}")
        texts = ["hello bob", "transfer 10 coins to carol", "meet at the usual place", "the password is swordfish"]
        messages = [f"[{stage['id']}] {texts[i % len(texts)]}".encode() for i in range(attack["messages"])]
        private_key, peer_public = self.keys()
        try:
            cli.run_alice(
                host, port, private_key, peer_public, messages, self.config.my_id, self.config.peer_id, self.log,
                version=stage["version"], leak_after=attack.get("leak_after"), leak_dir=Path(self.config.leak_dir),
            )
        except Exception as exc:
            self.log(f"[demo] stage error {stage['id']}: {type(exc).__name__}: {exc}")
        time.sleep(self.config.stage_pause)

    def run(self, scenario: str, trigger: str) -> dict[str, Any]:
        self.counter += 1
        started = self.clock()
        run_id = f"{int(started)}-{self.counter}"
        meta: dict[str, Any] = {"id": run_id, "trigger": trigger, "scenario": scenario, "title": scenarios.SCENARIOS[scenario]["title"], "started": started, "finished": None, "verdict": "running"}
        self._save_run(meta)
        self.write_state("running", run_id)
        self._banner(f"RUN {run_id} started (trigger={trigger}, scenario={scenario})")
        for stage in scenarios.stages_for(scenario):
            self.write_state("running", run_id)
            self.run_stage(stage)
        self._banner(f"RUN COMPLETE {run_id}")
        time.sleep(report.GRACE_SECONDS)
        meta["finished"] = self.clock()
        events = report.window(report.load_events(self.config.logs_dir), meta)
        result = report.build_report(events, scenario)
        meta["verdict"] = result["verdict"]
        meta["stages"] = {s["id"]: s["status"] for s in result["stages"]}
        self._save_run(meta)
        self.log(f"[demo] run {run_id} verdict: {result['verdict'].upper()}")
        for leaked in Path(self.config.leak_dir).glob("*.json"):
            try:
                leaked.unlink()
            except OSError:
                pass
        self.cooldown_until = self.clock() + self.config.cooldown_seconds
        self.write_state("idle")
        return meta

    def run_timing(self) -> None:
        self.log("[demo] measuring timing side channels for the lesson page")
        try:
            result = timing.run_lesson()
        except Exception as exc:
            self.log(f"[demo] timing lesson failed: {type(exc).__name__}: {exc}")
            return
        atomic_write_json(Path(self.config.logs_dir) / TIMING_FILE, result)
        for line in timing.summary_lines(result):
            self.log(line)

    def loop(self, max_iterations: int | None = None, poll: float = 1.0) -> None:
        time.sleep(self.config.start_delay)
        self.next_scheduled = self.clock() + self.config.rerun_minutes * 60
        self.run("full", "deploy")
        self.run_timing()
        self.write_state("idle")
        iterations = 0
        last_heartbeat = self.clock()
        while max_iterations is None or iterations < max_iterations:
            iterations += 1
            scenario = take_request(self.config.requests_dir)
            now = self.clock()
            if scenario is not None:
                self.run(scenario, "button")
            elif now >= self.next_scheduled:
                self.next_scheduled = now + self.config.rerun_minutes * 60
                self.run("full", "schedule")
            elif now - last_heartbeat >= 10:
                self.write_state("idle")
                last_heartbeat = now
            time.sleep(poll)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m smp.demo", description="Scripted demo runner (Alice's side)")
    parser.add_argument("--keys-dir", default="/keys")
    parser.add_argument("--logs-dir", default="/logs")
    parser.add_argument("--requests-dir", default="/requests")
    parser.add_argument("--leak-dir", default="/leak")
    parser.add_argument("--bob-host", default="bob")
    parser.add_argument("--attacker-host", default="attacker")
    parser.add_argument("--once", choices=sorted(scenarios.SCENARIOS), default=None)
    args = parser.parse_args(argv)
    config = RunnerConfig(
        keys_dir=Path(args.keys_dir),
        logs_dir=Path(args.logs_dir),
        requests_dir=Path(args.requests_dir),
        leak_dir=Path(args.leak_dir),
        bob_host=args.bob_host,
        attacker_host=args.attacker_host,
        rerun_minutes=_env_float("SMP_RERUN_MINUTES", 60.0),
        cooldown_seconds=_env_float("SMP_COOLDOWN_SECONDS", 30.0),
        history=int(_env_float("SMP_HISTORY", 24)),
        stage_pause=_env_float("SMP_STAGE_PAUSE", 3.0),
        start_delay=_env_float("SMP_START_DELAY", 3.0),
    )
    runner = Runner(config)
    if args.once:
        meta = runner.run(args.once, "manual")
        return 0 if meta["verdict"] == "pass" else 1
    runner.loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
