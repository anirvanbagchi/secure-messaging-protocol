import json
import threading
from pathlib import Path

import pytest

from smp import channel, cli, demo, logtee, report, scenarios
from smp.attacker import AttackMode, run_proxy


class JsonlLog:
    def __init__(self, path: Path, source: str) -> None:
        self.path = path
        self.source = source
        self.lock = threading.Lock()
        self.lines: list[str] = []

    def __call__(self, line: str) -> None:
        with self.lock, self.path.open("a", encoding="utf-8") as handle:
            handle.write(logtee.record(self.source, line))
            self.lines.append(line)


class Network:
    def __init__(self, tmp_path: Path, alice_keys, bob_keys) -> None:
        self.logs = tmp_path / "logs"
        self.keys = tmp_path / "keys"
        self.requests = tmp_path / "requests"
        self.leak = tmp_path / "leak"
        for path in (self.logs, self.keys, self.requests, self.leak):
            path.mkdir()
        alice_pub, alice_priv = alice_keys
        bob_pub, bob_priv = bob_keys
        cli.save_keypair(self.keys, "alice", alice_pub, alice_priv)
        cli.save_keypair(self.keys, "bob", bob_pub, bob_priv)
        self.log = {name: JsonlLog(self.logs / f"{name}.jsonl", name) for name in ("alice", "bob", "attacker")}
        self.sockets = []
        self.threads = []
        bob_sock = channel.listen(channel.HOST, 0)
        self.bob_port = bob_sock.getsockname()[1]
        self._serve(bob_sock, lambda s: cli.run_bob_connection(s, bob_priv, alice_pub, log=self.log["bob"]))
        self.ports = {}
        modes = {"passive": (AttackMode.PASSIVE, False), "tamper": (AttackMode.TAMPER, False), "forge": (AttackMode.TAMPER, True), "replay": (AttackMode.REPLAY, False), "record": (AttackMode.RECORD, False)}
        for name, (mode, recompute) in modes.items():
            sock = channel.listen(channel.HOST, 0)
            self.ports[name] = sock.getsockname()[1]
            self._serve(sock, lambda s, m=mode, r=recompute: run_proxy(s, channel.HOST, self.bob_port, m, r, self.log["attacker"], self.leak))

    def _serve(self, sock, handler) -> None:
        def loop() -> None:
            while True:
                try:
                    handler(sock)
                except (channel.ChannelError, OSError):
                    return

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.sockets.append(sock)
        self.threads.append(thread)

    def config(self, **overrides) -> demo.RunnerConfig:
        values = dict(
            keys_dir=self.keys, logs_dir=self.logs, requests_dir=self.requests, leak_dir=self.leak,
            bob_host=channel.HOST, bob_port=self.bob_port, attacker_host=channel.HOST, proxy_ports=self.ports,
            stage_pause=0.2, start_delay=0.0, cooldown_seconds=30.0, history=3,
        )
        values.update(overrides)
        return demo.RunnerConfig(**values)

    def close(self) -> None:
        for sock in self.sockets:
            sock.close()


@pytest.fixture
def network(tmp_path, alice_keys, bob_keys):
    net = Network(tmp_path, alice_keys, bob_keys)
    try:
        yield net
    finally:
        net.close()


def test_full_run_passes_end_to_end(network):
    runner = demo.Runner(network.config(), log=network.log["alice"])
    meta = runner.run("full", "manual")
    assert meta["verdict"] == "pass", meta
    assert set(meta["stages"].values()) == {"pass"}
    runs = demo.read_runs(network.logs)
    assert runs[-1]["id"] == meta["id"] and runs[-1]["finished"] >= runs[-1]["started"]
    state = demo.read_state(network.logs)
    assert state["state"] == "idle" and state["cooldown_until"] > meta["finished"]
    assert list(network.leak.glob("*.json")) == []
    attacker_text = "\n".join(network.log["attacker"].lines)
    assert "LOCKED" in attacker_text and "DECRYPTED" in attacker_text
    result = report.build_report(report.window(report.load_events(network.logs), meta), "full")
    assert result["verdict"] == "pass"


def test_history_is_capped(network):
    runner = demo.Runner(network.config(history=2), log=network.log["alice"])
    ids = [runner.run("normal", "button")["id"] for _ in range(3)]
    assert [r["id"] for r in demo.read_runs(network.logs)] == ids[1:]


def test_stage_error_is_logged_and_fails_the_run(network, monkeypatch):
    config = network.config(proxy_ports={**network.ports, "replay": 1})
    runner = demo.Runner(config, log=network.log["alice"])
    original = channel.connect
    monkeypatch.setattr(channel, "connect", lambda host, port, timeout=10.0: original(host, port, timeout=0.3))
    meta = runner.run("replay", "button")
    assert meta["verdict"] == "fail"
    assert any("stage error v1-replay" in line for line in network.log["alice"].lines)


def test_loop_handles_requests_and_schedule(network, monkeypatch):
    times = iter(range(10_000, 1_000_000, 7))
    runner = demo.Runner(network.config(rerun_minutes=0.0001), log=network.log["alice"], clock=lambda: float(next(times)))
    calls = []
    monkeypatch.setattr(runner, "run", lambda scenario, trigger: calls.append((scenario, trigger)) or {"verdict": "pass"})
    monkeypatch.setattr(runner, "run_timing", lambda: calls.append(("timing", "-")))
    (network.requests / demo.REQUEST_FILE).write_text(json.dumps({"scenario": "replay"}))
    runner.loop(max_iterations=2, poll=0)
    assert calls[:3] == [("full", "deploy"), ("timing", "-"), ("replay", "button")]
    assert ("full", "schedule") in calls


def test_take_request_validates(tmp_path):
    assert demo.take_request(tmp_path) is None
    (tmp_path / demo.REQUEST_FILE).write_text(json.dumps({"scenario": "../../x"}))
    assert demo.take_request(tmp_path) is None
    assert not (tmp_path / demo.REQUEST_FILE).exists()
    (tmp_path / demo.REQUEST_FILE).write_text("{broken")
    assert demo.take_request(tmp_path) is None
    (tmp_path / demo.REQUEST_FILE).write_text(json.dumps({"scenario": "leak"}))
    assert demo.take_request(tmp_path) == "leak"


def test_state_helpers(tmp_path):
    assert demo.read_runs(tmp_path) == []
    (tmp_path / demo.RUNS_FILE).write_text(json.dumps([{"id": "1-1"}, "junk", {"no": "id"}]))
    assert demo.read_runs(tmp_path) == [{"id": "1-1"}]
    (tmp_path / demo.RUNS_FILE).write_text(json.dumps({"not": "a list"}))
    assert demo.read_runs(tmp_path) == []
    assert demo.is_busy({"state": "running", "updated": 100.0}, 200.0) is True
    assert demo.is_busy({"state": "running", "updated": 100.0}, 100.0 + demo.STALE_RUNNING_SECONDS + 1) is False
    assert demo.is_busy({"state": "idle", "updated": 100.0}, 100.0) is False


def test_scenario_catalog_is_consistent():
    assert set(scenarios.SCENARIOS) == {"full", *scenarios.ATTACK_IDS}
    assert len(scenarios.stages_for("full")) == 2 * len(scenarios.ATTACKS)
    for item in scenarios.ATTACKS:
        assert item["proxy"] is None or item["proxy"] in scenarios.PROXY_PORTS
        for version in scenarios.VERSIONS:
            expected = item["expected"][version]["bob"]
            replays = expected.count("REJECTED ReplayError")
            assert len(expected) == item["messages"] + replays
