import io
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from smp import channel, cli, logtee, viewer
from smp.attacker import AttackMode, run_proxy

BANNERS = {
    "1": "[demo] ## STAGE 1/4  NORMAL EXCHANGE",
    "2": "[demo] ## STAGE 2/4  PASSIVE EAVESDROPPER",
    "3a": "[demo] ## STAGE 3a/4 TAMPER: FLIP ONE CIPHERTEXT BIT",
    "3b": "[demo] ## STAGE 3b/4 TAMPER: FLIP ONE BIT AND RECOMPUTE THE HASH",
    "4": "[demo] ## STAGE 4/4  REPLAY",
}
BOB_LINES = {
    "1": ["[bob] ACCEPTED seq=1 from alice: [stage 1 normal] hi", "[bob] ACCEPTED seq=2 from alice: [stage 1 normal] yo"],
    "2": ["[bob] ACCEPTED seq=1 from alice: [stage 2 passive] hi", "[bob] ACCEPTED seq=2 from alice: [stage 2 passive] yo"],
    "3a": ["[bob] REJECTED HashMismatchError: hash mismatch: message was modified in transit"] * 2,
    "3b": ["[bob] REJECTED BadSignatureError: bad signature: not signed by alice"] * 2,
    "4": [
        "[bob] ACCEPTED seq=1 from alice: [stage 4 replay] hi",
        "[bob] REJECTED ReplayError: replay detected: seq 1 already accepted",
        "[bob] ACCEPTED seq=2 from alice: [stage 4 replay] yo",
        "[bob] REJECTED ReplayError: replay detected: seq 2 already accepted",
    ],
}


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        self.t += 0.01
        return self.t


def _event(clock: Clock, source: str, line: str) -> dict:
    return {"t": clock(), "source": source, "line": line, "order": 0}


def _events(stages=("1", "2", "3a", "3b", "4"), complete=True, bob_override=None):
    clock = Clock()
    events = [
        _event(clock, "keygen", "[keygen] done"),
        _event(clock, "bob", "[bob] ===================================================================="),
        _event(clock, "bob", "[bob] look for: ACCEPTED (delivered) and REJECTED <Error> (blocked)"),
        _event(clock, "bob", "[bob] listening on 0.0.0.0:9000"),
    ]
    for sid in stages:
        events.append(_event(clock, "alice", "[demo] ##################################################################"))
        events.append(_event(clock, "alice", BANNERS[sid]))
        events.append(_event(clock, "bob", "[bob] handshake complete with alice (session abc)"))
        for line in (bob_override or {}).get(sid, BOB_LINES[sid]):
            events.append(_event(clock, "bob", line))
    if complete:
        events.append(_event(clock, "alice", "[demo] ## DEMO COMPLETE"))
        events.append(_event(clock, "alice", "[demo] containers stay up idle"))
    return events


def _by_id(report):
    return {stage["id"]: stage for stage in report["stages"]}


def test_full_run_passes():
    report = viewer.build_report(_events())
    assert report["verdict"] == "pass"
    assert report["complete"] is True
    assert all(stage["status"] == "pass" for stage in report["stages"])
    assert _by_id(report)["4"]["observed"] == viewer.STAGES[4]["expected"]
    assert [line["line"] for line in report["finish"]] == ["[demo] ## DEMO COMPLETE", "[demo] containers stay up idle"]


def test_setup_lines_and_divider_lines():
    report = viewer.build_report(_events())
    setup = [line["line"] for line in report["setup"]]
    assert "[keygen] done" in setup
    assert all("=====" not in line for line in setup)
    assert all(set(line["line"].split("]", 1)[-1].strip()) - {"#"} for stage in report["stages"] for line in stage["lines"])


def test_banner_line_with_outcome_words_is_not_counted():
    report = viewer.build_report(_events())
    banner = next(line for line in report["setup"] if "look for" in line["line"])
    assert banner["kind"] == "info"


def test_partial_run_is_running():
    report = viewer.build_report(_events(stages=("1", "2", "3a"), complete=False, bob_override={"3a": BOB_LINES["3a"][:1]}))
    stages = _by_id(report)
    assert report["verdict"] == "running"
    assert stages["1"]["status"] == "pass"
    assert stages["3a"]["status"] == "running"
    assert stages["3b"]["status"] == "pending"


def test_wrong_outcome_fails():
    report = viewer.build_report(_events(bob_override={"3a": ["[bob] ACCEPTED seq=1 from alice: x", BOB_LINES["3a"][1]]}))
    assert report["verdict"] == "fail"
    assert _by_id(report)["3a"]["status"] == "fail"


def test_missing_outcome_after_completion_fails():
    report = viewer.build_report(_events(bob_override={"4": BOB_LINES["4"][:3]}))
    assert _by_id(report)["4"]["status"] == "fail"
    assert report["verdict"] == "fail"


def test_plaintext_in_attacker_log_fails_stage():
    events = _events()
    index = next(i for i, e in enumerate(events) if e["line"] == BANNERS["2"])
    events.insert(index + 1, {"t": events[index]["t"] + 0.001, "source": "attacker", "line": "[attacker:passive] saw [stage 2 passive] hi", "order": 0})
    report = viewer.build_report(events)
    assert _by_id(report)["2"]["attacker_saw_plaintext"] is True
    assert _by_id(report)["2"]["status"] == "fail"


def test_no_events_is_waiting():
    report = viewer.build_report([])
    assert report["verdict"] == "waiting"
    assert all(stage["status"] == "pending" for stage in report["stages"])


def test_classify():
    assert viewer.classify("bob", "[bob] ACCEPTED seq=1 from alice: x") == "accepted"
    assert viewer.classify("bob", "[bob] REJECTED ReplayError: y") == "rejected"
    assert viewer.classify("bob", "[bob] CONNECTION ERROR ChannelError: z") == "error"
    assert viewer.classify("attacker", "[attacker:tamper] modified ciphertext of seq=1") == "attack"
    assert viewer.classify("alice", "[demo] ## STAGE 1/4  NORMAL EXCHANGE") == "banner"
    assert viewer.classify("alice", "[alice] handshake complete with bob (session x)") == "handshake"


def test_load_events_merges_sorts_and_skips_garbage(tmp_path):
    (tmp_path / "bob.jsonl").write_text(
        logtee.record("bob", "second", 2.0) + "not json\n" + json.dumps([1]) + "\n" + json.dumps({"t": "x", "line": "bad"}) + "\n"
    )
    (tmp_path / "alice.jsonl").write_text(logtee.record("alice", "first", 1.0) + logtee.record("alice", "third", 3.0))
    (tmp_path / "evil.jsonl").write_text(logtee.record("evil", "ignored", 0.5))
    events = viewer.load_events(tmp_path)
    assert [(e["source"], e["line"]) for e in events] == [("alice", "first"), ("bob", "second"), ("alice", "third")]


def test_logtee_echoes_and_records(tmp_path):
    out = io.StringIO()
    logtee.tee("bob", tmp_path, io.StringIO("one\ntwo\n"), out)
    assert out.getvalue() == "one\ntwo\n"
    records = [json.loads(line) for line in (tmp_path / "bob.jsonl").read_text().splitlines()]
    assert [r["line"] for r in records] == ["one", "two"]
    assert all(r["source"] == "bob" and isinstance(r["t"], float) for r in records)


def test_logtee_rejects_bad_source(tmp_path):
    with pytest.raises(ValueError):
        logtee.tee("../etc", tmp_path, io.StringIO(""), io.StringIO())


def test_logtee_still_echoes_when_logs_dir_missing(tmp_path):
    out = io.StringIO()
    logtee.tee("bob", tmp_path / "missing", io.StringIO("hello\n"), out)
    assert out.getvalue() == "hello\n"


def test_logtee_main_usage():
    assert logtee.main([]) == 2


@pytest.fixture
def served(tmp_path):
    server = viewer.make_server("127.0.0.1", 0, tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", tmp_path
    finally:
        server.shutdown()
        server.server_close()


def _get(url, method="GET"):
    request = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def test_http_pages_and_headers(served):
    base, _ = served
    status, headers, body = _get(base + "/")
    assert status == 200
    assert headers["Content-Type"].startswith("text/html")
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert b"/app.js" in body and b"<script>" not in body
    for path, kind in (("/app.js", "text/javascript"), ("/app.css", "text/css")):
        status, headers, body = _get(base + path)
        assert status == 200 and headers["Content-Type"].startswith(kind) and body


def test_http_report_reflects_logs(served):
    base, logs = served
    status, headers, body = _get(base + "/api/report")
    assert status == 200 and json.loads(body)["verdict"] == "waiting"
    assert headers["Cache-Control"] == "no-store"
    lines = {}
    for event in _events():
        lines.setdefault(event["source"], []).append(logtee.record(event["source"], event["line"], event["t"]))
    for source, records in lines.items():
        (logs / f"{source}.jsonl").write_text("".join(records))
    report = json.loads(_get(base + "/api/report")[2])
    assert report["verdict"] == "pass"


GRADED_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)


@pytest.mark.parametrize(("path", "method"), [("/", "GET"), ("/app.js", "GET"), ("/api/report", "GET"), ("/healthz", "HEAD"), ("/missing", "GET"), ("/", "POST")])
def test_every_response_has_a_plus_headers(served, path, method):
    base, _ = served
    _, headers, _ = _get(base + path, method=method)
    lowered = {k.lower(): v for k, v in headers.items()}
    for name in GRADED_HEADERS:
        assert lowered.get(name.lower()), f"{name} missing on {method} {path}"
    csp = lowered["content-security-policy"]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "*" not in csp
    max_age = int(lowered["strict-transport-security"].split("max-age=")[1].split(";")[0])
    assert max_age >= 31536000
    assert lowered["x-frame-options"] == "DENY"
    assert lowered["x-content-type-options"] == "nosniff"
    assert lowered["referrer-policy"] == "no-referrer"
    assert "server" not in lowered


def test_http_rejects_other_methods_and_paths(served):
    base, _ = served
    assert _get(base + "/healthz")[0] == 200
    assert _get(base + "/nope")[0] == 404
    assert _get(base + "/../../etc/passwd")[0] == 404
    assert _get(base + "/viewer_static/app.js")[0] == 404
    assert _get(base + "/", method="POST")[0] == 405
    assert _get(base + "/api/report", method="DELETE")[0] == 405
    status, _, body = _get(base + "/", method="HEAD")
    assert status == 200 and body == b""


class JsonlLog:
    def __init__(self, path: Path, source: str) -> None:
        self.path = path
        self.source = source
        self.lock = threading.Lock()

    def __call__(self, line: str) -> None:
        with self.lock, self.path.open("a", encoding="utf-8") as handle:
            handle.write(logtee.record(self.source, line))


def test_real_protocol_run_produces_passing_report(tmp_path, alice_keys, bob_keys):
    alice_pub, alice_priv = alice_keys
    bob_pub, bob_priv = bob_keys
    logs = {name: JsonlLog(tmp_path / f"{name}.jsonl", name) for name in ("alice", "bob", "attacker")}
    plan = [("1", None, False), ("2", AttackMode.PASSIVE, False), ("3a", AttackMode.TAMPER, False), ("3b", AttackMode.TAMPER, True), ("4", AttackMode.REPLAY, False)]
    for sid, mode, recompute in plan:
        logs["alice"](BANNERS[sid])
        bob_sock = channel.listen(channel.HOST, 0)
        bob_port = bob_sock.getsockname()[1]
        threads = [threading.Thread(target=cli.run_bob_connection, args=(bob_sock, bob_priv, alice_pub), kwargs={"log": logs["bob"]})]
        port = bob_port
        attacker_sock = None
        if mode is not None:
            attacker_sock = channel.listen(channel.HOST, 0)
            port = attacker_sock.getsockname()[1]
            threads.append(threading.Thread(target=run_proxy, args=(attacker_sock, channel.HOST, bob_port, mode, recompute, logs["attacker"])))
        for thread in threads:
            thread.start()
        cli.run_alice(channel.HOST, port, alice_priv, bob_pub, [f"[stage {sid}] hi".encode(), f"[stage {sid}] yo".encode()], log=logs["alice"])
        for thread in threads:
            thread.join(timeout=20)
        bob_sock.close()
        if attacker_sock is not None:
            attacker_sock.close()
    logs["alice"]("[demo] ## DEMO COMPLETE")
    report = viewer.build_report(viewer.load_events(tmp_path))
    assert [stage["status"] for stage in report["stages"]] == ["pass"] * 5, report["stages"]
    assert report["verdict"] == "pass"
