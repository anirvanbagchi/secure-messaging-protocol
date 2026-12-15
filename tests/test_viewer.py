import io
import json
import threading
import time
import urllib.error
import urllib.request

import pytest

from smp import demo, logtee, report, scenarios, viewer

OUTCOME_LINE = {
    "ACCEPTED": "[bob] ACCEPTED seq={n} from alice: [{sid}] hello",
    "REJECTED HashMismatchError": "[bob] REJECTED HashMismatchError: hash mismatch: message was modified in transit",
    "REJECTED BadSignatureError": "[bob] REJECTED BadSignatureError: bad signature: not signed by alice",
    "REJECTED TagMismatchError": "[bob] REJECTED TagMismatchError: authentication tag mismatch: message was modified or forged",
    "REJECTED ReplayError": "[bob] REJECTED ReplayError: replay detected: seq {n} already accepted",
}


class Clock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        self.t += 0.01
        return self.t


def _event(clock, source, line):
    return {"t": clock(), "source": source, "line": line, "order": 0}


def _stage_events(clock, stage, bob_override=None, attacker_override=None):
    events = [
        _event(clock, "alice", "[demo] " + "#" * 66),
        _event(clock, "alice", f"[demo] ## STAGE {stage['id']} | {stage['title']} | protocol v{stage['version']}"),
        _event(clock, "bob", f"[bob] handshake complete with alice (v{stage['version']}, session abc)"),
    ]
    for n, outcome in enumerate(bob_override if bob_override is not None else stage["expected_bob"], start=1):
        events.append(_event(clock, "bob", OUTCOME_LINE[outcome].format(n=n, sid=stage["id"])))
    for n, outcome in enumerate(attacker_override if attacker_override is not None else stage["expected_attacker"], start=1):
        events.append(_event(clock, "attacker", f"[attacker:record] seq={n} {outcome}: [{stage['id']}] text (reason)"))
    return events


def _run_events(scenario="full", complete=True, overrides=None, stop_after=None):
    clock = Clock()
    events = [
        _event(clock, "keygen", "[keygen] done"),
        _event(clock, "bob", "[bob] look for: ACCEPTED (delivered) and REJECTED <Error> (blocked)"),
        _event(clock, "alice", "[demo] ## RUN 1-1 started (trigger=deploy, scenario=full)"),
    ]
    for stage in scenarios.stages_for(scenario):
        if stop_after is not None and stage["id"] == stop_after[0]:
            events += _stage_events(clock, stage, bob_override=stop_after[1], attacker_override=[])
            return events
        bob, attacker = (overrides or {}).get(stage["id"], (None, None))
        events += _stage_events(clock, stage, bob, attacker)
    if complete:
        events.append(_event(clock, "alice", "[demo] ## RUN COMPLETE 1-1"))
    return events


def _stages(result):
    return {s["id"]: s for s in result["stages"]}


def test_full_run_passes_and_builds_matrix():
    result = report.build_report(_run_events())
    assert result["verdict"] == "pass"
    assert all(s["status"] == "pass" for s in result["stages"])
    assert len(result["stages"]) == 12
    assert [row["attack"] for row in result["matrix"]] == list(scenarios.ATTACK_IDS)
    leak_row = result["matrix"][-1]
    assert leak_row["cells"]["v2"]["observed_attacker"] == ["LOCKED", "LOCKED", "DECRYPTED", "DECRYPTED"]
    assert leak_row["cells"]["v1"]["observed_attacker"] == ["DECRYPTED"] * 4


def test_single_scenario_report():
    result = report.build_report(_run_events("tamper"), "tamper")
    assert [s["id"] for s in result["stages"]] == ["v1-tamper", "v2-tamper"]
    assert result["verdict"] == "pass"


def test_unknown_scenario_falls_back_to_full():
    assert report.build_report([], "nope")["scenario"] == "full"


def test_setup_and_banner_lines():
    result = report.build_report(_run_events())
    setup = [line["line"] for line in result["setup"]]
    assert "[keygen] done" in setup
    banner = next(line for line in result["setup"] if "look for" in line["line"])
    assert banner["kind"] == "info"
    assert all(set(line["line"].split("]", 1)[-1].strip()) - {"#"} for s in result["stages"] for line in s["lines"])


def test_running_and_pending():
    result = report.build_report(_run_events(complete=False, stop_after=("v1-tamper", ["REJECTED HashMismatchError"])))
    stages = _stages(result)
    assert result["verdict"] == "running"
    assert stages["v1-passive"]["status"] == "pass"
    assert stages["v1-tamper"]["status"] == "running"
    assert stages["v2-tamper"]["status"] == "pending"


def test_wrong_bob_outcome_fails():
    result = report.build_report(_run_events(overrides={"v2-forge": (["ACCEPTED", "REJECTED TagMismatchError"], None)}))
    assert _stages(result)["v2-forge"]["status"] == "fail"
    assert result["verdict"] == "fail"


def test_wrong_leak_outcome_fails():
    result = report.build_report(_run_events(overrides={"v2-leak": (None, ["DECRYPTED"] * 4)}))
    assert _stages(result)["v2-leak"]["status"] == "fail"


def test_missing_outcome_after_completion_fails():
    result = report.build_report(_run_events(overrides={"v1-replay": (["ACCEPTED", "REJECTED ReplayError", "ACCEPTED"], None)}))
    assert _stages(result)["v1-replay"]["status"] == "fail"
    assert result["verdict"] == "fail"


def test_plaintext_leak_detected_except_in_leak_stage():
    events = _run_events()
    index = next(i for i, e in enumerate(events) if "STAGE v2-passive" in e["line"])
    events.insert(index + 1, {"t": events[index]["t"] + 0.001, "source": "attacker", "line": "[attacker:passive] saw [v2-passive] hello", "order": 0})
    result = report.build_report(events)
    stages = _stages(result)
    assert stages["v2-passive"]["attacker_saw_plaintext"] is True
    assert stages["v2-passive"]["status"] == "fail"
    assert stages["v1-leak"]["attacker_saw_plaintext"] is False


def test_repeated_banner_resets_stage():
    events = _run_events()
    stage = scenarios.stages_for("normal")[0]
    clock = Clock(5000.0)
    events = _stage_events(clock, stage, ["ACCEPTED"]) + [{**e, "t": e["t"] + 10000} for e in events]
    assert report.build_report(events)["verdict"] == "pass"


def test_no_events_is_waiting():
    result = report.build_report([])
    assert result["verdict"] == "waiting"
    assert {s["status"] for s in result["stages"]} == {"pending"}


def test_classify():
    assert report.classify("bob", "[bob] ACCEPTED seq=1 from alice: x") == "accepted"
    assert report.classify("bob", "[bob] REJECTED ReplayError: y") == "rejected"
    assert report.classify("attacker", "[attacker:record] seq=1 DECRYPTED: x (r)") == "exposed"
    assert report.classify("attacker", "[attacker:record] seq=1 LOCKED: r") == "protected"
    assert report.classify("bob", "[bob] CONNECTION ERROR ChannelError: z") == "error"
    assert report.classify("alice", "[alice] SIMULATED COMPROMISE: v2 key") == "attack"
    assert report.classify("attacker", "[attacker:tamper] modified ciphertext of seq=1") == "attack"
    assert report.classify("alice", "[demo] ## STAGE v1-normal | Normal exchange | protocol v1") == "banner"
    assert report.classify("alice", "[alice] handshake complete with bob (v1, session x)") == "handshake"


def test_window():
    events = [{"t": float(t), "source": "bob", "line": str(t), "order": 0} for t in range(0, 400, 10)]
    run = {"started": 200.0, "finished": 250.0, "trigger": "button"}
    assert [e["t"] for e in report.window(events, run)] == [200.0, 210.0, 220.0, 230.0, 240.0, 250.0]
    deploy = {"started": 200.0, "finished": None, "trigger": "deploy"}
    assert report.window(events, deploy)[0]["t"] == 80.0
    assert report.window(events, None) == events


def test_load_events_merges_rotated_files_and_skips_garbage(tmp_path):
    (tmp_path / "bob.jsonl.1").write_text(logtee.record("bob", "zero", 0.5))
    (tmp_path / "bob.jsonl").write_text(logtee.record("bob", "second", 2.0) + "not json\n" + json.dumps([1]) + "\n" + json.dumps({"t": "x", "line": "bad"}) + "\n")
    (tmp_path / "alice.jsonl").write_text(logtee.record("alice", "first", 1.0) + logtee.record("alice", "third", 3.0))
    (tmp_path / "evil.jsonl").write_text(logtee.record("evil", "ignored", 0.1))
    events = report.load_events(tmp_path)
    assert [(e["source"], e["line"]) for e in events] == [("bob", "zero"), ("alice", "first"), ("bob", "second"), ("alice", "third")]
    with (tmp_path / "alice.jsonl").open("a") as handle:
        handle.write(logtee.record("alice", "fourth", 4.0))
    assert report.load_events(tmp_path)[-1]["line"] == "fourth"


def test_logtee_echoes_records_and_rotates(tmp_path):
    out = io.StringIO()
    logtee.tee("bob", tmp_path, io.StringIO("one\ntwo\nthree\n"), out, max_bytes=80)
    assert out.getvalue() == "one\ntwo\nthree\n"
    lines = []
    for name in ("bob.jsonl.1", "bob.jsonl"):
        path = tmp_path / name
        if path.exists():
            lines += [json.loads(line)["line"] for line in path.read_text().splitlines()]
    assert (tmp_path / "bob.jsonl.1").exists()
    assert "three" in lines and lines[-1] == "three"


def test_logtee_rejects_bad_source_and_survives_missing_dir(tmp_path):
    with pytest.raises(ValueError):
        logtee.tee("../etc", tmp_path, io.StringIO(""), io.StringIO())
    out = io.StringIO()
    logtee.tee("bob", tmp_path / "missing", io.StringIO("hello\n"), out)
    assert out.getvalue() == "hello\n"
    assert logtee.main([]) == 2


@pytest.fixture
def served(tmp_path):
    logs, requests = tmp_path / "logs", tmp_path / "requests"
    logs.mkdir()
    requests.mkdir()
    server = viewer.make_server("127.0.0.1", 0, logs, requests, cooldown_seconds=30)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", logs, requests
    finally:
        server.shutdown()
        server.server_close()


def _call(url, method="GET", body=None, headers=None):
    request = urllib.request.Request(url, method=method, data=body, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


RUN_HEADERS = {"Content-Type": "application/json", "X-SMP-Request": "run"}


def _post_run(base, scenario="full", headers=None):
    return _call(base + "/api/run", "POST", json.dumps({"scenario": scenario}).encode(), headers or RUN_HEADERS)


def test_http_pages(served):
    base, _, _ = served
    status, headers, body = _call(base + "/")
    assert status == 200 and headers["Content-Type"].startswith("text/html")
    assert b"/app.js" in body and b"<script>" not in body
    for path, kind in (("/app.js", "text/javascript"), ("/app.css", "text/css")):
        status, headers, body = _call(base + path)
        assert status == 200 and headers["Content-Type"].startswith(kind) and body
    for name in ("fira-code", "fira-sans-400", "fira-sans-500", "fira-sans-600"):
        status, headers, body = _call(base + f"/fonts/{name}.woff2")
        assert status == 200 and headers["Content-Type"] == "font/woff2" and body[:4] == b"wOF2"
        assert "max-age" in headers["Cache-Control"]
    assert _call(base + "/fonts/OFL-FiraSans.txt")[0] == 404
    assert _call(base + "/fonts/../app.js")[0] == 404


def test_page_references_only_served_assets(served):
    base, _, _ = served
    html = _call(base + "/")[2].decode()
    css = _call(base + "/app.css")[2].decode()
    import re

    refs = set(re.findall(r'(?:href|src)="(/[^"#]*)"', html)) | set(re.findall(r'url\("(/[^"]+)"\)', css))
    assert refs
    for ref in refs:
        assert _call(base + ref)[0] == 200, ref
    uses = set(re.findall(r'href="#(i-[a-z-]+)"', html)) | {f"i-{m}" for m in re.findall(r'icon\("([a-z-]+)"', _call(base + "/app.js")[2].decode())}
    symbols = set(re.findall(r'<symbol id="(i-[a-z-]+)"', html))
    assert uses <= symbols, uses - symbols


def test_http_report_follows_runs(served):
    base, logs, _ = served
    status, headers, body = _call(base + "/api/report")
    payload = json.loads(body)
    assert status == 200 and payload["verdict"] == "waiting" and payload["run"] is None
    assert headers["Cache-Control"] == "no-store"
    assert {s["id"] for s in payload["scenarios"]} == set(scenarios.SCENARIOS)
    events = _run_events()
    by_source = {}
    for event in events:
        by_source.setdefault(event["source"], []).append(logtee.record(event["source"], event["line"], event["t"]))
    for source, records in by_source.items():
        (logs / f"{source}.jsonl").write_text("".join(records))
    demo.atomic_write_json(logs / demo.RUNS_FILE, [
        {"id": "900-1", "trigger": "button", "scenario": "normal", "title": "Normal exchange", "started": 1.0, "finished": 2.0, "verdict": "fail"},
        {"id": "1000-2", "trigger": "deploy", "scenario": "full", "title": "Full demo", "started": events[0]["t"], "finished": events[-1]["t"], "verdict": "pass"},
    ])
    payload = json.loads(_call(base + "/api/report")[2])
    assert payload["verdict"] == "pass" and payload["run"]["id"] == "1000-2"
    assert [r["id"] for r in payload["runs"]] == ["1000-2", "900-1"]
    old = json.loads(_call(base + "/api/report?run=900-1")[2])
    assert old["run"]["id"] == "900-1" and old["scenario"] == "normal" and old["verdict"] == "waiting"
    assert _call(base + "/api/report?run=../../etc")[0] == 400
    assert json.loads(_call(base + "/api/runs")[2])["runs"][0]["id"] == "1000-2"


def test_http_timing(served):
    base, logs, _ = served
    assert json.loads(_call(base + "/api/timing")[2]) == {"available": False}
    demo.atomic_write_json(logs / demo.TIMING_FILE, {"parameters": {"bits": 8}})
    assert json.loads(_call(base + "/api/timing")[2])["parameters"]["bits"] == 8


def test_run_request_is_queued_then_rate_limited(served):
    base, logs, requests = served
    status, _, body = _post_run(base, "tamper")
    assert status == 202 and json.loads(body)["accepted"] is True
    assert json.loads((requests / demo.REQUEST_FILE).read_text())["scenario"] == "tamper"
    status, headers, _ = _post_run(base, "full")
    assert status == 409 and int(headers["Retry-After"]) >= 1
    assert demo.take_request(requests) == "tamper"
    status, headers, body = _post_run(base, "full")
    assert status == 429 and json.loads(body)["retry_after"] > 0
    runner = json.loads(_call(base + "/api/report")[2])["runner"]
    assert runner["can_run"] is False and runner["retry_after"] > 0


def test_run_request_refused_while_runner_busy(served):
    base, logs, _ = served
    demo.atomic_write_json(logs / demo.STATE_FILE, {"state": "running", "updated": time.time(), "current_run": "1-1"})
    assert _post_run(base)[0] == 409
    demo.atomic_write_json(logs / demo.STATE_FILE, {"state": "running", "updated": time.time() - 3600})
    assert _post_run(base)[0] == 202


def test_run_request_validation(served):
    base, _, _ = served
    assert _post_run(base, "rm -rf")[0] == 400
    assert _post_run(base, headers={"Content-Type": "application/json"})[0] == 403
    assert _post_run(base, headers={"X-SMP-Request": "run", "Content-Type": "text/plain"})[0] == 403
    assert _post_run(base, headers={**RUN_HEADERS, "Origin": "https://evil.example"})[0] == 403
    assert _call(base + "/api/run", "POST", b"x" * 2000, RUN_HEADERS)[0] == 400
    assert _call(base + "/api/run", "POST", b"[1]", RUN_HEADERS)[0] == 400
    assert _call(base + "/api/run", "POST", json.dumps({"scenario": 5}).encode(), RUN_HEADERS)[0] == 400
    assert _call(base + "/api/run", "GET")[0] == 404
    port = base.rsplit(":", 1)[1]
    assert _post_run(base, headers={**RUN_HEADERS, "Origin": f"http://127.0.0.1:{port}"})[0] == 202


def test_runs_disabled_without_requests_dir(tmp_path):
    server = viewer.make_server("127.0.0.1", 0, tmp_path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        assert _post_run(base)[0] == 503
        assert json.loads(_call(base + "/api/report")[2])["runner"]["enabled"] is False
    finally:
        server.shutdown()
        server.server_close()


GRADED_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)


@pytest.mark.parametrize(("path", "method"), [("/", "GET"), ("/app.js", "GET"), ("/api/report", "GET"), ("/healthz", "HEAD"), ("/missing", "GET"), ("/", "POST"), ("/api/run", "PUT"), ("/api/run", "POST")])
def test_every_response_has_a_plus_headers(served, path, method):
    base, _, _ = served
    _, headers, _ = _call(base + path, method=method)
    lowered = {k.lower(): v for k, v in headers.items()}
    for name in GRADED_HEADERS:
        assert lowered.get(name.lower()), f"{name} missing on {method} {path}"
    csp = lowered["content-security-policy"]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "*" not in csp
    assert "font-src 'self'" in csp
    assert int(lowered["strict-transport-security"].split("max-age=")[1].split(";")[0]) >= 31536000
    assert lowered["x-frame-options"] == "DENY"
    assert lowered["x-content-type-options"] == "nosniff"
    assert lowered["referrer-policy"] == "no-referrer"
    assert "server" not in lowered


def test_http_rejects_other_methods_and_paths(served):
    base, _, _ = served
    assert _call(base + "/healthz")[0] == 200
    assert _call(base + "/nope")[0] == 404
    assert _call(base + "/../../etc/passwd")[0] == 404
    assert _call(base + "/viewer_static/app.js")[0] == 404
    assert _call(base + "/", method="POST")[0] == 405
    assert _call(base + "/api/report", method="DELETE")[0] == 405
    status, _, body = _call(base + "/", method="HEAD")
    assert status == 200 and body == b""
