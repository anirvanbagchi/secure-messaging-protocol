import argparse
import json
import re
import sys
from collections.abc import Iterable
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any

SOURCES: tuple[str, ...] = ("keygen", "alice", "bob", "attacker")
MAX_LINES_PER_SOURCE: int = 5000
REPO_URL: str = "https://github.com/anirvanbagchi/secure-messaging-protocol"

STAGES: tuple[dict[str, Any], ...] = (
    {
        "id": "1",
        "title": "Normal exchange",
        "route": "alice -> bob",
        "explain": "No attacker. Both messages should be delivered.",
        "expected": ["ACCEPTED", "ACCEPTED"],
    },
    {
        "id": "2",
        "title": "Passive eavesdropper",
        "route": "alice -> attacker:9101 -> bob",
        "explain": "The attacker only reads traffic. Messages are delivered and the attacker sees only ciphertext.",
        "expected": ["ACCEPTED", "ACCEPTED"],
    },
    {
        "id": "3a",
        "title": "Tamper: flip one ciphertext bit",
        "route": "alice -> attacker:9102 -> bob",
        "explain": "The attacker flips a bit. The SHA-256 hash no longer matches, so Bob rejects it.",
        "expected": ["REJECTED HashMismatchError", "REJECTED HashMismatchError"],
    },
    {
        "id": "3b",
        "title": "Tamper and recompute the hash",
        "route": "alice -> attacker:9103 -> bob",
        "explain": "The attacker also fixes the hash. Alice's RSA signature no longer verifies, so Bob rejects it.",
        "expected": ["REJECTED BadSignatureError", "REJECTED BadSignatureError"],
    },
    {
        "id": "4",
        "title": "Replay",
        "route": "alice -> attacker:9104 -> bob",
        "explain": "The attacker sends every message twice. Originals are accepted and copies are rejected.",
        "expected": ["ACCEPTED", "REJECTED ReplayError", "ACCEPTED", "REJECTED ReplayError"],
    },
)

_STAGE_IDS = {stage["id"] for stage in STAGES}
_STAGE_RE = re.compile(r"## STAGE (\w+)/4\b")
_OUTCOME_RE = re.compile(r"^\[bob\] (ACCEPTED|REJECTED \w+)")
_PLAINTEXT_MARKER = "[stage "


def load_events(logs_dir: Path, sources: Iterable[str] = SOURCES) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    order = 0
    for source in sources:
        path = Path(logs_dir) / f"{source}.jsonl"
        try:
            raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw in raw_lines[-MAX_LINES_PER_SOURCE:]:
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
    return events


def classify(source: str, line: str) -> str:
    outcome = _OUTCOME_RE.match(line) if source == "bob" else None
    if outcome:
        return "accepted" if outcome.group(1) == "ACCEPTED" else "rejected"
    if "CONNECTION ERROR" in line or "HANDSHAKE FAILED" in line or line.startswith("error:"):
        return "error"
    if source == "attacker" and ("modified ciphertext" in line or "replaying seq" in line):
        return "attack"
    if "## " in line:
        return "banner"
    if "handshake complete" in line:
        return "handshake"
    return "info"


def _stage_status(observed: list[str], expected: list[str], started: bool, active: bool, leaked: bool) -> str:
    if not started:
        return "pending"
    if leaked:
        return "fail"
    if observed == expected:
        return "pass"
    if active and observed == expected[: len(observed)]:
        return "running"
    return "fail"


def build_report(events: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = {"setup": [], "finish": []}
    observed: dict[str, list[str]] = {stage["id"]: [] for stage in STAGES}
    leaked: dict[str, bool] = {stage["id"]: False for stage in STAGES}
    started: list[str] = []
    current = "setup"
    complete = False
    for event in events:
        source, line = event["source"], event["line"]
        if source == "alice":
            match = _STAGE_RE.search(line)
            if match and match.group(1) in _STAGE_IDS:
                current = match.group(1)
                if current not in started:
                    started.append(current)
            elif "## DEMO COMPLETE" in line:
                current = "finish"
                complete = True
        if not line.strip() or set(line.split("]", 1)[-1].strip()) <= {"#", "="}:
            continue
        groups.setdefault(current, []).append(
            {"t": event["t"], "source": source, "line": line, "kind": classify(source, line)}
        )
        if current in observed:
            outcome = _OUTCOME_RE.match(line)
            if source == "bob" and outcome:
                observed[current].append(outcome.group(1))
            if source == "attacker" and _PLAINTEXT_MARKER in line:
                leaked[current] = True
    active = started[-1] if started and not complete else None
    stages = []
    for stage in STAGES:
        sid = stage["id"]
        stages.append(
            {
                **stage,
                "observed": observed[sid],
                "attacker_saw_plaintext": leaked[sid],
                "status": _stage_status(observed[sid], stage["expected"], sid in started, sid == active, leaked[sid]),
                "lines": groups.get(sid, []),
            }
        )
    statuses = [stage["status"] for stage in stages]
    if not events:
        verdict = "waiting"
    elif "fail" in statuses:
        verdict = "fail"
    elif complete and all(status == "pass" for status in statuses):
        verdict = "pass"
    else:
        verdict = "running"
    return {
        "verdict": verdict,
        "complete": complete,
        "started_at": events[0]["t"] if events else None,
        "repo": REPO_URL,
        "setup": groups["setup"],
        "stages": stages,
        "finish": groups["finish"],
    }


_STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}

_SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Permissions-Policy": "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), sync-xhr=(), usb=(), xr-spatial-tracking=()",
}


def _static(name: str) -> bytes:
    return resources.files("smp").joinpath("viewer_static", name).read_bytes()


class ViewerHandler(BaseHTTPRequestHandler):
    server_version = "smp-viewer"
    sys_version = ""

    def __init__(self, *args: Any, logs_dir: Path, **kwargs: Any) -> None:
        self.logs_dir = logs_dir
        super().__init__(*args, **kwargs)

    def send_header(self, keyword: str, value: str) -> None:
        if keyword.lower() == "server":
            return
        super().send_header(keyword, value)

    def end_headers(self) -> None:
        for key, value in _SECURITY_HEADERS.items():
            super().send_header(key, value)
        super().end_headers()

    def _send(self, status: HTTPStatus, body: bytes, content_type: str, cache: str, head: bool) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def _route(self, head: bool) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            self._send(HTTPStatus.OK, b"ok\n", "text/plain; charset=utf-8", "no-store", head)
        elif path == "/api/report":
            body = json.dumps(build_report(load_events(self.logs_dir))).encode("utf-8")
            self._send(HTTPStatus.OK, body, "application/json", "no-store", head)
        elif path in _STATIC:
            name, content_type = _STATIC[path]
            self._send(HTTPStatus.OK, _static(name), content_type, "no-cache", head)
        else:
            self._send(HTTPStatus.NOT_FOUND, b"not found\n", "text/plain; charset=utf-8", "no-store", head)

    def do_GET(self) -> None:
        self._route(head=False)

    def do_HEAD(self) -> None:
        self._route(head=True)

    def _not_allowed(self) -> None:
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self.send_header("Allow", "GET, HEAD")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _not_allowed

    def log_message(self, format: str, *args: Any) -> None:
        if self.path.startswith("/healthz"):
            return
        print(f"[viewer] {self.address_string()} {format % args}", file=sys.stdout, flush=True)


def make_server(host: str, port: int, logs_dir: Path) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), partial(ViewerHandler, logs_dir=Path(logs_dir)))
    server.daemon_threads = True
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m smp.viewer", description="Read-only web viewer for the demo logs")
    parser.add_argument("--logs-dir", default="/logs")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)
    server = make_server(args.host, args.port, Path(args.logs_dir))
    print(f"[viewer] serving {args.logs_dir} on http://{args.host}:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
