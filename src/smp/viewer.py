import argparse
import json
import os
import re
import sys
import threading
import time
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from smp import demo, report, scenarios

REPO_URL: str = "https://github.com/anirvanbagchi/secure-messaging-protocol"
MAX_BODY_BYTES: int = 1024
RUN_HEADER: str = "X-SMP-Request"

_RUN_ID_RE = re.compile(r"[0-9]{1,12}-[0-9]{1,9}")

_STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/fonts/fira-code.woff2": ("fonts/fira-code.woff2", "font/woff2"),
    "/fonts/fira-sans-400.woff2": ("fonts/fira-sans-400.woff2", "font/woff2"),
    "/fonts/fira-sans-500.woff2": ("fonts/fira-sans-500.woff2", "font/woff2"),
    "/fonts/fira-sans-600.woff2": ("fonts/fira-sans-600.woff2", "font/woff2"),
}

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Permissions-Policy": "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), sync-xhr=(), usb=(), xr-spatial-tracking=()",
}


def _static(name: str) -> bytes:
    return resources.files("smp").joinpath("viewer_static", *name.split("/")).read_bytes()


def _public_run(run: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "trigger", "scenario", "title", "started", "finished", "verdict")
    return {k: run.get(k) for k in keys}


class RunGate:
    def __init__(self, logs_dir: Path, requests_dir: Path | None, cooldown_seconds: float) -> None:
        self.logs_dir = logs_dir
        self.requests_dir = requests_dir
        self.cooldown_seconds = cooldown_seconds
        self.lock = threading.Lock()
        self.last_accepted = 0.0

    def status(self, now: float) -> dict[str, Any]:
        state = demo.read_state(self.logs_dir)
        busy = demo.is_busy(state, now)
        pending = self.requests_dir is not None and (self.requests_dir / demo.REQUEST_FILE).exists()
        cooldown_until = max(float(state.get("cooldown_until") or 0), self.last_accepted + self.cooldown_seconds)
        wait = max(0.0, cooldown_until - now)
        return {
            "enabled": self.requests_dir is not None,
            "busy": busy,
            "queued": pending,
            "retry_after": round(wait, 1),
            "can_run": self.requests_dir is not None and not busy and not pending and wait <= 0,
            "next_scheduled": state.get("next_scheduled"),
            "current_run": state.get("current_run") if busy else None,
        }

    def request(self, scenario: str, now: float) -> tuple[HTTPStatus, dict[str, Any]]:
        if self.requests_dir is None:
            return HTTPStatus.SERVICE_UNAVAILABLE, {"error": "runs are disabled"}
        if scenario not in scenarios.SCENARIOS:
            return HTTPStatus.BAD_REQUEST, {"error": "unknown scenario"}
        with self.lock:
            status = self.status(now)
            if status["busy"] or status["queued"]:
                return HTTPStatus.CONFLICT, {"error": "a run is already in progress or queued", "retry_after": max(5.0, status["retry_after"])}
            if status["retry_after"] > 0:
                return HTTPStatus.TOO_MANY_REQUESTS, {"error": "cooling down between runs", "retry_after": status["retry_after"]}
            path = self.requests_dir / demo.REQUEST_FILE
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            except FileExistsError:
                return HTTPStatus.CONFLICT, {"error": "a run is already queued", "retry_after": 5.0}
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps({"scenario": scenario, "requested_at": now}))
            self.last_accepted = now
            return HTTPStatus.ACCEPTED, {"accepted": True, "scenario": scenario}


def build_payload(logs_dir: Path, run_id: str | None, gate: RunGate | None = None, now: float | None = None) -> dict[str, Any]:
    now = time.time() if now is None else now
    runs = demo.read_runs(logs_dir)
    selected = None
    if run_id:
        selected = next((r for r in runs if r["id"] == run_id), None)
    if selected is None and runs:
        selected = runs[-1]
    events = report.window(report.load_events(logs_dir), selected)
    result = report.build_report(events, selected["scenario"] if selected else "full")
    result["run"] = _public_run(selected) if selected else None
    result["runs"] = [_public_run(r) for r in reversed(runs)]
    result["runner"] = gate.status(now) if gate else None
    result["scenarios"] = [{"id": key, "title": value["title"]} for key, value in scenarios.SCENARIOS.items()]
    result["repo"] = REPO_URL
    return result


class ViewerHandler(BaseHTTPRequestHandler):
    server_version = "smp-viewer"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def __init__(self, *args: Any, logs_dir: Path, gate: RunGate, **kwargs: Any) -> None:
        self.logs_dir = logs_dir
        self.gate = gate
        super().__init__(*args, **kwargs)

    def send_header(self, keyword: str, value: str) -> None:
        if keyword.lower() == "server":
            return
        super().send_header(keyword, value)

    def end_headers(self) -> None:
        for key, value in SECURITY_HEADERS.items():
            super().send_header(key, value)
        super().end_headers()

    def _send(self, status: HTTPStatus, body: bytes, content_type: str, cache: str = "no-store", head: bool = False, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def _json(self, status: HTTPStatus, data: Any, head: bool = False, extra: dict[str, str] | None = None) -> None:
        self._send(status, json.dumps(data).encode("utf-8"), "application/json", head=head, extra=extra)

    def _route_get(self, head: bool) -> None:
        url = urlsplit(self.path)
        path = url.path
        if path == "/healthz":
            self._send(HTTPStatus.OK, b"ok\n", "text/plain; charset=utf-8", head=head)
        elif path == "/api/report":
            run_id = parse_qs(url.query).get("run", [None])[0]
            if run_id is not None and not _RUN_ID_RE.fullmatch(run_id):
                self._json(HTTPStatus.BAD_REQUEST, {"error": "invalid run id"}, head)
                return
            self._json(HTTPStatus.OK, build_payload(self.logs_dir, run_id, self.gate), head)
        elif path == "/api/runs":
            runs = [_public_run(r) for r in reversed(demo.read_runs(self.logs_dir))]
            self._json(HTTPStatus.OK, {"runs": runs, "runner": self.gate.status(time.time())}, head)
        elif path == "/api/timing":
            data = demo.read_json(self.logs_dir / demo.TIMING_FILE, None)
            self._json(HTTPStatus.OK, data if isinstance(data, dict) else {"available": False}, head)
        elif path in _STATIC:
            name, content_type = _STATIC[path]
            cache = "public, max-age=2592000" if content_type == "font/woff2" else "no-cache"
            self._send(HTTPStatus.OK, _static(name), content_type, cache=cache, head=head)
        else:
            self._send(HTTPStatus.NOT_FOUND, b"not found\n", "text/plain; charset=utf-8", head=head)

    def do_GET(self) -> None:
        self._route_get(head=False)

    def do_HEAD(self) -> None:
        self._route_get(head=True)

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
        return urlsplit(origin).netloc.lower() == host.split(",")[0].strip().lower()

    def do_POST(self) -> None:
        self.close_connection = True
        if urlsplit(self.path).path != "/api/run":
            self._not_allowed()
            return
        if self.headers.get(RUN_HEADER) != "run" or not (self.headers.get("Content-Type") or "").startswith("application/json"):
            self._json(HTTPStatus.FORBIDDEN, {"error": "missing request headers"})
            return
        if not self._same_origin():
            self._json(HTTPStatus.FORBIDDEN, {"error": "cross-origin request refused"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = -1
        if not 0 < length <= MAX_BODY_BYTES:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "invalid body size"})
            return
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            scenario = body["scenario"]
            if not isinstance(scenario, str):
                raise TypeError
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "body must be {\"scenario\": \"<id>\"}"})
            return
        status, payload = self.gate.request(scenario, time.time())
        extra = {"Retry-After": str(int(payload["retry_after"]) + 1)} if "retry_after" in payload else None
        if status == HTTPStatus.ACCEPTED:
            print(f"[viewer] run requested: {scenario}", flush=True)
        self._json(status, payload, extra=extra)

    def _not_allowed(self) -> None:
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self.send_header("Allow", "POST" if urlsplit(self.path).path == "/api/run" else "GET, HEAD")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _not_allowed

    def log_message(self, format: str, *args: Any) -> None:
        if self.path.startswith("/healthz") or self.path.startswith("/api/"):
            return
        print(f"[viewer] {self.address_string()} {format % args}", file=sys.stdout, flush=True)


def make_server(host: str, port: int, logs_dir: Path, requests_dir: Path | None = None, cooldown_seconds: float = 30.0) -> ThreadingHTTPServer:
    gate = RunGate(Path(logs_dir), Path(requests_dir) if requests_dir else None, cooldown_seconds)
    server = ThreadingHTTPServer((host, port), partial(ViewerHandler, logs_dir=Path(logs_dir), gate=gate))
    server.daemon_threads = True
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m smp.viewer", description="Web viewer for the demo runs")
    parser.add_argument("--logs-dir", default="/logs")
    parser.add_argument("--requests-dir", default=None)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--cooldown", type=float, default=float(os.environ.get("SMP_COOLDOWN_SECONDS", "30")))
    args = parser.parse_args(argv)
    server = make_server(args.host, args.port, Path(args.logs_dir), Path(args.requests_dir) if args.requests_dir else None, args.cooldown)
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
