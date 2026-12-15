import json
import re
import sys
import time
from pathlib import Path
from typing import TextIO

_SOURCE_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}")


def record(source: str, line: str, timestamp: float | None = None) -> str:
    return json.dumps({"t": time.time() if timestamp is None else timestamp, "source": source, "line": line}) + "\n"


def tee(source: str, logs_dir: Path, stream_in: TextIO, stream_out: TextIO) -> None:
    if not _SOURCE_RE.fullmatch(source):
        raise ValueError(f"invalid source name: {source!r}")
    try:
        sink: TextIO | None = (Path(logs_dir) / f"{source}.jsonl").open("a", encoding="utf-8")
    except OSError as exc:
        print(f"[logtee] cannot write {source} log: {exc}", file=sys.stderr, flush=True)
        sink = None
    try:
        while True:
            line = stream_in.readline()
            if not line:
                break
            stream_out.write(line)
            stream_out.flush()
            if sink is not None:
                sink.write(record(source, line.rstrip("\r\n")))
                sink.flush()
    finally:
        if sink is not None:
            sink.close()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: python -m smp.logtee SOURCE LOGS_DIR", file=sys.stderr)
        return 2
    sys.stdin.reconfigure(errors="replace")
    tee(args[0], Path(args[1]), sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
