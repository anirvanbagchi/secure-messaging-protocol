from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smp import chacha20poly1305 as aead
from smp import kdf, protocol, protocol_v2

_SESSION_RE = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class Leak:
    version: int
    session: str
    sender: str
    after_seq: int
    key: bytes

    def describe(self) -> str:
        if self.version == 1:
            return f"v1 session key leaked after seq={self.after_seq} (one key protects every message)"
        return f"v2 sending chain key leaked after seq={self.after_seq} (ratchets forward only)"


@dataclass(frozen=True)
class LeakResult:
    seq: int
    status: str
    plaintext: bytes | None
    reason: str


def leak_from_session(session: Any, sender: str, after_seq: int) -> Leak:
    if isinstance(session, protocol_v2.SessionV2):
        return Leak(2, session.session_id, sender, after_seq, session.send_chain_key)
    return Leak(1, session.session_id, sender, after_seq, session.session_key)


def _path(leak_dir: Path, session: str) -> Path:
    if not _SESSION_RE.fullmatch(session):
        raise ValueError("invalid session id")
    return Path(leak_dir) / f"{session}.json"


def write_leak(leak_dir: Path, leak: Leak) -> Path:
    path = _path(leak_dir, leak.session)
    payload = {"version": leak.version, "session": leak.session, "sender": leak.sender, "after_seq": leak.after_seq, "key": leak.key.hex()}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    os.replace(tmp, path)
    return path


def read_leak(leak_dir: Path, session: str) -> Leak | None:
    path = _path(leak_dir, session)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return Leak(int(data["version"]), str(data["session"]), str(data["sender"]), int(data["after_seq"]), bytes.fromhex(data["key"]))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def wait_for_leak(leak_dir: Path, session: str, timeout: float = 5.0, poll: float = 0.1) -> Leak | None:
    deadline = time.monotonic() + timeout
    while True:
        found = read_leak(leak_dir, session)
        if found is not None or time.monotonic() >= deadline:
            return found
        time.sleep(poll)


def _decrypt_v1(leak: Leak, message: dict[str, Any]) -> LeakResult:
    seq = message["seq"]
    plaintext = protocol.keystream_xor(leak.key, bytes.fromhex(message["nonce"]), bytes.fromhex(message["ciphertext"]))
    when = "before" if seq <= leak.after_seq else "after"
    return LeakResult(seq, "DECRYPTED", plaintext, f"sent {when} the leak; the same session key protects it")


def _decrypt_v2(leak: Leak, message: dict[str, Any]) -> LeakResult:
    seq = message["seq"]
    if seq <= leak.after_seq:
        return LeakResult(seq, "LOCKED", None, "sent before the leak; earlier keys cannot be derived from a later chain key")
    chain = kdf.advance(leak.key, seq - leak.after_seq - 1)
    message_key = kdf.chain_step(chain)[0]
    aad = protocol.canonical_bytes(protocol_v2.header_of(message))
    try:
        plaintext = aead.decrypt(message_key, protocol_v2.message_nonce(seq), bytes.fromhex(message["ciphertext"]), bytes.fromhex(message["tag"]), aad)
    except (aead.AuthenticationError, ValueError):
        return LeakResult(seq, "FAILED", None, "derived key did not authenticate the message")
    return LeakResult(seq, "DECRYPTED", plaintext, "sent after the leak; the chain ratchets forward from the leaked key")


def decrypt_with_leak(leak: Leak, frames: list[bytes]) -> list[LeakResult]:
    results: list[LeakResult] = []
    for frame in frames:
        try:
            message = json.loads(frame.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if not isinstance(message, dict) or message.get("type") != "data" or message.get("session") != leak.session:
            continue
        if message.get("sender") != leak.sender or type(message.get("seq")) is not int:
            continue
        try:
            results.append(_decrypt_v1(leak, message) if leak.version == 1 else _decrypt_v2(leak, message))
        except (KeyError, ValueError, TypeError):
            results.append(LeakResult(message["seq"], "FAILED", None, "message could not be parsed"))
    return results
