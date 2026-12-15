import hashlib
import json
import socket
import threading
from enum import Enum
from pathlib import Path
from typing import Callable

from smp import channel, leak, protocol, protocol_v2


class AttackMode(str, Enum):
    PASSIVE = "passive"
    TAMPER = "tamper"
    REPLAY = "replay"
    RECORD = "record"


def _parse(payload: bytes) -> dict | None:
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def _shorten(value: str, keep: int = 16) -> str:
    if len(value) <= keep:
        return value
    return f"{value[:keep]}...({len(value)} hex)"


def describe_frame(payload: bytes) -> str:
    obj = _parse(payload)
    if obj is None:
        return f"raw {len(payload)} bytes"
    kind = obj.get("type")
    sender = obj.get("sender")
    if kind == "hello":
        dh_public = obj.get("dh_public")
        shown = _shorten(dh_public) if isinstance(dh_public, str) else repr(dh_public)
        return f"hello from {sender} dh_public={shown}"
    if kind == "data":
        ciphertext = obj.get("ciphertext")
        if isinstance(ciphertext, str):
            shown = f"{ciphertext[:8]}...({len(ciphertext) // 2} bytes)"
        else:
            shown = repr(ciphertext)
        label = "data v2" if obj.get("version") == 2 else "data"
        return f"{label} from {sender} seq={obj.get('seq')} ciphertext={shown}"
    return f"raw {len(payload)} bytes"


def tamper_frame(payload: bytes, recompute_hash: bool = False) -> bytes:
    obj = _parse(payload)
    if obj is None or obj.get("type") != "data":
        return payload
    ciphertext = obj.get("ciphertext")
    if not isinstance(ciphertext, str) or len(ciphertext) < 2:
        return payload
    try:
        raw = bytearray(bytes.fromhex(ciphertext))
    except ValueError:
        return payload
    if not raw:
        return payload
    raw[0] ^= 0x01
    obj["ciphertext"] = bytes(raw).hex()
    if recompute_hash and obj.get("version") == 2 and isinstance(obj.get("tag"), str):
        header = {key: obj.get(key) for key in ("type", "version", "session", "sender", "seq")}
        obj["tag"] = hashlib.sha256(protocol.canonical_bytes(header) + bytes(raw)).hexdigest()[:32]
    elif recompute_hash:
        obj["hash"] = protocol.compute_hash(obj)
    return protocol.canonical_bytes(obj)


def _seq_of(payload: bytes) -> object:
    obj = _parse(payload)
    return obj.get("seq") if obj else None


def _is_data(payload: bytes) -> bool:
    obj = _parse(payload)
    return obj is not None and obj.get("type") == "data"


def _version_of(payload: bytes) -> object:
    obj = _parse(payload)
    return obj.get("version") if obj else None


def _session_of(frames: list[bytes]) -> str | None:
    for frame in frames:
        obj = _parse(frame)
        if obj and isinstance(obj.get("session"), str):
            return obj["session"]
    return None


def analyze_recording(frames: list[bytes], leak_dir: Path, tag: str, log: Callable[[str], None], timeout: float = 5.0) -> list[leak.LeakResult]:
    session = _session_of(frames)
    if session is None:
        log(f"{tag} recorded no data frames")
        return []
    log(f"{tag} recorded {len(frames)} data frames from session {session}; waiting for a leaked key")
    try:
        found = leak.wait_for_leak(leak_dir, session, timeout=timeout)
    except ValueError:
        found = None
    if found is None:
        log(f"{tag} no leaked key for this session; the recorded ciphertext stays unreadable")
        return []
    log(f"{tag} got {found.describe()}")
    results = leak.decrypt_with_leak(found, frames)
    for result in results:
        if result.plaintext is not None:
            text = result.plaintext.decode("utf-8", errors="replace")
            log(f"{tag} seq={result.seq} {result.status}: {text} ({result.reason})")
        else:
            log(f"{tag} seq={result.seq} {result.status}: {result.reason}")
    return results


def _half_close(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def run_proxy(
    server_sock: socket.socket,
    target_host: str,
    target_port: int,
    mode: AttackMode,
    recompute_hash: bool = False,
    log: Callable[[str], None] = print,
    leak_dir: Path | None = None,
) -> None:
    mode = AttackMode(mode)
    tag = f"[attacker:{mode.value}]"
    client = channel.accept(server_sock)
    try:
        server = channel.connect(target_host, target_port)
    except channel.ChannelError:
        client.close()
        raise

    recorded: list[bytes] = []

    def pump(src: channel.Channel, dst: channel.Channel, direction: str) -> None:
        upstream = direction == "client->server"
        try:
            while True:
                try:
                    payload = src.recv()
                except channel.ChannelClosed:
                    break
                except channel.ChannelError as exc:
                    log(f"{tag} {direction} connection error {type(exc).__name__}: {exc}")
                    break
                log(f"{tag} {direction} {describe_frame(payload)}")
                outgoing = payload
                if upstream and mode is AttackMode.RECORD and _is_data(payload):
                    recorded.append(payload)
                if upstream and mode is AttackMode.TAMPER and _is_data(payload):
                    outgoing = tamper_frame(payload, recompute_hash)
                    if not recompute_hash:
                        suffix = ""
                    elif _version_of(payload) == 2:
                        suffix = " and forged a tag without the key"
                    else:
                        suffix = " and recomputed hash"
                    log(f"{tag} modified ciphertext of seq={_seq_of(payload)}{suffix}")
                try:
                    dst.send(outgoing)
                    if upstream and mode is AttackMode.REPLAY and _is_data(payload):
                        log(f"{tag} replaying seq={_seq_of(payload)}")
                        dst.send(payload)
                except channel.ChannelError as exc:
                    log(f"{tag} {direction} connection error {type(exc).__name__}: {exc}")
                    break
        finally:
            _half_close(dst.sock)

    threads = [
        threading.Thread(target=pump, args=(client, server, "client->server"), daemon=True),
        threading.Thread(target=pump, args=(server, client, "server->client"), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    client.close()
    server.close()
    if mode is AttackMode.RECORD and leak_dir is not None:
        analyze_recording(recorded, Path(leak_dir), tag, log)
