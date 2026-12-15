import json
import socket
import threading
from enum import Enum
from typing import Callable

from smp import channel, protocol


class AttackMode(str, Enum):
    PASSIVE = "passive"
    TAMPER = "tamper"
    REPLAY = "replay"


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
        return f"data from {sender} seq={obj.get('seq')} ciphertext={shown}"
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
    if recompute_hash:
        obj["hash"] = protocol.compute_hash(obj)
    return protocol.canonical_bytes(obj)


def _seq_of(payload: bytes) -> object:
    obj = _parse(payload)
    return obj.get("seq") if obj else None


def _is_data(payload: bytes) -> bool:
    obj = _parse(payload)
    return obj is not None and obj.get("type") == "data"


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
) -> None:
    mode = AttackMode(mode)
    tag = f"[attacker:{mode.value}]"
    client = channel.accept(server_sock)
    try:
        server = channel.connect(target_host, target_port)
    except channel.ChannelError:
        client.close()
        raise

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
                if upstream and mode is AttackMode.TAMPER and _is_data(payload):
                    outgoing = tamper_frame(payload, recompute_hash)
                    suffix = " and recomputed hash" if recompute_hash else ""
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
