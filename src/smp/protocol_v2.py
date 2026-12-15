from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from typing import Any, Callable

from smp import chacha20poly1305 as aead
from smp import dh, kdf, rsa
from smp.protocol import (
    BadSignatureError,
    HandshakeError,
    MalformedMessageError,
    ProtocolError,
    ReceivedMessage,
    ReplayError,
    UnknownSenderError,
    canonical_bytes,
)
from smp.rsa import RSAPrivateKey, RSAPublicKey

PROTOCOL_VERSION: int = 2
NONCE_BYTES: int = 16
MAX_SKIP: int = 1000
KEY_INFO: bytes = b"smp-v2 session keys"

_HEX_RE = re.compile(r"[0-9a-f]*")
_HELLO_KEYS = frozenset({"type", "version", "sender", "recipient", "dh_public", "nonce", "peer_nonce", "signature"})
_DATA_KEYS = frozenset({"type", "version", "session", "sender", "seq", "ciphertext", "tag"})
_HEADER_KEYS = ("type", "version", "session", "sender", "seq")


class TagMismatchError(ProtocolError):
    pass


@dataclass(frozen=True)
class HelloV2:
    sender: str
    recipient: str
    dh_public: int
    nonce: str
    peer_nonce: str | None


def _load(data: bytes, keys: frozenset[str], kind: str) -> dict[str, Any]:
    try:
        obj = json.loads(bytes(data).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError, TypeError):
        raise MalformedMessageError("malformed message: invalid JSON") from None
    if not isinstance(obj, dict) or set(obj) != keys:
        raise MalformedMessageError("malformed message: unexpected fields")
    if obj["type"] != kind:
        raise MalformedMessageError(f"malformed message: expected type {kind!r}")
    if type(obj["version"]) is not int or obj["version"] != PROTOCOL_VERSION:
        raise MalformedMessageError(f"malformed message: expected version {PROTOCOL_VERSION}")
    return obj


def _text(obj: dict[str, Any], key: str) -> str:
    value = obj[key]
    if not isinstance(value, str):
        raise MalformedMessageError(f"malformed message: {key} must be a string")
    return value


def _hex(obj: dict[str, Any], key: str, length: int | None = None, even: bool = True) -> str:
    value = _text(obj, key)
    if not value or not _HEX_RE.fullmatch(value):
        raise MalformedMessageError(f"malformed message: {key} is not lowercase hex")
    if length is not None and len(value) != length:
        raise MalformedMessageError(f"malformed message: {key} must be {length} hex chars")
    if even and len(value) % 2:
        raise MalformedMessageError(f"malformed message: {key} has odd length")
    return value


def message_nonce(seq: int) -> bytes:
    return b"\x00\x00\x00\x00" + seq.to_bytes(8, "big")


def header_of(message: dict[str, Any]) -> dict[str, Any]:
    return {key: message[key] for key in _HEADER_KEYS}


def create_hello(my_id: str, my_private: RSAPrivateKey, peer_id: str, dh_public: int, nonce: str, peer_nonce: str | None = None) -> bytes:
    fields: dict[str, Any] = {
        "type": "hello",
        "version": PROTOCOL_VERSION,
        "sender": my_id,
        "recipient": peer_id,
        "dh_public": format(dh_public, "x"),
        "nonce": nonce,
        "peer_nonce": peer_nonce,
    }
    fields["signature"] = rsa.sign(my_private, canonical_bytes(fields)).hex()
    return canonical_bytes(fields)


def verify_hello(data: bytes, my_id: str, peer_id: str, peer_public: RSAPublicKey, expected_peer_nonce: str | None = None) -> HelloV2:
    obj = _load(data, _HELLO_KEYS, "hello")
    sender, recipient = _text(obj, "sender"), _text(obj, "recipient")
    dh_hex = _hex(obj, "dh_public", even=False)
    nonce = _hex(obj, "nonce", 2 * NONCE_BYTES)
    peer_nonce = None if obj["peer_nonce"] is None else _hex(obj, "peer_nonce", 2 * NONCE_BYTES)
    signature = _hex(obj, "signature")
    if sender != peer_id:
        raise UnknownSenderError(f"unknown sender: expected {peer_id!r}, got {sender!r}")
    if recipient != my_id:
        raise UnknownSenderError(f"unknown recipient: hello addressed to {recipient!r}, not {my_id!r}")
    signed = {k: v for k, v in obj.items() if k != "signature"}
    if not rsa.verify(peer_public, canonical_bytes(signed), bytes.fromhex(signature)):
        raise BadSignatureError(f"bad signature: not signed by {peer_id}")
    if expected_peer_nonce is None:
        if peer_nonce is not None:
            raise ReplayError("replay detected: unexpected peer_nonce in initial hello")
    elif peer_nonce is None or not hmac.compare_digest(peer_nonce, expected_peer_nonce):
        raise ReplayError("replay detected: hello does not answer our nonce")
    dh_public = int(dh_hex, 16)
    try:
        dh.validate_public_key(dh_public)
    except ValueError:
        raise HandshakeError("handshake failed: DH public value out of range") from None
    return HelloV2(sender, recipient, dh_public, nonce, peer_nonce)


def derive_keys(shared_secret: int, initiator_nonce: str, responder_nonce: str, transcript: bytes) -> tuple[bytes, bytes, str]:
    salt = bytes.fromhex(initiator_nonce) + bytes.fromhex(responder_nonce)
    info = KEY_INFO + hashlib.sha256(transcript).digest()
    okm = kdf.hkdf(salt, shared_secret.to_bytes(256, "big"), info, 80)
    return okm[:32], okm[32:64], okm[64:80].hex()


class SessionV2:
    version: int = PROTOCOL_VERSION

    def __init__(self, my_id: str, peer_id: str, session_id: str, send_chain_key: bytes, recv_chain_key: bytes) -> None:
        self.my_id = my_id
        self.peer_id = peer_id
        self.session_id = session_id
        self.send_chain_key = send_chain_key
        self.recv_chain_key = recv_chain_key
        self.send_seq = 0
        self.last_recv_seq = 0

    def encrypt_message(self, plaintext: bytes) -> bytes:
        seq = self.send_seq + 1
        message_key, next_chain = kdf.chain_step(self.send_chain_key)
        header: dict[str, Any] = {"type": "data", "version": PROTOCOL_VERSION, "session": self.session_id, "sender": self.my_id, "seq": seq}
        ciphertext, tag = aead.encrypt(message_key, message_nonce(seq), plaintext, canonical_bytes(header))
        wire = canonical_bytes({**header, "ciphertext": ciphertext.hex(), "tag": tag.hex()})
        self.send_chain_key = next_chain
        self.send_seq = seq
        return wire

    def decrypt_message(self, data: bytes) -> ReceivedMessage:
        obj = _load(data, _DATA_KEYS, "data")
        session = _hex(obj, "session", 32)
        sender = _text(obj, "sender")
        seq = obj["seq"]
        if type(seq) is not int or seq < 1:
            raise MalformedMessageError("malformed message: seq must be a positive integer")
        ciphertext = bytes.fromhex(_hex(obj, "ciphertext")) if obj["ciphertext"] != "" else b""
        tag = bytes.fromhex(_hex(obj, "tag", 2 * aead.TAG_BYTES))
        if sender != self.peer_id:
            raise UnknownSenderError(f"unknown sender: expected {self.peer_id!r}, got {sender!r}")
        if not hmac.compare_digest(session, self.session_id):
            raise ReplayError("replay detected: message belongs to a different session")
        if seq <= self.last_recv_seq:
            raise ReplayError(f"replay detected: seq {seq} already accepted")
        if seq - self.last_recv_seq > MAX_SKIP:
            raise MalformedMessageError(f"malformed message: seq {seq} is too far ahead")
        chain = kdf.advance(self.recv_chain_key, seq - self.last_recv_seq - 1)
        message_key, next_chain = kdf.chain_step(chain)
        try:
            plaintext = aead.decrypt(message_key, message_nonce(seq), ciphertext, tag, canonical_bytes(header_of(obj)))
        except aead.AuthenticationError:
            raise TagMismatchError("authentication tag mismatch: message was modified or forged") from None
        self.recv_chain_key = next_chain
        self.last_recv_seq = seq
        return ReceivedMessage(sender=sender, seq=seq, plaintext=plaintext)


def _transport(action: Callable[[], Any]) -> Any:
    try:
        return action()
    except ProtocolError:
        raise
    except Exception as exc:
        raise HandshakeError(f"handshake failed: transport error ({type(exc).__name__}: {exc})") from exc


def _shared(dh_private: int, peer_public: int) -> int:
    try:
        return dh.compute_shared_secret(dh_private, peer_public)
    except ValueError:
        raise HandshakeError("handshake failed: DH public value out of range") from None


def handshake_initiator(send: Callable[[bytes], None], recv: Callable[[], bytes], my_id: str, my_private: RSAPrivateKey, peer_id: str, peer_public: RSAPublicKey) -> SessionV2:
    dh_private, dh_public = dh.generate_keypair()
    my_nonce = secrets.token_hex(NONCE_BYTES)
    hello = create_hello(my_id, my_private, peer_id, dh_public, my_nonce)
    _transport(lambda: send(hello))
    reply = _transport(recv)
    peer = verify_hello(reply, my_id, peer_id, peer_public, expected_peer_nonce=my_nonce)
    i2r, r2i, session_id = derive_keys(_shared(dh_private, peer.dh_public), my_nonce, peer.nonce, hello + reply)
    return SessionV2(my_id, peer_id, session_id, send_chain_key=i2r, recv_chain_key=r2i)


def handshake_responder(send: Callable[[bytes], None], recv: Callable[[], bytes], my_id: str, my_private: RSAPrivateKey, peer_id: str, peer_public: RSAPublicKey) -> SessionV2:
    hello = _transport(recv)
    peer = verify_hello(hello, my_id, peer_id, peer_public)
    dh_private, dh_public = dh.generate_keypair()
    my_nonce = secrets.token_hex(NONCE_BYTES)
    reply = create_hello(my_id, my_private, peer_id, dh_public, my_nonce, peer_nonce=peer.nonce)
    _transport(lambda: send(reply))
    i2r, r2i, session_id = derive_keys(_shared(dh_private, peer.dh_public), peer.nonce, my_nonce, hello + reply)
    return SessionV2(my_id, peer_id, session_id, send_chain_key=r2i, recv_chain_key=i2r)


def frame_version(payload: bytes) -> int | None:
    try:
        obj = json.loads(bytes(payload).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError, TypeError):
        return None
    if isinstance(obj, dict) and type(obj.get("version")) is int:
        return obj["version"]
    return None
