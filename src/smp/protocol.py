from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from typing import Any, Callable

from smp import dh, rsa
from smp.rsa import RSAPrivateKey, RSAPublicKey

PROTOCOL_VERSION: int = 1
NONCE_BYTES: int = 16

_HEX_RE = re.compile(r"[0-9a-f]*")
_DATA_KEYS = frozenset({"type", "version", "session", "sender", "seq", "nonce", "ciphertext", "hash", "signature"})
_HELLO_KEYS = frozenset({"type", "version", "sender", "recipient", "dh_public", "nonce", "peer_nonce", "signature"})
_UNSIGNED_KEYS = ("hash", "signature")


class ProtocolError(Exception):
    pass


class MalformedMessageError(ProtocolError):
    pass


class UnknownSenderError(ProtocolError):
    pass


class HashMismatchError(ProtocolError):
    pass


class BadSignatureError(ProtocolError):
    pass


class ReplayError(ProtocolError):
    pass


class HandshakeError(ProtocolError):
    pass


def canonical_bytes(fields: dict[str, Any]) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _signed_fields(message: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in message.items() if k not in _UNSIGNED_KEYS}


def compute_hash(message: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(_signed_fields(message))).hexdigest()


def keystream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream += hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(data, stream))


def _parse(data: bytes, expected_keys: frozenset[str], expected_type: str) -> dict[str, Any]:
    if not isinstance(data, (bytes, bytearray)):
        raise MalformedMessageError("malformed message: expected bytes")
    try:
        obj = json.loads(bytes(data).decode("utf-8"))
    except UnicodeDecodeError:
        raise MalformedMessageError("malformed message: invalid UTF-8") from None
    except (ValueError, RecursionError):
        raise MalformedMessageError("malformed message: invalid JSON") from None
    if not isinstance(obj, dict):
        raise MalformedMessageError("malformed message: not a JSON object")
    keys = set(obj)
    if keys != expected_keys:
        missing = sorted(expected_keys - keys)
        extra = sorted(keys - expected_keys)
        parts = []
        if missing:
            parts.append("missing " + ", ".join(missing))
        if extra:
            parts.append("unexpected " + ", ".join(extra))
        raise MalformedMessageError("malformed message: " + "; ".join(parts))
    if obj["type"] != expected_type:
        raise MalformedMessageError(f"malformed message: expected type {expected_type!r}")
    if not _is_int(obj["version"]) or obj["version"] != PROTOCOL_VERSION:
        raise MalformedMessageError(f"malformed message: unsupported version (expected {PROTOCOL_VERSION})")
    return obj


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_str(obj: dict[str, Any], key: str) -> str:
    value = obj[key]
    if not isinstance(value, str):
        raise MalformedMessageError(f"malformed message: {key} must be a string")
    return value


def _require_hex(obj: dict[str, Any], key: str, length: int | None = None, even: bool = True, nonempty: bool = False) -> str:
    value = _require_str(obj, key)
    if not _HEX_RE.fullmatch(value):
        raise MalformedMessageError(f"malformed message: {key} is not lowercase hex")
    if length is not None and len(value) != length:
        raise MalformedMessageError(f"malformed message: {key} must be {length} hex chars")
    if even and len(value) % 2:
        raise MalformedMessageError(f"malformed message: {key} has odd length")
    if nonempty and not value:
        raise MalformedMessageError(f"malformed message: {key} is empty")
    return value


def _verify_signature(public_key: RSAPublicKey, fields: dict[str, Any], signature_hex: str, signer: str) -> None:
    if not rsa.verify(public_key, canonical_bytes(fields), bytes.fromhex(signature_hex)):
        raise BadSignatureError(f"bad signature: not signed by {signer}")


@dataclass(frozen=True)
class Hello:
    sender: str
    recipient: str
    dh_public: int
    nonce: str
    peer_nonce: str | None


@dataclass(frozen=True)
class ReceivedMessage:
    sender: str
    seq: int
    plaintext: bytes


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


def verify_hello(data: bytes, my_id: str, peer_id: str, peer_public: RSAPublicKey, expected_peer_nonce: str | None = None) -> Hello:
    obj = _parse(data, _HELLO_KEYS, "hello")
    sender = _require_str(obj, "sender")
    recipient = _require_str(obj, "recipient")
    dh_hex = _require_hex(obj, "dh_public", even=False, nonempty=True)
    nonce = _require_hex(obj, "nonce", length=2 * NONCE_BYTES)
    peer_nonce = None if obj["peer_nonce"] is None else _require_hex(obj, "peer_nonce", length=2 * NONCE_BYTES)
    signature = _require_hex(obj, "signature", nonempty=True)
    if sender != peer_id:
        raise UnknownSenderError(f"unknown sender: expected {peer_id!r}, got {sender!r}")
    if recipient != my_id:
        raise UnknownSenderError(f"unknown recipient: hello addressed to {recipient!r}, not {my_id!r}")
    _verify_signature(peer_public, {k: v for k, v in obj.items() if k != "signature"}, signature, peer_id)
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
    return Hello(sender=sender, recipient=recipient, dh_public=dh_public, nonce=nonce, peer_nonce=peer_nonce)


def _transport(action: Callable[[], Any]) -> Any:
    try:
        return action()
    except ProtocolError:
        raise
    except Exception as exc:
        raise HandshakeError(f"handshake failed: transport error ({type(exc).__name__}: {exc})") from exc


def _make_session(my_id: str, my_private: RSAPrivateKey, peer_id: str, peer_public: RSAPublicKey, dh_private: int, peer_dh_public: int, initiator_nonce: str, responder_nonce: str) -> Session:
    salt = bytes.fromhex(initiator_nonce) + bytes.fromhex(responder_nonce)
    try:
        shared = dh.compute_shared_secret(dh_private, peer_dh_public)
    except ValueError:
        raise HandshakeError("handshake failed: DH public value out of range") from None
    session_key = dh.derive_session_key(shared, salt)
    session_id = hashlib.sha256(b"smp-session" + salt).hexdigest()[:32]
    return Session(my_id, my_private, peer_id, peer_public, session_key, session_id)


def handshake_initiator(send: Callable[[bytes], None], recv: Callable[[], bytes], my_id: str, my_private: RSAPrivateKey, peer_id: str, peer_public: RSAPublicKey) -> Session:
    dh_private, dh_public = dh.generate_keypair()
    my_nonce = secrets.token_hex(NONCE_BYTES)
    hello = create_hello(my_id, my_private, peer_id, dh_public, my_nonce)
    _transport(lambda: send(hello))
    reply = _transport(recv)
    peer = verify_hello(reply, my_id, peer_id, peer_public, expected_peer_nonce=my_nonce)
    return _make_session(my_id, my_private, peer_id, peer_public, dh_private, peer.dh_public, my_nonce, peer.nonce)


def handshake_responder(send: Callable[[bytes], None], recv: Callable[[], bytes], my_id: str, my_private: RSAPrivateKey, peer_id: str, peer_public: RSAPublicKey) -> Session:
    data = _transport(recv)
    peer = verify_hello(data, my_id, peer_id, peer_public)
    dh_private, dh_public = dh.generate_keypair()
    my_nonce = secrets.token_hex(NONCE_BYTES)
    reply = create_hello(my_id, my_private, peer_id, dh_public, my_nonce, peer_nonce=peer.nonce)
    _transport(lambda: send(reply))
    return _make_session(my_id, my_private, peer_id, peer_public, dh_private, peer.dh_public, peer.nonce, my_nonce)


class Session:
    def __init__(self, my_id: str, my_private: RSAPrivateKey, peer_id: str, peer_public: RSAPublicKey, session_key: bytes, session_id: str) -> None:
        self.my_id: str = my_id
        self.my_private: RSAPrivateKey = my_private
        self.peer_id: str = peer_id
        self.peer_public: RSAPublicKey = peer_public
        self.session_key: bytes = session_key
        self.session_id: str = session_id
        self.send_seq: int = 0
        self.last_recv_seq: int = 0
        self._seen_nonces: set[str] = set()

    def encrypt_message(self, plaintext: bytes) -> bytes:
        seq = self.send_seq + 1
        nonce = secrets.token_bytes(NONCE_BYTES)
        message: dict[str, Any] = {
            "type": "data",
            "version": PROTOCOL_VERSION,
            "session": self.session_id,
            "sender": self.my_id,
            "seq": seq,
            "nonce": nonce.hex(),
            "ciphertext": keystream_xor(self.session_key, nonce, plaintext).hex(),
        }
        message["hash"] = compute_hash(message)
        message["signature"] = rsa.sign(self.my_private, canonical_bytes(_signed_fields(message))).hex()
        wire = canonical_bytes(message)
        self.send_seq = seq
        return wire

    def decrypt_message(self, data: bytes) -> ReceivedMessage:
        obj = _parse(data, _DATA_KEYS, "data")
        session = _require_hex(obj, "session", length=32)
        sender = _require_str(obj, "sender")
        seq = obj["seq"]
        if not _is_int(seq):
            raise MalformedMessageError("malformed message: seq must be an integer")
        nonce = _require_hex(obj, "nonce", length=2 * NONCE_BYTES)
        ciphertext = _require_hex(obj, "ciphertext")
        digest = _require_hex(obj, "hash", length=64)
        signature = _require_hex(obj, "signature", nonempty=True)
        if sender != self.peer_id:
            raise UnknownSenderError(f"unknown sender: expected {self.peer_id!r}, got {sender!r}")
        if not hmac.compare_digest(digest, compute_hash(obj)):
            raise HashMismatchError("hash mismatch: message was modified in transit")
        _verify_signature(self.peer_public, _signed_fields(obj), signature, self.peer_id)
        if not hmac.compare_digest(session, self.session_id):
            raise ReplayError("replay detected: message belongs to a different session")
        if seq <= self.last_recv_seq:
            raise ReplayError(f"replay detected: seq {seq} already accepted")
        if nonce in self._seen_nonces:
            raise ReplayError("replay detected: nonce already used")
        plaintext = keystream_xor(self.session_key, bytes.fromhex(nonce), bytes.fromhex(ciphertext))
        self.last_recv_seq = seq
        self._seen_nonces.add(nonce)
        return ReceivedMessage(sender=sender, seq=seq, plaintext=plaintext)
