import json
import queue
import secrets
import threading

import pytest

from smp import dh, rsa
from smp.protocol import (
    NONCE_BYTES,
    BadSignatureError,
    HandshakeError,
    HashMismatchError,
    MalformedMessageError,
    ProtocolError,
    ReplayError,
    Session,
    UnknownSenderError,
    canonical_bytes,
    compute_hash,
    create_hello,
    handshake_initiator,
    handshake_responder,
    keystream_xor,
    verify_hello,
)


def run_handshake(alice_keys, bob_keys, tamper_to_bob=None, tamper_to_alice=None, alice_view_of_bob=None):
    to_bob: queue.Queue = queue.Queue()
    to_alice: queue.Queue = queue.Queue()
    results: dict = {}

    def alice() -> None:
        def send(data: bytes) -> None:
            to_bob.put(tamper_to_bob(data) if tamper_to_bob else data)

        try:
            results["alice"] = handshake_initiator(send, lambda: to_alice.get(timeout=10), "alice", alice_keys[1], "bob", alice_view_of_bob or bob_keys[0])
        except Exception as exc:
            results["alice"] = exc

    def bob() -> None:
        def send(data: bytes) -> None:
            to_alice.put(tamper_to_alice(data) if tamper_to_alice else data)

        try:
            results["bob"] = handshake_responder(send, lambda: to_bob.get(timeout=10), "bob", bob_keys[1], "alice", alice_keys[0])
        except Exception as exc:
            results["bob"] = exc
            to_alice.put(b"")

    threads = [threading.Thread(target=alice), threading.Thread(target=bob)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    return results["alice"], results["bob"]


@pytest.fixture
def sessions(alice_keys, bob_keys):
    alice, bob = run_handshake(alice_keys, bob_keys)
    assert isinstance(alice, Session) and isinstance(bob, Session)
    return alice, bob


def mutate(wire: bytes, **changes) -> dict:
    msg = json.loads(wire)
    msg.update(changes)
    return msg


def resign(msg: dict, private_key) -> bytes:
    signed = {k: v for k, v in msg.items() if k not in ("hash", "signature")}
    msg["hash"] = compute_hash(msg)
    msg["signature"] = rsa.sign(private_key, canonical_bytes(signed)).hex()
    return canonical_bytes(msg)


def flip_first_byte(hex_str: str) -> str:
    raw = bytearray(bytes.fromhex(hex_str))
    raw[0] ^= 0x01
    return raw.hex()


def test_keystream_xor_is_own_inverse():
    key, nonce = secrets.token_bytes(32), secrets.token_bytes(NONCE_BYTES)
    data = secrets.token_bytes(100)
    out = keystream_xor(key, nonce, data)
    assert out != data and len(out) == 100
    assert keystream_xor(key, nonce, out) == data
    assert keystream_xor(key, nonce, b"") == b""


def test_compute_hash_ignores_hash_and_signature():
    base = {"a": 1, "b": "x"}
    assert compute_hash(base) == compute_hash({**base, "hash": "00", "signature": "ff"})
    assert compute_hash(base) != compute_hash({**base, "a": 2})


def test_handshake_agrees_on_key_and_session(sessions):
    alice, bob = sessions
    assert alice.session_key == bob.session_key and len(alice.session_key) == 32
    assert alice.session_id == bob.session_id and len(alice.session_id) == 32
    assert alice.send_seq == alice.last_recv_seq == 0


def test_round_trip_both_directions(sessions):
    alice, bob = sessions
    w1 = alice.encrypt_message(b"hello bob")
    w2 = alice.encrypt_message(b"second")
    assert b"hello bob" not in w1
    msg = json.loads(w1)
    assert set(msg) == {"type", "version", "session", "sender", "seq", "nonce", "ciphertext", "hash", "signature"}
    assert w1 == canonical_bytes(msg)
    r1, r2 = bob.decrypt_message(w1), bob.decrypt_message(w2)
    assert (r1.sender, r1.seq, r1.plaintext) == ("alice", 1, b"hello bob")
    assert (r2.seq, r2.plaintext) == (2, b"second")
    assert alice.send_seq == 2 and bob.last_recv_seq == 2
    back = alice.decrypt_message(bob.encrypt_message(b""))
    assert (back.sender, back.seq, back.plaintext) == ("bob", 1, b"")


def test_bad_signature_from_wrong_key(sessions, mallory_keys):
    alice, bob = sessions
    msg = mutate(alice.encrypt_message(b"pay mallory"))
    wire = resign(msg, mallory_keys[1])
    with pytest.raises(BadSignatureError):
        bob.decrypt_message(wire)


def test_bad_signature_corrupted(sessions):
    alice, bob = sessions
    msg = mutate(alice.encrypt_message(b"hi"))
    msg["signature"] = flip_first_byte(msg["signature"])
    with pytest.raises(BadSignatureError):
        bob.decrypt_message(canonical_bytes(msg))


def test_modified_ciphertext_detected_by_hash(sessions):
    alice, bob = sessions
    msg = mutate(alice.encrypt_message(b"transfer 10"))
    msg["ciphertext"] = flip_first_byte(msg["ciphertext"])
    with pytest.raises(HashMismatchError):
        bob.decrypt_message(canonical_bytes(msg))


def test_modified_ciphertext_with_recomputed_hash_detected_by_signature(sessions):
    alice, bob = sessions
    msg = mutate(alice.encrypt_message(b"transfer 10"))
    msg["ciphertext"] = flip_first_byte(msg["ciphertext"])
    msg["hash"] = compute_hash(msg)
    with pytest.raises(BadSignatureError):
        bob.decrypt_message(canonical_bytes(msg))


def test_mismatched_hash(sessions):
    alice, bob = sessions
    msg = mutate(alice.encrypt_message(b"hi"))
    msg["hash"] = "0" * 64
    with pytest.raises(HashMismatchError, match="hash mismatch"):
        bob.decrypt_message(canonical_bytes(msg))


def test_replayed_message_rejected_without_state_change(sessions):
    alice, bob = sessions
    w1 = alice.encrypt_message(b"one")
    bob.decrypt_message(w1)
    with pytest.raises(ReplayError, match="seq 1"):
        bob.decrypt_message(w1)
    assert bob.last_recv_seq == 1
    assert bob.decrypt_message(alice.encrypt_message(b"two")).seq == 2


def test_old_seq_rejected_after_later_message(sessions):
    alice, bob = sessions
    w1, w2 = alice.encrypt_message(b"one"), alice.encrypt_message(b"two")
    bob.decrypt_message(w2)
    with pytest.raises(ReplayError):
        bob.decrypt_message(w1)


def test_reused_nonce_rejected(sessions, alice_keys):
    alice, bob = sessions
    w1 = alice.encrypt_message(b"one")
    bob.decrypt_message(w1)
    wire = resign(mutate(w1, seq=5), alice_keys[1])
    with pytest.raises(ReplayError, match="nonce"):
        bob.decrypt_message(wire)


def test_message_from_other_session_rejected(alice_keys, bob_keys):
    old_alice, _ = run_handshake(alice_keys, bob_keys)
    _, new_bob = run_handshake(alice_keys, bob_keys)
    with pytest.raises(ReplayError, match="session"):
        new_bob.decrypt_message(old_alice.encrypt_message(b"old"))


def test_unknown_sender(sessions, alice_keys):
    alice, bob = sessions
    wire = resign(mutate(alice.encrypt_message(b"hi"), sender="mallory"), alice_keys[1])
    with pytest.raises(UnknownSenderError):
        bob.decrypt_message(wire)


@pytest.mark.parametrize(
    "data",
    [
        b"\xff\xfe",
        b"not json",
        b"[1, 2]",
        b'{"type": "data"}',
    ],
)
def test_malformed_raw(sessions, data):
    with pytest.raises(MalformedMessageError):
        sessions[1].decrypt_message(data)


@pytest.mark.parametrize(
    "changes",
    [
        {"type": "hello"},
        {"version": 2},
        {"version": True},
        {"seq": "1"},
        {"nonce": "zz" * NONCE_BYTES},
        {"ciphertext": "ABC"},
        {"extra": 1},
    ],
)
def test_malformed_fields(sessions, changes):
    alice, bob = sessions
    with pytest.raises(MalformedMessageError):
        bob.decrypt_message(canonical_bytes(mutate(alice.encrypt_message(b"hi"), **changes)))
    assert bob.last_recv_seq == 0


def test_forged_hello_signed_by_mallory(alice_keys, bob_keys, mallory_keys):
    _, y = dh.generate_keypair()
    forged = create_hello("alice", mallory_keys[1], "bob", y, secrets.token_hex(NONCE_BYTES))
    with pytest.raises(BadSignatureError):
        verify_hello(forged, "bob", "alice", alice_keys[0])
    with pytest.raises(BadSignatureError):
        handshake_responder(lambda d: None, lambda: forged, "bob", bob_keys[1], "alice", alice_keys[0])


def test_mitm_swaps_dh_public_in_handshake(alice_keys, bob_keys):
    _, mallory_y = dh.generate_keypair()

    def swap(data: bytes) -> bytes:
        return canonical_bytes(mutate(data, dh_public=format(mallory_y, "x")))

    alice, bob = run_handshake(alice_keys, bob_keys, tamper_to_bob=swap)
    assert isinstance(bob, BadSignatureError)
    alice, bob = run_handshake(alice_keys, bob_keys, tamper_to_alice=swap)
    assert isinstance(alice, BadSignatureError)
    assert isinstance(bob, Session)


def test_handshake_rejects_wrong_peer_key(alice_keys, bob_keys, mallory_keys):
    alice, _ = run_handshake(alice_keys, bob_keys, alice_view_of_bob=mallory_keys[0])
    assert isinstance(alice, BadSignatureError)


def test_replayed_responder_hello_rejected(alice_keys, bob_keys):
    _, y = dh.generate_keypair()
    stale = create_hello("bob", bob_keys[1], "alice", y, secrets.token_hex(NONCE_BYTES), peer_nonce=secrets.token_hex(NONCE_BYTES))
    with pytest.raises(ReplayError):
        handshake_initiator(lambda d: None, lambda: stale, "alice", alice_keys[1], "bob", bob_keys[0])


def test_initial_hello_with_peer_nonce_rejected(alice_keys):
    _, y = dh.generate_keypair()
    hello = create_hello("alice", alice_keys[1], "bob", y, secrets.token_hex(NONCE_BYTES), peer_nonce=secrets.token_hex(NONCE_BYTES))
    with pytest.raises(ReplayError):
        verify_hello(hello, "bob", "alice", alice_keys[0])


def test_hello_wrong_recipient(alice_keys):
    _, y = dh.generate_keypair()
    hello = create_hello("alice", alice_keys[1], "carol", y, secrets.token_hex(NONCE_BYTES))
    with pytest.raises(UnknownSenderError):
        verify_hello(hello, "bob", "alice", alice_keys[0])


@pytest.mark.parametrize("bad_y", [1, dh.P - 1])
def test_hello_dh_out_of_range(alice_keys, bad_y):
    hello = create_hello("alice", alice_keys[1], "bob", bad_y, secrets.token_hex(NONCE_BYTES))
    with pytest.raises(HandshakeError):
        verify_hello(hello, "bob", "alice", alice_keys[0])


def test_valid_hello_round_trip(alice_keys):
    _, y = dh.generate_keypair()
    nonce = secrets.token_hex(NONCE_BYTES)
    hello = verify_hello(create_hello("alice", alice_keys[1], "bob", y, nonce), "bob", "alice", alice_keys[0])
    assert (hello.sender, hello.recipient, hello.dh_public, hello.nonce, hello.peer_nonce) == ("alice", "bob", y, nonce, None)


def test_transport_failure_wrapped(alice_keys, bob_keys):
    def broken() -> bytes:
        raise ConnectionResetError("peer went away")

    with pytest.raises(HandshakeError, match="transport"):
        handshake_initiator(lambda d: None, broken, "alice", alice_keys[1], "bob", bob_keys[0])
    with pytest.raises(HandshakeError):
        handshake_responder(lambda d: None, broken, "bob", bob_keys[1], "alice", alice_keys[0])


def test_transport_protocol_error_propagates(alice_keys, bob_keys):
    def raises() -> bytes:
        raise ReplayError("replay detected: test")

    with pytest.raises(ReplayError):
        handshake_responder(lambda d: None, raises, "bob", bob_keys[1], "alice", alice_keys[0])


def test_all_errors_are_protocol_errors():
    for cls in (MalformedMessageError, UnknownSenderError, HashMismatchError, BadSignatureError, ReplayError, HandshakeError):
        assert issubclass(cls, ProtocolError)
