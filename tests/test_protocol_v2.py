import json
import socket
import threading

import pytest

from smp import channel, kdf, protocol, protocol_v2
from smp.protocol import BadSignatureError, MalformedMessageError, ReplayError, UnknownSenderError
from smp.protocol_v2 import TagMismatchError


def _pair(alice_keys, bob_keys, alice_signer=None):
    alice_pub, alice_priv = alice_keys
    bob_pub, bob_priv = bob_keys
    a, b = socket.socketpair()
    ca, cb = channel.Channel(a), channel.Channel(b)
    box: dict[str, object] = {}

    def responder() -> None:
        try:
            box["bob"] = protocol_v2.handshake_responder(cb.send, cb.recv, "bob", bob_priv, "alice", alice_pub)
        except Exception as exc:
            box["error"] = exc
        finally:
            cb.close()

    thread = threading.Thread(target=responder)
    thread.start()
    try:
        alice = protocol_v2.handshake_initiator(ca.send, ca.recv, "alice", alice_signer or alice_priv, "bob", bob_pub)
    finally:
        thread.join(timeout=20)
        ca.close()
    if "error" in box:
        raise box["error"]
    return alice, box["bob"]


@pytest.fixture
def sessions(alice_keys, bob_keys):
    return _pair(alice_keys, bob_keys)


def _mutate(wire: bytes, **changes) -> bytes:
    obj = json.loads(wire)
    obj.update(changes)
    return protocol.canonical_bytes(obj)


def test_handshake_agrees_on_keys(sessions):
    alice, bob = sessions
    assert alice.session_id == bob.session_id
    assert alice.send_chain_key == bob.recv_chain_key
    assert alice.recv_chain_key == bob.send_chain_key
    assert alice.send_chain_key != alice.recv_chain_key


def test_roundtrip_both_directions(sessions):
    alice, bob = sessions
    for i in range(3):
        received = bob.decrypt_message(alice.encrypt_message(f"a{i}".encode()))
        assert (received.sender, received.seq, received.plaintext) == ("alice", i + 1, f"a{i}".encode())
    assert alice.decrypt_message(bob.encrypt_message(b"reply")).plaintext == b"reply"


def test_wire_format(sessions):
    alice, _ = sessions
    message = json.loads(alice.encrypt_message(b"hi"))
    assert set(message) == {"type", "version", "session", "sender", "seq", "ciphertext", "tag"}
    assert message["version"] == 2 and message["seq"] == 1 and len(message["tag"]) == 32
    assert "hash" not in message and "signature" not in message


def test_empty_plaintext(sessions):
    alice, bob = sessions
    assert bob.decrypt_message(alice.encrypt_message(b"")).plaintext == b""


def test_flipped_ciphertext_is_rejected_without_state_change(sessions):
    alice, bob = sessions
    wire = alice.encrypt_message(b"transfer 10")
    obj = json.loads(wire)
    raw = bytearray.fromhex(obj["ciphertext"])
    raw[0] ^= 1
    before = (bob.recv_chain_key, bob.last_recv_seq)
    with pytest.raises(TagMismatchError):
        bob.decrypt_message(_mutate(wire, ciphertext=raw.hex()))
    assert (bob.recv_chain_key, bob.last_recv_seq) == before
    assert bob.decrypt_message(wire).plaintext == b"transfer 10"


def test_header_is_authenticated(sessions):
    alice, bob = sessions
    alice.encrypt_message(b"skip")
    wire = alice.encrypt_message(b"second")
    with pytest.raises(TagMismatchError):
        bob.decrypt_message(_mutate(wire, seq=1))


def test_forged_tag_is_rejected(sessions):
    alice, bob = sessions
    wire = alice.encrypt_message(b"x")
    with pytest.raises(TagMismatchError):
        bob.decrypt_message(_mutate(wire, tag="00" * 16))


def test_replay_is_rejected(sessions):
    alice, bob = sessions
    wire = alice.encrypt_message(b"once")
    bob.decrypt_message(wire)
    with pytest.raises(ReplayError, match="seq 1 already accepted"):
        bob.decrypt_message(wire)


def test_gap_is_allowed_but_late_message_is_rejected(sessions):
    alice, bob = sessions
    first = alice.encrypt_message(b"1")
    alice.encrypt_message(b"2")
    third = alice.encrypt_message(b"3")
    assert bob.decrypt_message(third).seq == 3
    with pytest.raises(ReplayError):
        bob.decrypt_message(first)


def test_too_far_ahead_is_rejected(sessions):
    alice, bob = sessions
    wire = alice.encrypt_message(b"x")
    with pytest.raises(MalformedMessageError):
        bob.decrypt_message(_mutate(wire, seq=protocol_v2.MAX_SKIP + 5))


def test_wrong_sender_and_cross_session(alice_keys, bob_keys, sessions):
    alice, bob = sessions
    wire = alice.encrypt_message(b"x")
    with pytest.raises(UnknownSenderError):
        bob.decrypt_message(_mutate(wire, sender="mallory"))
    _, other_bob = _pair(alice_keys, bob_keys)
    with pytest.raises(ReplayError, match="different session"):
        other_bob.decrypt_message(wire)


@pytest.mark.parametrize(
    "payload",
    [b"not json", b"[]", b'{"type":"data"}', json.dumps({"type": "data", "version": 1, "session": "0" * 32, "sender": "alice", "seq": 1, "ciphertext": "00", "tag": "00" * 16}).encode()],
)
def test_malformed(sessions, payload):
    _, bob = sessions
    with pytest.raises(MalformedMessageError):
        bob.decrypt_message(payload)


def test_bad_field_types(sessions):
    alice, bob = sessions
    wire = alice.encrypt_message(b"x")
    for changes in ({"seq": "1"}, {"seq": True}, {"seq": 0}, {"tag": "zz" * 16}, {"tag": "00"}, {"ciphertext": "abc"}, {"session": "AB" * 16}):
        with pytest.raises(MalformedMessageError):
            bob.decrypt_message(_mutate(wire, **changes))


def test_old_message_keys_cannot_be_recovered(sessions):
    alice, bob = sessions
    start = alice.send_chain_key
    first_key = kdf.chain_step(start)[0]
    bob.decrypt_message(alice.encrypt_message(b"one"))
    later = bob.recv_chain_key
    derived = {kdf.chain_step(kdf.advance(later, n))[0] for n in range(50)}
    assert first_key not in derived
    assert start not in {kdf.advance(later, n) for n in range(50)}


def test_impostor_handshake_fails(alice_keys, bob_keys, mallory_keys):
    with pytest.raises((BadSignatureError, protocol.HandshakeError)):
        _pair(alice_keys, bob_keys, alice_signer=mallory_keys[1])


def test_version_downgrade_breaks_signature(alice_keys, bob_keys):
    _, alice_priv = alice_keys
    bob_pub, bob_priv = bob_keys
    hello = protocol_v2.create_hello("alice", alice_priv, "bob", 12345, "ab" * 16)
    downgraded = _mutate(hello, version=1)
    with pytest.raises(BadSignatureError):
        protocol.verify_hello(downgraded, "bob", "alice", alice_keys[0])
    assert protocol_v2.verify_hello(hello, "bob", "alice", alice_keys[0]).dh_public == 12345


def test_v1_hello_is_not_accepted_as_v2(alice_keys):
    hello = protocol.create_hello("alice", alice_keys[1], "bob", 12345, "ab" * 16)
    with pytest.raises(MalformedMessageError):
        protocol_v2.verify_hello(hello, "bob", "alice", alice_keys[0])


def test_responder_reply_must_answer_our_nonce(alice_keys, bob_keys):
    reply = protocol_v2.create_hello("bob", bob_keys[1], "alice", 12345, "cd" * 16, peer_nonce="ef" * 16)
    with pytest.raises(ReplayError):
        protocol_v2.verify_hello(reply, "alice", "bob", bob_keys[0], expected_peer_nonce="ab" * 16)


def test_dh_value_out_of_range(alice_keys):
    hello = protocol_v2.create_hello("alice", alice_keys[1], "bob", 1, "ab" * 16)
    with pytest.raises(protocol.HandshakeError):
        protocol_v2.verify_hello(hello, "bob", "alice", alice_keys[0])


def test_frame_version():
    assert protocol_v2.frame_version(b'{"version":2}') == 2
    assert protocol_v2.frame_version(b'{"version":"2"}') is None
    assert protocol_v2.frame_version(b"garbage") is None
