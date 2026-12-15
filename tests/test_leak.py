import json

import pytest

from smp import leak, protocol, protocol_v2

SESSION = "ab" * 16


def _v1_frames(count):
    session = protocol.Session.__new__(protocol.Session)
    session.my_id, session.session_id, session.session_key, session.send_seq = "alice", SESSION, bytes(range(32)), 0
    frames = []
    for i in range(count):
        nonce = bytes([i]) * 16
        ciphertext = protocol.keystream_xor(session.session_key, nonce, f"message {i + 1}".encode())
        frames.append(protocol.canonical_bytes({"type": "data", "version": 1, "session": SESSION, "sender": "alice", "seq": i + 1, "nonce": nonce.hex(), "ciphertext": ciphertext.hex(), "hash": "0" * 64, "signature": "00"}))
    return session, frames


def _v2_session():
    return protocol_v2.SessionV2("alice", "bob", SESSION, bytes(range(32)), bytes(32))


def test_v1_leak_exposes_every_message():
    session, frames = _v1_frames(4)
    leaked = leak.Leak(1, SESSION, "alice", 2, session.session_key)
    results = leak.decrypt_with_leak(leaked, frames)
    assert [r.status for r in results] == ["DECRYPTED"] * 4
    assert [r.plaintext for r in results] == [f"message {i}".encode() for i in range(1, 5)]


def test_v2_leak_exposes_only_later_messages():
    session = _v2_session()
    frames, leaked = [], None
    for i in range(1, 5):
        frames.append(session.encrypt_message(f"message {i}".encode()))
        if i == 2:
            leaked = leak.leak_from_session(session, "alice", 2)
    results = leak.decrypt_with_leak(leaked, frames)
    assert [r.status for r in results] == ["LOCKED", "LOCKED", "DECRYPTED", "DECRYPTED"]
    assert [r.plaintext for r in results] == [None, None, b"message 3", b"message 4"]


def test_v2_wrong_key_fails_authentication():
    session = _v2_session()
    frames = [session.encrypt_message(b"x") for _ in range(2)]
    results = leak.decrypt_with_leak(leak.Leak(2, SESSION, "alice", 0, bytes(32)), frames)
    assert [r.status for r in results] == ["FAILED", "FAILED"]


def test_frames_from_other_sessions_or_senders_are_ignored():
    session = _v2_session()
    frame = json.loads(session.encrypt_message(b"x"))
    other_session = protocol.canonical_bytes({**frame, "session": "cd" * 16})
    other_sender = protocol.canonical_bytes({**frame, "sender": "bob"})
    hello = protocol.canonical_bytes({"type": "hello"})
    assert leak.decrypt_with_leak(leak.Leak(2, SESSION, "alice", 0, bytes(32)), [other_session, other_sender, hello, b"junk"]) == []


def test_leak_from_session_picks_the_right_key():
    v2 = _v2_session()
    v2.encrypt_message(b"x")
    found = leak.leak_from_session(v2, "alice", 1)
    assert (found.version, found.key, found.after_seq) == (2, v2.send_chain_key, 1)
    v1 = protocol.Session.__new__(protocol.Session)
    v1.session_id, v1.session_key = SESSION, b"k" * 32
    assert leak.leak_from_session(v1, "alice", 3).key == b"k" * 32


def test_write_read_and_wait(tmp_path):
    original = leak.Leak(2, SESSION, "alice", 2, bytes(range(32)))
    path = leak.write_leak(tmp_path, original)
    assert path.name == f"{SESSION}.json"
    assert leak.read_leak(tmp_path, SESSION) == original
    assert leak.wait_for_leak(tmp_path, SESSION, timeout=0.01) == original
    assert leak.wait_for_leak(tmp_path, "cd" * 16, timeout=0.05) is None
    (tmp_path / f"{'ef' * 16}.json").write_text("{broken")
    assert leak.read_leak(tmp_path, "ef" * 16) is None


def test_invalid_session_id_rejected(tmp_path):
    with pytest.raises(ValueError):
        leak.write_leak(tmp_path, leak.Leak(1, "../../etc/passwd", "alice", 1, b"k"))
    with pytest.raises(ValueError):
        leak.read_leak(tmp_path, "../x")


def test_describe_mentions_version():
    assert "v1 session key" in leak.Leak(1, SESSION, "alice", 2, b"").describe()
    assert "v2 sending chain key" in leak.Leak(2, SESSION, "alice", 2, b"").describe()
