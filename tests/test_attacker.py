import json
import threading

import pytest

pytest.importorskip("smp.protocol", exc_type=ImportError)

from smp import attacker, channel, protocol
from smp.attacker import AttackMode
from smp.cli import run_alice, run_bob_connection


def _data_frame(seq: int = 2, ciphertext: str = "9c01aabbccddeeff001122") -> bytes:
    message = {
        "type": "data",
        "version": 1,
        "session": "0" * 32,
        "sender": "alice",
        "seq": seq,
        "nonce": "1" * 32,
        "ciphertext": ciphertext,
    }
    message["hash"] = protocol.compute_hash(message)
    message["signature"] = "ab" * 8
    return protocol.canonical_bytes(message)


def test_describe_hello():
    payload = protocol.canonical_bytes(
        {"type": "hello", "sender": "alice", "dh_public": "1f3a" * 128}
    )
    text = attacker.describe_frame(payload)
    assert text.startswith("hello from alice dh_public=1f3a")
    assert "(512 hex)" in text


def test_describe_data():
    text = attacker.describe_frame(_data_frame())
    assert text == "data from alice seq=2 ciphertext=9c01aabb...(11 bytes)"


def test_describe_raw():
    assert attacker.describe_frame(b"\xff\xfe nope") == "raw 7 bytes"
    assert attacker.describe_frame(b"[1,2]") == "raw 5 bytes"


def test_tamper_flips_first_ciphertext_bit():
    original = _data_frame()
    changed = json.loads(attacker.tamper_frame(original))
    before = json.loads(original)
    assert changed["ciphertext"][:2] == "9d"
    assert changed["ciphertext"][2:] == before["ciphertext"][2:]
    assert changed["hash"] == before["hash"]
    assert changed["hash"] != protocol.compute_hash(changed)


def test_tamper_recompute_hash():
    changed = json.loads(attacker.tamper_frame(_data_frame(), recompute_hash=True))
    assert changed["hash"] == protocol.compute_hash(changed)


def test_tamper_leaves_other_payloads():
    hello = protocol.canonical_bytes({"type": "hello", "sender": "alice"})
    assert attacker.tamper_frame(hello) == hello
    assert attacker.tamper_frame(b"garbage") == b"garbage"
    assert attacker.tamper_frame(b"") == b""
    empty = _data_frame(ciphertext="")
    assert attacker.tamper_frame(empty) == empty


def _scenario(mode, alice_keys, bob_keys, messages, recompute_hash=False):
    alice_pub, alice_priv = alice_keys
    bob_pub, bob_priv = bob_keys
    bob_server = channel.listen("127.0.0.1", 0)
    proxy_server = channel.listen("127.0.0.1", 0)
    bob_port = bob_server.getsockname()[1]
    proxy_port = proxy_server.getsockname()[1]
    bob_log: list[str] = []
    attacker_log: list[str] = []
    results: list = []
    errors: list[BaseException] = []

    def bob() -> None:
        try:
            results.append(run_bob_connection(bob_server, bob_priv, alice_pub, log=bob_log.append))
        except BaseException as exc:
            errors.append(exc)

    def proxy() -> None:
        try:
            attacker.run_proxy(proxy_server, "127.0.0.1", bob_port, mode, recompute_hash, attacker_log.append)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=bob), threading.Thread(target=proxy)]
    for thread in threads:
        thread.start()
    run_alice("127.0.0.1", proxy_port, alice_priv, bob_pub, messages, log=lambda _: None)
    for thread in threads:
        thread.join(timeout=15)
        assert not thread.is_alive()
    bob_server.close()
    proxy_server.close()
    assert not errors
    return results[0], bob_log, attacker_log


def test_passive_delivers_and_logs(alice_keys, bob_keys):
    accepted, bob_log, attacker_log = _scenario(
        AttackMode.PASSIVE, alice_keys, bob_keys, [b"hello bob", b"second"]
    )
    assert [m.plaintext for m in accepted] == [b"hello bob", b"second"]
    assert any(line.startswith("[attacker:passive] client->server hello from alice") for line in attacker_log)
    assert any("server->client hello from bob" in line for line in attacker_log)
    assert not any("hello bob" in line for line in attacker_log)


def test_tamper_is_rejected_with_hash_mismatch(alice_keys, bob_keys):
    accepted, bob_log, attacker_log = _scenario(
        AttackMode.TAMPER, alice_keys, bob_keys, [b"hello bob", b"second"]
    )
    assert accepted == []
    rejected = [line for line in bob_log if "REJECTED HashMismatchError" in line]
    assert len(rejected) == 2
    assert any("modified ciphertext of seq=1" in line for line in attacker_log)


def test_tamper_with_recomputed_hash_fails_signature(alice_keys, bob_keys):
    accepted, bob_log, attacker_log = _scenario(
        AttackMode.TAMPER, alice_keys, bob_keys, [b"hello bob"], recompute_hash=True
    )
    assert accepted == []
    assert any("REJECTED BadSignatureError" in line for line in bob_log)
    assert any("and recomputed hash" in line for line in attacker_log)


def test_replay_is_rejected(alice_keys, bob_keys):
    accepted, bob_log, attacker_log = _scenario(
        AttackMode.REPLAY, alice_keys, bob_keys, [b"hello bob", b"second"]
    )
    assert [m.seq for m in accepted] == [1, 2]
    outcomes = [
        ("ACCEPTED" if "ACCEPTED" in line else "REJECTED ReplayError")
        for line in bob_log
        if "ACCEPTED" in line or "REJECTED ReplayError" in line
    ]
    assert outcomes == ["ACCEPTED", "REJECTED ReplayError", "ACCEPTED", "REJECTED ReplayError"]
    assert any("replaying seq=1" in line for line in attacker_log)
