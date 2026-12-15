import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from smp import channel, cli, protocol
from smp.attacker import AttackMode, run_proxy
from smp.protocol import BadSignatureError, ReplayError, handshake_initiator, handshake_responder

ROOT = Path(__file__).resolve().parent.parent
MESSAGES = [b"hello bob", b"transfer 10 coins to carol"]


class Recorder:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.lock = threading.Lock()

    def __call__(self, line: str) -> None:
        with self.lock:
            self.lines.append(line)

    def matching(self, needle: str) -> list[str]:
        with self.lock:
            return [line for line in self.lines if needle in line]


def _run_exchange(alice_keys, bob_keys, mode: AttackMode | None, recompute_hash: bool = False):
    alice_pub, alice_priv = alice_keys
    bob_pub, bob_priv = bob_keys
    bob_log, attacker_log, alice_log = Recorder(), Recorder(), Recorder()
    bob_sock = channel.listen(channel.HOST, 0)
    bob_port = bob_sock.getsockname()[1]
    result: dict[str, object] = {}

    def bob() -> None:
        result["accepted"] = cli.run_bob_connection(bob_sock, bob_priv, alice_pub, log=bob_log)

    threads = [threading.Thread(target=bob, daemon=True)]
    target_port = bob_port
    attacker_sock = None
    if mode is not None:
        attacker_sock = channel.listen(channel.HOST, 0)
        target_port = attacker_sock.getsockname()[1]
        threads.append(
            threading.Thread(
                target=run_proxy,
                args=(attacker_sock, channel.HOST, bob_port, mode, recompute_hash, attacker_log),
                daemon=True,
            )
        )
    for thread in threads:
        thread.start()
    try:
        cli.run_alice(channel.HOST, target_port, alice_priv, bob_pub, MESSAGES, log=alice_log)
        for thread in threads:
            thread.join(timeout=20)
            assert not thread.is_alive()
    finally:
        bob_sock.close()
        if attacker_sock is not None:
            attacker_sock.close()
    return result["accepted"], bob_log, attacker_log, alice_log


def test_normal_exchange_delivers_all_messages(alice_keys, bob_keys):
    accepted, bob_log, _, alice_log = _run_exchange(alice_keys, bob_keys, None)
    assert [m.plaintext for m in accepted] == MESSAGES
    assert [m.seq for m in accepted] == [1, 2]
    assert len(bob_log.matching("handshake complete with alice")) == 1
    assert len(bob_log.matching("ACCEPTED")) == 2
    assert bob_log.matching("REJECTED") == []
    assert len(alice_log.matching("sent seq=")) == 2


def test_passive_attacker_sees_only_ciphertext(alice_keys, bob_keys):
    accepted, bob_log, attacker_log, _ = _run_exchange(alice_keys, bob_keys, AttackMode.PASSIVE)
    assert [m.plaintext for m in accepted] == MESSAGES
    assert bob_log.matching("REJECTED") == []
    assert len(attacker_log.matching("client->server data from alice")) == 2
    assert len(attacker_log.matching("hello from")) == 2
    joined = "\n".join(attacker_log.lines)
    for plaintext in MESSAGES:
        assert plaintext.decode() not in joined


def test_tamper_is_rejected_by_hash_check(alice_keys, bob_keys):
    accepted, bob_log, attacker_log, _ = _run_exchange(alice_keys, bob_keys, AttackMode.TAMPER)
    assert accepted == []
    rejected = bob_log.matching("REJECTED")
    assert len(rejected) == 2
    assert all("HashMismatchError" in line for line in rejected)
    assert len(attacker_log.matching("modified ciphertext")) == 2


def test_tamper_with_recomputed_hash_is_rejected_by_signature(alice_keys, bob_keys):
    accepted, bob_log, attacker_log, _ = _run_exchange(alice_keys, bob_keys, AttackMode.TAMPER, recompute_hash=True)
    assert accepted == []
    rejected = bob_log.matching("REJECTED")
    assert len(rejected) == 2
    assert all("BadSignatureError" in line for line in rejected)
    assert len(attacker_log.matching("and recomputed hash")) == 2


def test_replay_is_rejected_and_originals_still_delivered(alice_keys, bob_keys):
    accepted, bob_log, attacker_log, _ = _run_exchange(alice_keys, bob_keys, AttackMode.REPLAY)
    assert [m.plaintext for m in accepted] == MESSAGES
    outcome = [line.split()[1] for line in bob_log.lines if "ACCEPTED" in line or "REJECTED" in line]
    assert outcome == ["ACCEPTED", "REJECTED", "ACCEPTED", "REJECTED"]
    assert all("ReplayError" in line for line in bob_log.matching("REJECTED"))
    assert len(attacker_log.matching("replaying seq=")) == 2


def _session_pair(alice_keys, bob_keys):
    alice_pub, alice_priv = alice_keys
    bob_pub, bob_priv = bob_keys
    a, b = socket.socketpair()
    ca, cb = channel.Channel(a), channel.Channel(b)
    box: dict[str, protocol.Session] = {}

    def responder() -> None:
        box["bob"] = handshake_responder(cb.send, cb.recv, "bob", bob_priv, "alice", alice_pub)

    thread = threading.Thread(target=responder)
    thread.start()
    alice = handshake_initiator(ca.send, ca.recv, "alice", alice_priv, "bob", bob_pub)
    thread.join(timeout=20)
    ca.close()
    cb.close()
    return alice, box["bob"]


def test_message_from_previous_session_is_rejected(alice_keys, bob_keys):
    old_alice, old_bob = _session_pair(alice_keys, bob_keys)
    captured = old_alice.encrypt_message(b"pay carol")
    assert old_bob.decrypt_message(captured).plaintext == b"pay carol"
    _, new_bob = _session_pair(alice_keys, bob_keys)
    assert new_bob.session_id != old_bob.session_id
    with pytest.raises(ReplayError):
        new_bob.decrypt_message(captured)
    assert new_bob.last_recv_seq == 0


def test_impostor_cannot_complete_handshake(alice_keys, bob_keys, mallory_keys):
    alice_pub, _ = alice_keys
    bob_pub, bob_priv = bob_keys
    _, mallory_priv = mallory_keys
    a, b = socket.socketpair()
    ca, cb = channel.Channel(a), channel.Channel(b)
    errors: list[Exception] = []

    def responder() -> None:
        try:
            handshake_responder(cb.send, cb.recv, "bob", bob_priv, "alice", alice_pub)
        except Exception as exc:
            errors.append(exc)
        finally:
            cb.close()

    thread = threading.Thread(target=responder)
    thread.start()
    with pytest.raises(protocol.HandshakeError):
        handshake_initiator(ca.send, ca.recv, "alice", mallory_priv, "bob", bob_pub)
    thread.join(timeout=20)
    ca.close()
    assert len(errors) == 1 and isinstance(errors[0], BadSignatureError)


def test_connection_reset_is_an_error_not_a_clean_close():
    server = channel.listen(channel.HOST, 0)
    port = server.getsockname()[1]
    client = socket.create_connection((channel.HOST, port))
    conn = channel.accept(server)
    try:
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()
        time.sleep(0.1)
        with pytest.raises(channel.ChannelError) as info:
            conn.recv()
        assert not isinstance(info.value, channel.ChannelClosed)
    finally:
        conn.close()
        server.close()


def test_bob_reports_connection_error_distinctly(alice_keys, bob_keys):
    alice_pub, alice_priv = alice_keys
    bob_pub, bob_priv = bob_keys
    log = Recorder()
    server = channel.listen(channel.HOST, 0)
    port = server.getsockname()[1]
    thread = threading.Thread(
        target=cli.run_bob_connection, args=(server, bob_priv, alice_pub), kwargs={"log": log}, daemon=True
    )
    thread.start()
    try:
        conn = channel.connect(channel.HOST, port)
        session = handshake_initiator(conn.send, conn.recv, "alice", alice_priv, "bob", bob_pub)
        conn.send(session.encrypt_message(b"first"))
        time.sleep(0.2)
        conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        conn.close()
        thread.join(timeout=20)
        assert not thread.is_alive()
    finally:
        server.close()
    assert len(log.matching("ACCEPTED seq=1")) == 1
    assert len(log.matching("CONNECTION ERROR ChannelError")) == 1
    assert log.matching("REJECTED") == []


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind((channel.HOST, 0))
        return sock.getsockname()[1]


def _smp(*args: str, cwd: Path) -> subprocess.Popen:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONUNBUFFERED="1")
    return subprocess.Popen(
        [sys.executable, "-m", "smp", *args],
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


@pytest.mark.parametrize(
    ("mode", "extra", "expected"),
    [
        ("passive", [], ["ACCEPTED", "ACCEPTED"]),
        ("tamper", [], ["REJECTED HashMismatchError", "REJECTED HashMismatchError"]),
        ("tamper", ["--recompute-hash"], ["REJECTED BadSignatureError", "REJECTED BadSignatureError"]),
        ("replay", [], ["ACCEPTED", "REJECTED ReplayError", "ACCEPTED", "REJECTED ReplayError"]),
    ],
)
def test_cli_processes_end_to_end(tmp_path, mode, extra, expected):
    for name in ("alice", "bob"):
        keygen = _smp("keygen", "--name", name, "--bits", "1024", "--keys-dir", "keys", cwd=tmp_path)
        assert keygen.wait(timeout=60) == 0
    bob_port, attacker_port = _free_port(), _free_port()
    bob = _smp("bob", "--port", str(bob_port), "--once", cwd=tmp_path)
    attacker = _smp(
        "attacker", "--mode", mode, *extra,
        "--listen-port", str(attacker_port),
        "--target-host", channel.HOST,
        "--target-port", str(bob_port),
        "--once",
        cwd=tmp_path,
    )
    alice = _smp("alice", "--port", str(attacker_port), "-m", "plaintext-one", "-m", "plaintext-two", cwd=tmp_path)
    try:
        alice_out, _ = alice.communicate(timeout=60)
        attacker_out, _ = attacker.communicate(timeout=60)
        bob_out, _ = bob.communicate(timeout=60)
    finally:
        for proc in (alice, attacker, bob):
            if proc.poll() is None:
                proc.kill()
    assert alice.returncode == 0, alice_out
    assert attacker.returncode == 0, attacker_out
    assert bob.returncode == 0, bob_out
    outcome = [
        line.split("[bob] ", 1)[1]
        for line in bob_out.splitlines()
        if "ACCEPTED" in line or "REJECTED" in line
    ]
    assert len(outcome) == len(expected), bob_out
    for line, prefix in zip(outcome, expected):
        assert line.startswith(prefix), bob_out
    assert "plaintext-" not in attacker_out


def test_cli_missing_keys_is_a_clean_error(tmp_path):
    proc = _smp("alice", "--keys-dir", "nope", "-m", "hi", cwd=tmp_path)
    out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 1
    assert out.startswith("error: missing file")
