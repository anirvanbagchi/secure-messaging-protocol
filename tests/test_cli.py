import os
import stat
import threading

import pytest

pytest.importorskip("smp.protocol", exc_type=ImportError)

from smp import channel, cli


def test_key_paths(tmp_path):
    pub, priv = cli.key_paths(tmp_path, "alice")
    assert pub == tmp_path / "alice.pub.json"
    assert priv == tmp_path / "alice.priv.json"


def test_save_and_load_keys(tmp_path, alice_keys):
    public_key, private_key = alice_keys
    keys_dir = tmp_path / "nested" / "keys"
    cli.save_keypair(keys_dir, "alice", public_key, private_key)
    assert cli.load_public_key(keys_dir, "alice") == public_key
    assert cli.load_private_key(keys_dir, "alice") == private_key
    _, priv_path = cli.key_paths(keys_dir, "alice")
    assert stat.S_IMODE(os.stat(priv_path).st_mode) == 0o600


def test_end_to_end_delivery(alice_keys, bob_keys):
    alice_pub, alice_priv = alice_keys
    bob_pub, bob_priv = bob_keys
    server = channel.listen("127.0.0.1", 0)
    port = server.getsockname()[1]
    results: list = []
    bob_log: list[str] = []
    alice_log: list[str] = []

    thread = threading.Thread(
        target=lambda: results.append(cli.run_bob_connection(server, bob_priv, alice_pub, log=bob_log.append))
    )
    thread.start()
    cli.run_alice("127.0.0.1", port, alice_priv, bob_pub, [b"hello bob", b"second"], log=alice_log.append)
    thread.join(timeout=15)
    server.close()

    assert [(m.seq, m.plaintext) for m in results[0]] == [(1, b"hello bob"), (2, b"second")]
    assert any("[bob] ACCEPTED seq=1 from alice: hello bob" in line for line in bob_log)
    assert any("[bob] ACCEPTED seq=2 from alice: second" in line for line in bob_log)
    assert any(line.startswith("[bob] handshake complete with alice") for line in bob_log)
    assert any(line.startswith("[alice] sent seq=2: second") for line in alice_log)


def test_handshake_failure_with_wrong_key(alice_keys, bob_keys, mallory_keys):
    alice_pub, alice_priv = alice_keys
    bob_pub, bob_priv = bob_keys
    mallory_pub, _ = mallory_keys
    server = channel.listen("127.0.0.1", 0)
    port = server.getsockname()[1]
    results: list = []
    bob_log: list[str] = []

    thread = threading.Thread(
        target=lambda: results.append(cli.run_bob_connection(server, bob_priv, mallory_pub, log=bob_log.append))
    )
    thread.start()
    try:
        cli.run_alice("127.0.0.1", port, alice_priv, bob_pub, [b"hi"], log=lambda _: None)
    except Exception:
        pass
    thread.join(timeout=15)
    server.close()
    assert results == [[]]
    assert any("HANDSHAKE FAILED BadSignatureError" in line for line in bob_log)


def test_main_missing_keys(tmp_path, capsys):
    code = cli.main(["alice", "--keys-dir", str(tmp_path), "-m", "hi"])
    assert code == 1


def test_main_usage_error():
    with pytest.raises(SystemExit) as info:
        cli.main(["attacker"])
    assert info.value.code == 2
