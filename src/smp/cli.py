import argparse
import json
import os
import socket
import sys
from pathlib import Path
from typing import Callable

from smp import attacker, channel, leak, protocol, protocol_v2, rsa
from smp.protocol import ProtocolError, ReceivedMessage
from smp.rsa import RSAPrivateKey, RSAPublicKey


def key_paths(keys_dir: Path, name: str) -> tuple[Path, Path]:
    keys_dir = Path(keys_dir)
    return keys_dir / f"{name}.pub.json", keys_dir / f"{name}.priv.json"


def save_keypair(keys_dir: Path, name: str, public_key: RSAPublicKey, private_key: RSAPrivateKey) -> None:
    keys_dir = Path(keys_dir)
    keys_dir.mkdir(parents=True, exist_ok=True)
    pub_path, priv_path = key_paths(keys_dir, name)
    pub_path.write_text(json.dumps(public_key.to_dict(), indent=2) + "\n", encoding="utf-8")
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(private_key.to_dict(), indent=2) + "\n")
    os.chmod(priv_path, 0o600)


def load_public_key(keys_dir: Path, name: str) -> RSAPublicKey:
    pub_path, _ = key_paths(keys_dir, name)
    return RSAPublicKey.from_dict(json.loads(pub_path.read_text(encoding="utf-8")))


def load_private_key(keys_dir: Path, name: str) -> RSAPrivateKey:
    _, priv_path = key_paths(keys_dir, name)
    return RSAPrivateKey.from_dict(json.loads(priv_path.read_text(encoding="utf-8")))


def _text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _version(session: object) -> int:
    return protocol_v2.PROTOCOL_VERSION if isinstance(session, protocol_v2.SessionV2) else protocol.PROTOCOL_VERSION


def run_bob_connection(
    server_sock: socket.socket,
    my_private: RSAPrivateKey,
    peer_public: RSAPublicKey,
    my_id: str = "bob",
    peer_id: str = "alice",
    log: Callable[[str], None] = print,
) -> list[ReceivedMessage]:
    accepted: list[ReceivedMessage] = []
    with channel.accept(server_sock) as conn:
        try:
            first = conn.recv()
            version = protocol_v2.frame_version(first)
            module = protocol_v2 if version == protocol_v2.PROTOCOL_VERSION else protocol
            pending = [first]

            def recv() -> bytes:
                return pending.pop() if pending else conn.recv()

            session = module.handshake_responder(conn.send, recv, my_id, my_private, peer_id, peer_public)
        except (ProtocolError, channel.ChannelError) as exc:
            log(f"[{my_id}] HANDSHAKE FAILED {type(exc).__name__}: {exc}")
            return []
        log(f"[{my_id}] handshake complete with {peer_id} (v{_version(session)}, session {session.session_id})")
        while True:
            try:
                data = conn.recv()
            except channel.ChannelClosed:
                break
            except channel.ChannelError as exc:
                log(f"[{my_id}] CONNECTION ERROR {type(exc).__name__}: {exc}")
                break
            try:
                message = session.decrypt_message(data)
            except ProtocolError as exc:
                log(f"[{my_id}] REJECTED {type(exc).__name__}: {exc}")
                continue
            accepted.append(message)
            log(f"[{my_id}] ACCEPTED seq={message.seq} from {message.sender}: {_text(message.plaintext)}")
    return accepted


def run_alice(
    host: str,
    port: int,
    my_private: RSAPrivateKey,
    peer_public: RSAPublicKey,
    messages: list[bytes],
    my_id: str = "alice",
    peer_id: str = "bob",
    log: Callable[[str], None] = print,
    version: int = 1,
    leak_after: int | None = None,
    leak_dir: Path | None = None,
) -> None:
    module = protocol_v2 if version == protocol_v2.PROTOCOL_VERSION else protocol
    with channel.connect(host, port) as conn:
        session = module.handshake_initiator(conn.send, conn.recv, my_id, my_private, peer_id, peer_public)
        log(f"[{my_id}] handshake complete with {peer_id} (v{_version(session)}, session {session.session_id})")
        for plaintext in messages:
            conn.send(session.encrypt_message(plaintext))
            log(f"[{my_id}] sent seq={session.send_seq}: {_text(plaintext)}")
            if leak_after is not None and leak_dir is not None and session.send_seq == leak_after:
                leaked = leak.leak_from_session(session, my_id, leak_after)
                leak.write_leak(Path(leak_dir), leaked)
                log(f"[{my_id}] SIMULATED COMPROMISE: {leaked.describe()}")


def _flush_print(line: str) -> None:
    print(line, flush=True)


def _cmd_keygen(args: argparse.Namespace) -> int:
    _flush_print(f"[keygen] generating {args.bits}-bit RSA key pair for {args.name} (this can take a moment)")
    public_key, private_key = rsa.generate_keypair(args.bits)
    save_keypair(Path(args.keys_dir), args.name, public_key, private_key)
    pub_path, priv_path = key_paths(Path(args.keys_dir), args.name)
    _flush_print(f"[keygen] wrote {pub_path}")
    _flush_print(f"[keygen] wrote {priv_path} (keep private)")
    return 0


def _cmd_bob(args: argparse.Namespace) -> int:
    keys_dir = Path(args.keys_dir)
    my_private = load_private_key(keys_dir, args.name)
    peer_public = load_public_key(keys_dir, args.peer)
    server_sock = channel.listen(args.host, args.port)
    try:
        _flush_print(f"[{args.name}] listening on {args.host}:{server_sock.getsockname()[1]}")
        while True:
            run_bob_connection(server_sock, my_private, peer_public, args.name, args.peer, _flush_print)
            if args.once:
                break
            _flush_print(f"[{args.name}] connection closed, waiting for the next one")
    finally:
        server_sock.close()
    return 0


def _cmd_alice(args: argparse.Namespace) -> int:
    keys_dir = Path(args.keys_dir)
    my_private = load_private_key(keys_dir, args.name)
    peer_public = load_public_key(keys_dir, args.peer)
    messages = [text.encode("utf-8") for text in args.message]
    leak_dir = Path(args.leak_dir) if args.leak_dir else None
    run_alice(
        args.host, args.port, my_private, peer_public, messages, args.name, args.peer, _flush_print,
        version=args.protocol_version, leak_after=args.leak_after, leak_dir=leak_dir,
    )
    return 0


def _cmd_attacker(args: argparse.Namespace) -> int:
    mode = attacker.AttackMode(args.mode)
    target_host = args.target_host or args.host
    server_sock = channel.listen(args.host, args.listen_port)
    try:
        _flush_print(
            f"[attacker:{mode.value}] listening on {args.host}:{server_sock.getsockname()[1]}"
            f" -> {target_host}:{args.target_port}"
        )
        while True:
            leak_dir = Path(args.leak_dir) if args.leak_dir else None
            attacker.run_proxy(server_sock, target_host, args.target_port, mode, args.recompute_hash, _flush_print, leak_dir)
            if args.once:
                break
            _flush_print(f"[attacker:{mode.value}] connection finished, waiting for the next one")
    finally:
        server_sock.close()
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="smp", description="Secure messaging protocol demo")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="generate an RSA key pair")
    keygen.add_argument("--name", required=True)
    keygen.add_argument("--bits", type=int, default=2048)
    keygen.add_argument("--keys-dir", default="keys")
    keygen.set_defaults(func=_cmd_keygen)

    bob = sub.add_parser("bob", help="run the receiver")
    bob.add_argument("--host", default=channel.HOST)
    bob.add_argument("--port", type=int, default=channel.DEFAULT_BOB_PORT)
    bob.add_argument("--keys-dir", default="keys")
    bob.add_argument("--name", default="bob")
    bob.add_argument("--peer", default="alice")
    bob.add_argument("--once", action="store_true")
    bob.set_defaults(func=_cmd_bob)

    alice = sub.add_parser("alice", help="run the sender")
    alice.add_argument("--host", default=channel.HOST)
    alice.add_argument("--port", type=int, default=channel.DEFAULT_BOB_PORT)
    alice.add_argument("--keys-dir", default="keys")
    alice.add_argument("--name", default="alice")
    alice.add_argument("--peer", default="bob")
    alice.add_argument("-m", "--message", action="append", required=True, metavar="TEXT")
    alice.add_argument("--protocol-version", type=int, choices=[1, 2], default=1)
    alice.add_argument("--leak-after", type=int, default=None, metavar="N")
    alice.add_argument("--leak-dir", default=None)
    alice.set_defaults(func=_cmd_alice)

    atk = sub.add_parser("attacker", help="run a man-in-the-middle proxy")
    atk.add_argument("--mode", required=True, choices=[m.value for m in attacker.AttackMode])
    atk.add_argument("--host", default=channel.HOST)
    atk.add_argument("--listen-port", type=int, default=channel.DEFAULT_ATTACKER_PORT)
    atk.add_argument("--target-host", default=None)
    atk.add_argument("--target-port", type=int, default=channel.DEFAULT_BOB_PORT)
    atk.add_argument("--recompute-hash", action="store_true")
    atk.add_argument("--leak-dir", default=None)
    atk.add_argument("--once", action="store_true")
    atk.set_defaults(func=_cmd_attacker)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"error: missing file: {exc.filename or exc}", file=sys.stderr, flush=True)
        return 1
    except (ProtocolError, channel.ChannelError, ValueError, OSError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        return 1
