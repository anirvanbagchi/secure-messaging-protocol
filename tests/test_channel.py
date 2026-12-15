import socket
import struct
import threading

import pytest

from smp import channel


def _pair() -> tuple[socket.socket, socket.socket]:
    server = channel.listen("127.0.0.1", 0)
    port = server.getsockname()[1]
    client = socket.create_connection(("127.0.0.1", port))
    conn, _ = server.accept()
    server.close()
    return client, conn


def test_roundtrip_and_empty_payload():
    a, b = _pair()
    try:
        channel.send_frame(a, b"hello")
        channel.send_frame(a, b"")
        assert channel.recv_frame(b) == b"hello"
        assert channel.recv_frame(b) == b""
    finally:
        a.close()
        b.close()


def test_large_frame_roundtrip():
    a, b = _pair()
    payload = bytes(range(256)) * 2000
    try:
        thread = threading.Thread(target=channel.send_frame, args=(a, payload))
        thread.start()
        assert channel.recv_frame(b) == payload
        thread.join()
    finally:
        a.close()
        b.close()


def test_send_too_large():
    a, b = _pair()
    try:
        with pytest.raises(channel.FramingError):
            channel.send_frame(a, b"x" * (channel.MAX_FRAME_SIZE + 1))
    finally:
        a.close()
        b.close()


def test_clean_eof_is_closed():
    a, b = _pair()
    a.close()
    try:
        with pytest.raises(channel.ChannelClosed):
            channel.recv_frame(b)
    finally:
        b.close()


def test_eof_mid_header():
    a, b = _pair()
    a.sendall(b"\x00\x00")
    a.close()
    try:
        with pytest.raises(channel.FramingError):
            channel.recv_frame(b)
    finally:
        b.close()


def test_eof_mid_payload():
    a, b = _pair()
    a.sendall(struct.pack(">I", 10) + b"abc")
    a.close()
    try:
        with pytest.raises(channel.FramingError):
            channel.recv_frame(b)
    finally:
        b.close()


def test_oversized_declared_length():
    a, b = _pair()
    a.sendall(struct.pack(">I", channel.MAX_FRAME_SIZE + 1))
    try:
        with pytest.raises(channel.FramingError):
            channel.recv_frame(b)
    finally:
        a.close()
        b.close()


def test_listen_accept_connect_channel():
    server = channel.listen("127.0.0.1", 0)
    port = server.getsockname()[1]
    received: list[bytes] = []

    def serve() -> None:
        with channel.accept(server) as conn:
            received.append(conn.recv())
            conn.send(b"pong")

    thread = threading.Thread(target=serve)
    thread.start()
    with channel.connect("127.0.0.1", port, timeout=5.0) as client:
        client.send(b"ping")
        assert client.recv() == b"pong"
    thread.join()
    server.close()
    assert received == [b"ping"]


def test_close_is_idempotent():
    a, b = _pair()
    b.close()
    conn = channel.Channel(a)
    conn.close()
    conn.close()


def test_connect_timeout():
    probe = channel.listen("127.0.0.1", 0)
    port = probe.getsockname()[1]
    probe.close()
    with pytest.raises(channel.ChannelError):
        channel.connect("127.0.0.1", port, timeout=0.5)
