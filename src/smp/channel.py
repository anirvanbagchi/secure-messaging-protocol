import socket
import struct
import time

HOST: str = "127.0.0.1"
DEFAULT_BOB_PORT: int = 9000
DEFAULT_ATTACKER_PORT: int = 9001
MAX_FRAME_SIZE: int = 1 << 20

_HEADER = struct.Struct(">I")


class ChannelError(Exception):
    pass


class ChannelClosed(ChannelError):
    pass


class FramingError(ChannelError):
    pass


def send_frame(sock: socket.socket, payload: bytes) -> None:
    if len(payload) > MAX_FRAME_SIZE:
        raise FramingError(f"frame too large: {len(payload)} bytes (max {MAX_FRAME_SIZE})")
    try:
        sock.sendall(_HEADER.pack(len(payload)) + payload)
    except OSError as exc:
        raise ChannelError(f"connection error while sending: {exc}") from exc


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        try:
            chunk = sock.recv(min(remaining, 65536))
        except OSError as exc:
            raise ChannelError(f"connection error while receiving: {exc}") from exc
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(sock: socket.socket) -> bytes:
    header = _recv_exact(sock, _HEADER.size)
    if len(header) == 0:
        raise ChannelClosed("connection closed by peer")
    if len(header) < _HEADER.size:
        raise FramingError("connection closed in the middle of a frame header")
    (length,) = _HEADER.unpack(header)
    if length > MAX_FRAME_SIZE:
        raise FramingError(f"declared frame length {length} exceeds max {MAX_FRAME_SIZE}")
    payload = _recv_exact(sock, length)
    if len(payload) < length:
        raise FramingError("connection closed in the middle of a frame payload")
    return payload


class Channel:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._closed = False

    def send(self, payload: bytes) -> None:
        send_frame(self.sock, payload)

    def recv(self) -> bytes:
        return recv_frame(self.sock)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> "Channel":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def listen(host: str = HOST, port: int = DEFAULT_BOB_PORT) -> socket.socket:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen()
    except OSError as exc:
        server.close()
        raise ChannelError(f"cannot listen on {host}:{port}: {exc}") from exc
    return server


def accept(server_sock: socket.socket) -> Channel:
    try:
        conn, _ = server_sock.accept()
    except OSError as exc:
        raise ChannelError(f"accept failed: {exc}") from exc
    conn.setblocking(True)
    conn.settimeout(None)
    return Channel(conn)


def connect(host: str = HOST, port: int = DEFAULT_BOB_PORT, timeout: float = 10.0) -> Channel:
    deadline = time.monotonic() + timeout
    last_error: OSError | None = None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            sock = socket.create_connection((host, port), timeout=min(remaining, 2.0))
        except OSError as exc:
            last_error = exc
            time.sleep(0.1)
            continue
        sock.settimeout(None)
        return Channel(sock)
    raise ChannelError(f"could not connect to {host}:{port} within {timeout}s: {last_error}")
