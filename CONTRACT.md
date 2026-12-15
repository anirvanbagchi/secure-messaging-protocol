# CONTRACT.md: secure-messaging-protocol

This file is the single source of truth for module interfaces. Code against these signatures exactly. If something here is ambiguous or wrong, message the orchestrator (`smp-project-1`) instead of guessing or editing another worker's file.

## 0. Ground rules (all workers)

- Python 3.11+. **Standard library only** in `src/`. `pytest` is the only test dependency.
- **No comments and no docstrings** in any code file.
- Full type hints on every public function and method.
- Package layout is `src/smp/`. Import as `from smp import rsa`, `from smp.protocol import Session`, etc. Never use relative path hacks or `sys.path` edits.
- Use `secrets` for all randomness. Never use `random`.
- Compare digests and signatures with `hmac.compare_digest`.
- **Do not edit files you do not own** (see section 1). If you need a change in someone else's file, message the orchestrator.
- **Do not run `git add`, `git commit`, or any other git write command.** The orchestrator handles git.
- Run tests with `python -m pytest` from the repo root. `pyproject.toml` already puts `src/` on the path.
- Shared fixtures in `tests/conftest.py` (session-scoped, 1024-bit): `alice_keys`, `bob_keys`, `mallory_keys`, each a `(RSAPublicKey, RSAPrivateKey)` tuple. Use 1024-bit keys in tests for speed. Only a single, clearly marked test should generate a 2048-bit key.
- All hex strings on the wire and in key files are **lowercase, without a `0x` prefix**.

## 1. File ownership

| Owner | Session | Files |
|---|---|---|
| Worker 1 | `smp-project-2` | `src/smp/rsa.py`, `src/smp/dh.py`, `tests/test_rsa.py`, `tests/test_dh.py` |
| Worker 2 | `smp-project-3` | `src/smp/protocol.py`, `tests/test_protocol.py` |
| Worker 3 | `smp-project-4` | `src/smp/channel.py`, `src/smp/attacker.py`, `src/smp/cli.py`, `tests/test_channel.py`, `tests/test_attacker.py`, `tests/test_cli.py` |
| Orchestrator | `smp-project-1` | `CONTRACT.md`, `README.md`, `pyproject.toml`, `requirements.txt`, `.gitignore`, `src/smp/__init__.py`, `src/smp/__main__.py`, `tests/conftest.py`, `tests/test_integration.py` |

Workers must not create, edit, or delete any file outside their own row. Dependencies run one way: `rsa`/`dh` ← `protocol` ← `channel`/`attacker`/`cli`. Worker 2 and Worker 3 may need to code against this contract before upstream modules exist.

---

## 2. `smp/rsa.py` (Worker 1)

### Data types

```python
@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int

    @property
    def size_bytes(self) -> int: ...
    def to_dict(self) -> dict[str, str]: ...
    @classmethod
    def from_dict(cls, data: dict[str, str]) -> "RSAPublicKey": ...


@dataclass(frozen=True)
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def size_bytes(self) -> int: ...
    def public_key(self) -> RSAPublicKey: ...
    def to_dict(self) -> dict[str, str]: ...
    @classmethod
    def from_dict(cls, data: dict[str, str]) -> "RSAPrivateKey": ...
```

- `size_bytes` is `(n.bit_length() + 7) // 8`, written `k` below.
- `RSAPublicKey.to_dict()` returns `{"kty": "RSA-PUB", "n": <hex>, "e": <hex>}`.
- `RSAPrivateKey.to_dict()` returns `{"kty": "RSA-PRIV", "n", "e", "d", "p", "q"}` with all values hex.
- `from_dict` raises `ValueError` if `kty` is wrong or a field is missing.

### Functions

```python
def is_probable_prime(n: int, rounds: int = 40) -> bool: ...
def generate_prime(bits: int) -> int: ...
def egcd(a: int, b: int) -> tuple[int, int, int]: ...
def modinv(a: int, m: int) -> int: ...
def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[RSAPublicKey, RSAPrivateKey]: ...
def encrypt(public_key: RSAPublicKey, message: bytes) -> bytes: ...
def decrypt(private_key: RSAPrivateKey, ciphertext: bytes) -> bytes: ...
def sign(private_key: RSAPrivateKey, message: bytes) -> bytes: ...
def verify(public_key: RSAPublicKey, message: bytes, signature: bytes) -> bool: ...
```

Behavior:

- `is_probable_prime`: Miller-Rabin with `rounds` random bases from `secrets`. Returns `False` for `n < 2`. Handles 2 and 3 and even numbers correctly. Trial division by small primes first is allowed.
- `generate_prime(bits)`: returns a probable prime with exactly `bits` bits. The top two bits and the low bit are set, so the product of two such primes has exactly `2*bits` bits. Raises `ValueError` if `bits < 16`.
- `egcd(a, b)` returns `(g, x, y)` with `a*x + b*y == g == gcd(a, b)`.
- `modinv(a, m)` returns `x` in `[0, m)` with `a*x % m == 1`, computed with `egcd`. Do not use `pow(a, -1, m)`. Raises `ValueError` if no inverse exists.
- `generate_keypair(bits, e)`: two distinct primes of `bits // 2` bits. `n.bit_length() == bits`. `gcd(e, (p-1)*(q-1)) == 1`; regenerate until true. `d = modinv(e, (p-1)*(q-1))`. Raises `ValueError` if `bits < 512` or `bits` is odd.
- `encrypt`: PKCS#1 v1.5 encryption padding (`EM = 0x00 || 0x02 || PS || 0x00 || M`, PS at least 8 random **nonzero** bytes, `len(EM) == k`). Returns exactly `k` bytes, big-endian. Raises `ValueError` if `len(message) > k - 11`.
- `decrypt`: inverse of `encrypt`. Raises `ValueError("decryption error")` on wrong length, out-of-range ciphertext, or bad padding.
- `sign`: EMSA-PKCS1-v1_5 with SHA-256 (`EM = 0x00 || 0x01 || 0xff... || 0x00 || DigestInfo || SHA256(message)`). The DigestInfo prefix is `bytes.fromhex("3031300d060960864801650304020105000420")`. Returns exactly `k` bytes.
- `verify`: returns `True` only if `len(signature) == k`, `int(signature) < n`, and the recovered EM equals the expected EM byte for byte (`hmac.compare_digest`). Returns `False` for any bad input instead of raising.

---

## 3. `smp/dh.py` (Worker 1)

```python
P: int
G: int = 2
PRIVATE_KEY_BITS: int = 256

def generate_private_key() -> int: ...
def public_from_private(private_key: int) -> int: ...
def generate_keypair() -> tuple[int, int]: ...
def validate_public_key(public_key: int) -> None: ...
def compute_shared_secret(private_key: int, peer_public_key: int) -> int: ...
def derive_session_key(shared_secret: int, salt: bytes = b"") -> bytes: ...
```

- `P` is the RFC 3526 2048-bit MODP Group 14 prime (verified against the RFC formula `2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 * pi) + 124476)`):

```
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
```

- `generate_private_key()`: uniform random integer in `[2, 2**PRIVATE_KEY_BITS)`, using `secrets`.
- `public_from_private(x)` returns `pow(G, x, P)`.
- `generate_keypair()` returns `(private_key, public_key)`, in that order.
- `validate_public_key(y)`: raises `ValueError` unless `2 <= y <= P - 2`.
- `compute_shared_secret(x, y_peer)`: calls `validate_public_key(y_peer)`, then returns `pow(y_peer, x, P)`.
- `derive_session_key(s, salt)` returns `hashlib.sha256(salt + s.to_bytes(256, "big")).digest()`, which is 32 bytes.

---

## 4. `smp/protocol.py` (Worker 2)

### Exceptions (all defined in `protocol.py`)

```python
class ProtocolError(Exception): ...
class MalformedMessageError(ProtocolError): ...
class UnknownSenderError(ProtocolError): ...
class HashMismatchError(ProtocolError): ...
class BadSignatureError(ProtocolError): ...
class ReplayError(ProtocolError): ...
class HandshakeError(ProtocolError): ...
```

| Exception | Raised when |
|---|---|
| `MalformedMessageError` | Invalid JSON or UTF-8, not an object, missing or extra keys, wrong field types, bad hex, wrong `type` or `version` |
| `UnknownSenderError` | `sender` is not the expected peer, or `recipient` (hello only) is not us |
| `HashMismatchError` | The recomputed SHA-256 does not equal the `hash` field |
| `BadSignatureError` | The RSA signature does not verify under the peer's public key (data or hello) |
| `ReplayError` | `seq` is not greater than the last accepted seq, the nonce was already seen, `session` is not this session's id, or a hello's `peer_nonce` does not match our nonce |
| `HandshakeError` | The DH public value is out of range, or the handshake transport fails |

Error messages must be short and human-readable, for example `"hash mismatch: message was modified in transit"` or `"replay detected: seq 1 already accepted"`. The CLI prints them verbatim.

### Constants and helpers

```python
PROTOCOL_VERSION: int = 1
NONCE_BYTES: int = 16

def canonical_bytes(fields: dict[str, Any]) -> bytes: ...
def compute_hash(message: dict[str, Any]) -> str: ...
def keystream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes: ...
```

- `canonical_bytes(fields)` returns `json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")`.
- `compute_hash(message)` returns `hashlib.sha256(canonical_bytes(signed_fields)).hexdigest()`, where `signed_fields` is `message` without the keys `"hash"` and `"signature"`. Worker 3's attacker uses it to recompute a valid hash after tampering.
- `keystream_xor(key, nonce, data)` XORs `data` with the keystream `SHA256(key || nonce || i.to_bytes(8, "big"))` for `i = 0, 1, 2, ...`, concatenated and truncated to `len(data)`. It is its own inverse.

### Data message wire format

The wire format is one UTF-8 JSON object per frame, serialized with `canonical_bytes`:

```json
{
  "type": "data",
  "version": 1,
  "session": "<32 hex chars>",
  "sender": "alice",
  "seq": 1,
  "nonce": "<32 hex chars, 16 random bytes>",
  "ciphertext": "<hex>",
  "hash": "<64 hex chars>",
  "signature": "<hex, k bytes>"
}
```

- `ciphertext = keystream_xor(session_key, nonce_bytes, plaintext)`.
- `hash = compute_hash(message)`. It is SHA-256 over the canonical bytes of every field except `hash` and `signature`.
- `signature = rsa.sign(sender_private_key, canonical_bytes(signed_fields)).hex()`, over the same signed fields.
- `seq` starts at 1 for the first message each side sends in a session and increases by 1 per message.

### Handshake hello wire format

```json
{
  "type": "hello",
  "version": 1,
  "sender": "alice",
  "recipient": "bob",
  "dh_public": "<hex>",
  "nonce": "<32 hex chars>",
  "peer_nonce": null,
  "signature": "<hex>"
}
```

- `signature = rsa.sign(sender_private_key, canonical_bytes(hello_without_signature)).hex()`. Each side signs its own DH public value, both nonces, and both identities.
- The initiator's hello has `"peer_nonce": null`. The responder's hello sets `peer_nonce` to the initiator's `nonce`, which binds the response to this handshake.

### Handshake flow

1. **Alice (initiator):** generates a DH keypair and a 16-byte nonce `Na`, then sends `hello(sender=alice, recipient=bob, dh_public=A, nonce=Na, peer_nonce=null)`.
2. **Bob (responder):** verifies Alice's hello, generates a DH keypair and nonce `Nb`, then sends `hello(sender=bob, recipient=alice, dh_public=B, nonce=Nb, peer_nonce=Na)`.
3. **Alice:** verifies Bob's hello and checks that `peer_nonce == Na`.
4. **Both sides:** `salt = bytes.fromhex(Na) + bytes.fromhex(Nb)`. Then `session_key = dh.derive_session_key(dh.compute_shared_secret(x, peer_public), salt)` and `session_id = hashlib.sha256(b"smp-session" + salt).hexdigest()[:32]`.

```python
@dataclass(frozen=True)
class Hello:
    sender: str
    recipient: str
    dh_public: int
    nonce: str
    peer_nonce: str | None

def create_hello(my_id: str, my_private: RSAPrivateKey, peer_id: str, dh_public: int, nonce: str, peer_nonce: str | None = None) -> bytes: ...

def verify_hello(data: bytes, my_id: str, peer_id: str, peer_public: RSAPublicKey, expected_peer_nonce: str | None = None) -> Hello: ...

def handshake_initiator(send: Callable[[bytes], None], recv: Callable[[], bytes], my_id: str, my_private: RSAPrivateKey, peer_id: str, peer_public: RSAPublicKey) -> "Session": ...

def handshake_responder(send: Callable[[bytes], None], recv: Callable[[], bytes], my_id: str, my_private: RSAPrivateKey, peer_id: str, peer_public: RSAPublicKey) -> "Session": ...
```

`verify_hello` runs its checks in this order:

1. Structure: `MalformedMessageError`.
2. `sender`/`recipient`: `UnknownSenderError`.
3. Signature: `BadSignatureError`.
4. `peer_nonce == expected_peer_nonce` (`None` means it must be null): `ReplayError`.
5. `dh.validate_public_key`: `HandshakeError`.

`handshake_*` let every `ProtocolError` from `verify_hello` propagate unchanged. They wrap any non-`ProtocolError` exception raised by `send`/`recv` in `HandshakeError`.

### Session

```python
@dataclass(frozen=True)
class ReceivedMessage:
    sender: str
    seq: int
    plaintext: bytes


class Session:
    def __init__(self, my_id: str, my_private: RSAPrivateKey, peer_id: str, peer_public: RSAPublicKey, session_key: bytes, session_id: str) -> None: ...
    my_id: str
    peer_id: str
    session_key: bytes
    session_id: str
    send_seq: int
    last_recv_seq: int

    def encrypt_message(self, plaintext: bytes) -> bytes: ...
    def decrypt_message(self, data: bytes) -> ReceivedMessage: ...
```

- `send_seq` and `last_recv_seq` start at 0. `encrypt_message` increments `send_seq` and then uses it as `seq`, so the first message has seq 1. It returns the wire bytes.
- `decrypt_message` checks in this exact order and raises on the first failure:
  1. Parse and structure: `MalformedMessageError`
  2. `sender == peer_id`: `UnknownSenderError`
  3. `hash` matches the recomputed hash: `HashMismatchError`
  4. Signature verifies under `peer_public`: `BadSignatureError`
  5. `session == session_id`: `ReplayError`
  6. `seq > last_recv_seq` and nonce not seen before: `ReplayError`
  7. Decrypt, set `last_recv_seq = seq`, record the nonce, and return `ReceivedMessage`.
- A rejected message must not change any session state.

---

## 5. `smp/channel.py` (Worker 3)

```python
HOST: str = "127.0.0.1"
DEFAULT_BOB_PORT: int = 9000
DEFAULT_ATTACKER_PORT: int = 9001
MAX_FRAME_SIZE: int = 1 << 20

class ChannelError(Exception): ...
class ChannelClosed(ChannelError): ...
class FramingError(ChannelError): ...

def send_frame(sock: socket.socket, payload: bytes) -> None: ...
def recv_frame(sock: socket.socket) -> bytes: ...

class Channel:
    def __init__(self, sock: socket.socket) -> None: ...
    sock: socket.socket
    def send(self, payload: bytes) -> None: ...
    def recv(self) -> bytes: ...
    def close(self) -> None: ...
    def __enter__(self) -> "Channel": ...
    def __exit__(self, *exc: object) -> None: ...

def listen(host: str = HOST, port: int = DEFAULT_BOB_PORT) -> socket.socket: ...
def accept(server_sock: socket.socket) -> Channel: ...
def connect(host: str = HOST, port: int = DEFAULT_BOB_PORT, timeout: float = 10.0) -> Channel: ...
```

- Each frame is a 4-byte big-endian unsigned length followed by the payload. Empty payloads are allowed.
- `send_frame` raises `FramingError` if `len(payload) > MAX_FRAME_SIZE`. It uses `sendall`.
- `recv_frame` raises `ChannelClosed` only on a clean EOF before any header byte. It raises `FramingError` on EOF mid-header, EOF mid-payload, or a declared length over `MAX_FRAME_SIZE`.
- Any `OSError` from the socket (for example a connection reset or a broken pipe) is raised as a plain `ChannelError`, never as `ChannelClosed`, so callers can tell a real failure from a normal end of stream.
- `listen` binds with `SO_REUSEADDR` and calls `listen()`. Port `0` must work, and callers read the real port from `getsockname()[1]`.
- `connect` retries the connection until `timeout` expires, then raises `ChannelError`. This lets the demo start processes in any order. After connecting, the socket is blocking with no timeout.
- `Channel.close()` is idempotent.

---

## 6. `smp/attacker.py` (Worker 3)

```python
class AttackMode(str, Enum):
    PASSIVE = "passive"
    TAMPER = "tamper"
    REPLAY = "replay"

def describe_frame(payload: bytes) -> str: ...
def tamper_frame(payload: bytes, recompute_hash: bool = False) -> bytes: ...
def run_proxy(server_sock: socket.socket, target_host: str, target_port: int, mode: AttackMode, recompute_hash: bool = False, log: Callable[[str], None] = print) -> None: ...
```

- `describe_frame` returns a one-line summary for logs, for example `hello from alice dh_public=1f3a...(512 hex)` or `data from alice seq=2 ciphertext=9c01...(11 bytes)`. Non-JSON payloads produce `raw <n> bytes`.
- `tamper_frame`: if the payload is a JSON `data` message, it XORs the first ciphertext byte with `0x01` (a 1-bit flip). With `recompute_hash=True` it also replaces `hash` with `protocol.compute_hash(...)`. It re-serializes with `protocol.canonical_bytes`. Any other payload (hello, non-JSON, empty ciphertext) is returned unchanged.
- `run_proxy` accepts **exactly one** client connection on `server_sock`, connects to `target_host:target_port`, and relays frames in both directions using one thread per direction. It returns once both directions finish. When one side hits `ChannelClosed`, it calls `shutdown(SHUT_WR)` on the other side so EOF propagates.
  - A `ChannelError` other than `ChannelClosed` on either side is logged as `[attacker:<mode>] <direction> connection error <ExceptionClassName>: <message>`.
  - Every relayed frame is logged as `[attacker:<mode>] <direction> <describe_frame>`, where direction is `client->server` or `server->client`.
  - `passive`: forwards everything unchanged.
  - `tamper`: forwards hellos unchanged and passes client->server data frames through `tamper_frame`. Logs `[attacker:tamper] modified ciphertext of seq=<n>` (adding ` and recomputed hash` when that applies).
  - `replay`: forwards everything unchanged. After forwarding each client->server data frame, it sends the identical bytes to the server again and logs `[attacker:replay] replaying seq=<n>`.

---

## 7. `smp/cli.py` (Worker 3)

```python
def key_paths(keys_dir: Path, name: str) -> tuple[Path, Path]: ...
def save_keypair(keys_dir: Path, name: str, public_key: RSAPublicKey, private_key: RSAPrivateKey) -> None: ...
def load_public_key(keys_dir: Path, name: str) -> RSAPublicKey: ...
def load_private_key(keys_dir: Path, name: str) -> RSAPrivateKey: ...
def run_bob_connection(server_sock: socket.socket, my_private: RSAPrivateKey, peer_public: RSAPublicKey, my_id: str = "bob", peer_id: str = "alice", log: Callable[[str], None] = print) -> list[ReceivedMessage]: ...
def run_alice(host: str, port: int, my_private: RSAPrivateKey, peer_public: RSAPublicKey, messages: list[bytes], my_id: str = "alice", peer_id: str = "bob", log: Callable[[str], None] = print) -> None: ...
def main(argv: list[str] | None = None) -> int: ...
```

- Key files: `key_paths` returns `(<keys_dir>/<name>.pub.json, <keys_dir>/<name>.priv.json)`. They hold `to_dict()` JSON. The private file is written with mode `0o600`. `save_keypair` creates `keys_dir` if needed.
- `run_bob_connection` accepts one connection and runs `handshake_responder`, then loops on `recv` until `ChannelClosed`. It returns the accepted messages. It logs exactly:
  - `[bob] handshake complete with <peer> (session <session_id>)`
  - `[bob] ACCEPTED seq=<n> from <peer>: <plaintext utf-8, errors="replace">`
  - `[bob] REJECTED <ExceptionClassName>: <message>` for a `ProtocolError`. It continues reading after a rejection.
  - `[bob] CONNECTION ERROR <ExceptionClassName>: <message>` for a `ChannelError` other than `ChannelClosed`. It then stops reading from that connection.
  - `[bob] HANDSHAKE FAILED <ExceptionClassName>: <message>`. It then closes the connection and returns `[]`.
- `run_alice` connects, runs `handshake_initiator`, then sends each message with `encrypt_message`. It logs `[alice] handshake complete with <peer> (session <id>)` and `[alice] sent seq=<n>: <text>`, then closes.

### Commands (`python -m smp <cmd>` or `smp <cmd>`)

```
smp keygen   --name NAME [--bits 2048] [--keys-dir keys]
smp bob      [--host 127.0.0.1] [--port 9000] [--keys-dir keys] [--name bob] [--peer alice] [--once]
smp alice    [--host 127.0.0.1] [--port 9000] [--keys-dir keys] [--name alice] [--peer bob] -m TEXT [-m TEXT ...]
smp attacker --mode {passive,tamper,replay} [--host 127.0.0.1] [--listen-port 9001] [--target-host HOST] [--target-port 9000] [--recompute-hash] [--once]
```

- `--host` is the address the attacker listens on. `--target-host` is where it forwards to, and defaults to `--host`.
- `bob` and `attacker` serve connections in a loop, or exactly one with `--once`. Each prints `[bob] listening on <host>:<port>` or `[attacker:<mode>] listening on <host>:<port> -> <host>:<target>` before accepting.
- `main` returns 0 on success, 1 on a handled error (missing key file, `ChannelError`, `ProtocolError`), and 2 on usage errors (argparse default). It must flush output so lines show up promptly when piped (`print(..., flush=True)`).

---

## 8. Demo scenarios the orchestrator will run in Phase 2

```
smp keygen --name alice && smp keygen --name bob
smp bob --once                                         # terminal 1
smp attacker --mode passive --once                     # terminal 2
smp alice --port 9001 -m "hello bob" -m "second"       # terminal 3
```

Expected results:

- **Normal** (alice goes straight to port 9000): Bob prints `ACCEPTED` for seq 1 and seq 2.
- **Passive**: Bob accepts both messages. The attacker log shows only ciphertext.
- **Tamper**: Bob prints `REJECTED HashMismatchError: ...` for every data message. With `--recompute-hash` he prints `REJECTED BadSignatureError: ...` instead.
- **Replay**: Bob prints `ACCEPTED seq=1`, then `REJECTED ReplayError: ...`, then `ACCEPTED seq=2`, then `REJECTED ReplayError: ...`.

---

## 9. Changes made during integration

- Section 5: socket errors now raise `ChannelError` instead of `ChannelClosed`. Before this change, a connection reset looked identical to a normal close.
- Section 6: the attacker proxy logs connection errors instead of dropping them silently.
- Section 7: Bob logs socket failures as `CONNECTION ERROR`, not `REJECTED`. `smp attacker` gained `--target-host` so it can forward to another container.
- Tests: `tests/test_attacker.py` and `tests/test_cli.py` no longer use `pytest.importorskip`. A broken import now fails the run instead of skipping it.

## 10. Additions after integration (orchestrator-owned)

These modules were added after the original three-worker build. They depend on sections 2 to 7 but don't change those interfaces:

- `chacha20poly1305.py`: RFC 8439 ChaCha20, Poly1305 and AEAD. `encrypt(key, nonce, plaintext, aad) -> (ciphertext, tag)`, and `decrypt(...)` raises `AuthenticationError`.
- `kdf.py`: HKDF-SHA256 (RFC 5869) and `chain_step(chain_key) -> (message_key, next_chain_key)`.
- `protocol_v2.py`: the same hello shape with `"version": 2`, plus `SessionV2` and `TagMismatchError` (a `ProtocolError`). It has the same `handshake_initiator` / `handshake_responder` signatures as section 4.
- `leak.py`, `scenarios.py`, `report.py`, `demo.py`, `timing.py`, `logtee.py` and `viewer.py`: the demo runner, the reporting and the web viewer.
- Section 6: `AttackMode.RECORD`, `run_proxy(..., leak_dir=None)`, and v2-aware `tamper_frame`.
- Section 7: `run_alice(..., version=1, leak_after=None, leak_dir=None)`. `run_bob_connection` detects v1 or v2 from the first frame, and its handshake log line now reads `(v<N>, session <id>)`.
