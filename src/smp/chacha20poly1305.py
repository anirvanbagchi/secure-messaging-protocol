import hmac
import struct

KEY_BYTES: int = 32
NONCE_BYTES: int = 12
TAG_BYTES: int = 16

_MASK32 = 0xFFFFFFFF
_CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
_P1305 = (1 << 130) - 5
_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


class AuthenticationError(ValueError):
    pass


def _rotl(value: int, shift: int) -> int:
    return ((value << shift) & _MASK32) | (value >> (32 - shift))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl(state[b] ^ state[c], 7)


def _check(key: bytes, nonce: bytes) -> None:
    if len(key) != KEY_BYTES:
        raise ValueError(f"key must be {KEY_BYTES} bytes")
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"nonce must be {NONCE_BYTES} bytes")


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    _check(key, nonce)
    if not 0 <= counter <= _MASK32:
        raise ValueError("counter out of range")
    initial = [*_CONSTANTS, *struct.unpack("<8L", key), counter, *struct.unpack("<3L", nonce)]
    state = list(initial)
    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<16L", *((s + i) & _MASK32 for s, i in zip(state, initial)))


def chacha20_encrypt(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    _check(key, nonce)
    blocks = (len(data) + 63) // 64
    if counter + blocks - 1 > _MASK32 and blocks:
        raise ValueError("message too long for this counter")
    out = bytearray(len(data))
    for index in range(blocks):
        stream = chacha20_block(key, counter + index, nonce)
        start = index * 64
        chunk = data[start : start + 64]
        out[start : start + len(chunk)] = bytes(x ^ y for x, y in zip(chunk, stream))
    return bytes(out)


def poly1305_mac(message: bytes, key: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("poly1305 key must be 32 bytes")
    r = int.from_bytes(key[:16], "little") & _CLAMP
    s = int.from_bytes(key[16:], "little")
    accumulator = 0
    for start in range(0, len(message), 16):
        block = message[start : start + 16] + b"\x01"
        accumulator = ((accumulator + int.from_bytes(block, "little")) * r) % _P1305
    return ((accumulator + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def poly1305_key_gen(key: bytes, nonce: bytes) -> bytes:
    return chacha20_block(key, 0, nonce)[:32]


def _pad16(data: bytes) -> bytes:
    return b"\x00" * (-len(data) % 16)


def _mac_data(aad: bytes, ciphertext: bytes) -> bytes:
    return aad + _pad16(aad) + ciphertext + _pad16(ciphertext) + struct.pack("<QQ", len(aad), len(ciphertext))


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    _check(key, nonce)
    otk = poly1305_key_gen(key, nonce)
    ciphertext = chacha20_encrypt(key, 1, nonce, plaintext)
    return ciphertext, poly1305_mac(_mac_data(aad, ciphertext), otk)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    _check(key, nonce)
    otk = poly1305_key_gen(key, nonce)
    expected = poly1305_mac(_mac_data(aad, ciphertext), otk)
    if len(tag) != TAG_BYTES or not hmac.compare_digest(expected, tag):
        raise AuthenticationError("authentication tag mismatch")
    return chacha20_encrypt(key, 1, nonce, ciphertext)
