from __future__ import annotations

import hashlib
import hmac
import math
import secrets
from dataclasses import dataclass

DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")

_SMALL_PRIMES = [
    p
    for p in range(3, 2000, 2)
    if all(p % d for d in range(3, int(p**0.5) + 1, 2))
]


def _hex(value: int) -> str:
    return format(value, "x")


def _parse_fields(data: dict[str, str], kty: str, fields: tuple[str, ...]) -> list[int]:
    if not isinstance(data, dict) or data.get("kty") != kty:
        raise ValueError(f"expected kty {kty}")
    values = []
    for name in fields:
        if name not in data:
            raise ValueError(f"missing field {name}")
        raw = data[name]
        if not isinstance(raw, str):
            raise ValueError(f"field {name} must be a hex string")
        try:
            values.append(int(raw, 16))
        except ValueError as exc:
            raise ValueError(f"field {name} is not valid hex") from exc
    return values


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def to_dict(self) -> dict[str, str]:
        return {"kty": "RSA-PUB", "n": _hex(self.n), "e": _hex(self.e)}

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> RSAPublicKey:
        n, e = _parse_fields(data, "RSA-PUB", ("n", "e"))
        return cls(n=n, e=e)


@dataclass(frozen=True)
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e)

    def to_dict(self) -> dict[str, str]:
        return {
            "kty": "RSA-PRIV",
            "n": _hex(self.n),
            "e": _hex(self.e),
            "d": _hex(self.d),
            "p": _hex(self.p),
            "q": _hex(self.q),
        }

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> RSAPrivateKey:
        n, e, d, p, q = _parse_fields(data, "RSA-PRIV", ("n", "e", "d", "p", "q"))
        return cls(n=n, e=e, d=d, p=p, q=q)


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    if bits < 16:
        raise ValueError("bits must be at least 16")
    while True:
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def egcd(a: int, b: int) -> tuple[int, int, int]:
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y
    if old_r < 0:
        old_r, old_x, old_y = -old_r, -old_x, -old_y
    return old_r, old_x, old_y


def modinv(a: int, m: int) -> int:
    if m <= 0:
        raise ValueError("modulus must be positive")
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("no modular inverse")
    return x % m


def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[RSAPublicKey, RSAPrivateKey]:
    if bits < 512 or bits % 2 != 0:
        raise ValueError("bits must be an even number of at least 512")
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = modinv(e, phi)
        private_key = RSAPrivateKey(n=n, e=e, d=d, p=p, q=q)
        return private_key.public_key(), private_key


def _nonzero_random_bytes(length: int) -> bytes:
    out = bytearray()
    while len(out) < length:
        out.extend(b for b in secrets.token_bytes(length - len(out)) if b != 0)
    return bytes(out)


def encrypt(public_key: RSAPublicKey, message: bytes) -> bytes:
    k = public_key.size_bytes
    if len(message) > k - 11:
        raise ValueError("message too long")
    ps = _nonzero_random_bytes(k - len(message) - 3)
    em = b"\x00\x02" + ps + b"\x00" + message
    c = pow(int.from_bytes(em, "big"), public_key.e, public_key.n)
    return c.to_bytes(k, "big")


def decrypt(private_key: RSAPrivateKey, ciphertext: bytes) -> bytes:
    k = private_key.size_bytes
    if len(ciphertext) != k or k < 11:
        raise ValueError("decryption error")
    c = int.from_bytes(ciphertext, "big")
    if c >= private_key.n:
        raise ValueError("decryption error")
    em = pow(c, private_key.d, private_key.n).to_bytes(k, "big")
    if em[0] != 0 or em[1] != 2:
        raise ValueError("decryption error")
    separator = em.find(b"\x00", 2)
    if separator < 10:
        raise ValueError("decryption error")
    return em[separator + 1 :]


def _emsa_pkcs1_v15(message: bytes, k: int) -> bytes:
    t = DIGEST_INFO_SHA256 + hashlib.sha256(message).digest()
    if k < len(t) + 11:
        raise ValueError("key too small for signature")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def sign(private_key: RSAPrivateKey, message: bytes) -> bytes:
    k = private_key.size_bytes
    em = _emsa_pkcs1_v15(message, k)
    s = pow(int.from_bytes(em, "big"), private_key.d, private_key.n)
    return s.to_bytes(k, "big")


def verify(public_key: RSAPublicKey, message: bytes, signature: bytes) -> bool:
    try:
        k = public_key.size_bytes
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != k:
            return False
        s = int.from_bytes(signature, "big")
        if s >= public_key.n:
            return False
        recovered = pow(s, public_key.e, public_key.n).to_bytes(k, "big")
        expected = _emsa_pkcs1_v15(message, k)
        return hmac.compare_digest(recovered, expected)
    except Exception:
        return False
