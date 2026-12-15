import hashlib
import hmac

HASH_BYTES: int = 32
_MESSAGE_KEY_LABEL = b"\x01"
_CHAIN_KEY_LABEL = b"\x02"


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt or b"\x00" * HASH_BYTES, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if not 0 < length <= 255 * HASH_BYTES:
        raise ValueError("invalid HKDF output length")
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac_sha256(prk, block + info + bytes([counter]))
        output += block
        counter += 1
    return output[:length]


def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def chain_step(chain_key: bytes) -> tuple[bytes, bytes]:
    if len(chain_key) != HASH_BYTES:
        raise ValueError("chain key must be 32 bytes")
    return hmac_sha256(chain_key, _MESSAGE_KEY_LABEL), hmac_sha256(chain_key, _CHAIN_KEY_LABEL)


def advance(chain_key: bytes, steps: int) -> bytes:
    if steps < 0:
        raise ValueError("cannot move a hash chain backwards")
    for _ in range(steps):
        chain_key = chain_step(chain_key)[1]
    return chain_key
