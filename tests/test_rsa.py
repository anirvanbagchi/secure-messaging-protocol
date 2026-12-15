import hashlib
import math

import pytest

from smp import rsa
from smp.rsa import RSAPrivateKey, RSAPublicKey


def test_is_probable_prime_small_values():
    assert not rsa.is_probable_prime(-7)
    assert not rsa.is_probable_prime(0)
    assert not rsa.is_probable_prime(1)
    assert rsa.is_probable_prime(2)
    assert rsa.is_probable_prime(3)
    assert not rsa.is_probable_prime(4)
    assert not rsa.is_probable_prime(100)
    assert rsa.is_probable_prime(97)
    assert rsa.is_probable_prime(7919)


def test_is_probable_prime_rejects_carmichael_numbers():
    for n in (561, 1105, 1729, 2465, 2821, 6601, 8911, 41041, 825265, 321197185):
        assert not rsa.is_probable_prime(n)


def test_is_probable_prime_large_known_values():
    mersenne = 2**127 - 1
    assert rsa.is_probable_prime(mersenne)
    assert not rsa.is_probable_prime(mersenne * (2**61 - 1))
    assert not rsa.is_probable_prime(2**128 + 1)


@pytest.mark.parametrize("bits", [16, 64, 256, 512])
def test_generate_prime_bit_layout(bits):
    p = rsa.generate_prime(bits)
    assert p.bit_length() == bits
    assert p >> (bits - 2) == 0b11
    assert p & 1
    assert rsa.is_probable_prime(p)


def test_generate_prime_rejects_small_bits():
    with pytest.raises(ValueError):
        rsa.generate_prime(15)


@pytest.mark.parametrize("a,b", [(240, 46), (17, 5), (0, 9), (9, 0), (65537, 3120), (1, 1)])
def test_egcd(a, b):
    g, x, y = rsa.egcd(a, b)
    assert g == math.gcd(a, b)
    assert a * x + b * y == g


def test_modinv():
    assert rsa.modinv(3, 11) == 4
    assert rsa.modinv(65537, 3120 * 17) * 65537 % (3120 * 17) == 1
    for a in range(1, 97):
        x = rsa.modinv(a, 97)
        assert 0 <= x < 97
        assert a * x % 97 == 1


def test_modinv_no_inverse():
    with pytest.raises(ValueError):
        rsa.modinv(6, 9)
    with pytest.raises(ValueError):
        rsa.modinv(0, 7)


def test_keypair_structure(alice_keys):
    public_key, private_key = alice_keys
    assert isinstance(public_key, RSAPublicKey)
    assert isinstance(private_key, RSAPrivateKey)
    assert public_key.n.bit_length() == 1024
    assert public_key.size_bytes == 128
    assert private_key.size_bytes == 128
    assert public_key.e == 65537
    assert private_key.p != private_key.q
    assert private_key.p * private_key.q == private_key.n
    phi = (private_key.p - 1) * (private_key.q - 1)
    assert math.gcd(private_key.e, phi) == 1
    assert private_key.e * private_key.d % phi == 1
    assert private_key.public_key() == public_key


def test_generate_keypair_custom_exponent():
    public_key, private_key = rsa.generate_keypair(512, e=3)
    assert public_key.e == 3
    assert public_key.n.bit_length() == 512
    assert rsa.decrypt(private_key, rsa.encrypt(public_key, b"hi")) == b"hi"


@pytest.mark.parametrize("bits", [256, 510, 1023, 0])
def test_generate_keypair_rejects_bad_sizes(bits):
    with pytest.raises(ValueError):
        rsa.generate_keypair(bits)


def test_generate_keypair_2048_bit_slow():
    public_key, private_key = rsa.generate_keypair(2048)
    assert public_key.n.bit_length() == 2048
    assert public_key.size_bytes == 256
    message = b"2048-bit round trip"
    assert rsa.decrypt(private_key, rsa.encrypt(public_key, message)) == message
    assert rsa.verify(public_key, message, rsa.sign(private_key, message))


def test_keys_are_frozen(alice_keys):
    public_key, _ = alice_keys
    with pytest.raises(AttributeError):
        public_key.n = 5


def test_public_key_dict_round_trip(alice_keys):
    public_key, _ = alice_keys
    data = public_key.to_dict()
    assert data["kty"] == "RSA-PUB"
    assert set(data) == {"kty", "n", "e"}
    assert data["e"] == "10001"
    for name in ("n", "e"):
        assert data[name] == data[name].lower()
        assert not data[name].startswith("0x")
    assert RSAPublicKey.from_dict(data) == public_key


def test_private_key_dict_round_trip(alice_keys):
    _, private_key = alice_keys
    data = private_key.to_dict()
    assert data["kty"] == "RSA-PRIV"
    assert set(data) == {"kty", "n", "e", "d", "p", "q"}
    for name in ("n", "e", "d", "p", "q"):
        assert data[name] == data[name].lower()
        assert not data[name].startswith("0x")
    assert RSAPrivateKey.from_dict(data) == private_key


def test_from_dict_rejects_wrong_kty(alice_keys):
    public_key, private_key = alice_keys
    with pytest.raises(ValueError):
        RSAPublicKey.from_dict(private_key.to_dict())
    with pytest.raises(ValueError):
        RSAPrivateKey.from_dict(public_key.to_dict())
    with pytest.raises(ValueError):
        RSAPublicKey.from_dict({"n": "ff", "e": "3"})


def test_from_dict_rejects_missing_field(alice_keys):
    public_key, private_key = alice_keys
    pub = public_key.to_dict()
    del pub["e"]
    with pytest.raises(ValueError):
        RSAPublicKey.from_dict(pub)
    priv = private_key.to_dict()
    del priv["d"]
    with pytest.raises(ValueError):
        RSAPrivateKey.from_dict(priv)


def test_from_dict_rejects_bad_hex():
    with pytest.raises(ValueError):
        RSAPublicKey.from_dict({"kty": "RSA-PUB", "n": "zz", "e": "3"})


@pytest.mark.parametrize("message", [b"", b"a", b"hello bob", bytes(range(117))])
def test_encrypt_decrypt_round_trip(alice_keys, message):
    public_key, private_key = alice_keys
    ciphertext = rsa.encrypt(public_key, message)
    assert len(ciphertext) == 128
    assert rsa.decrypt(private_key, ciphertext) == message


def test_encrypt_padding_format(alice_keys):
    public_key, private_key = alice_keys
    message = b"padding check"
    ciphertext = rsa.encrypt(public_key, message)
    em = pow(int.from_bytes(ciphertext, "big"), private_key.d, private_key.n).to_bytes(128, "big")
    assert em[:2] == b"\x00\x02"
    ps_end = em.index(b"\x00", 2)
    ps = em[2:ps_end]
    assert len(ps) >= 8
    assert 0 not in ps
    assert em[ps_end + 1 :] == message


def test_encrypt_is_randomized(alice_keys):
    public_key, _ = alice_keys
    assert rsa.encrypt(public_key, b"same") != rsa.encrypt(public_key, b"same")


def test_encrypt_rejects_long_message(alice_keys):
    public_key, _ = alice_keys
    with pytest.raises(ValueError):
        rsa.encrypt(public_key, bytes(118))


def test_decrypt_with_wrong_key_fails(alice_keys, bob_keys):
    public_key, _ = alice_keys
    _, bob_private = bob_keys
    ciphertext = rsa.encrypt(public_key, b"for alice only")
    ciphertext_int = int.from_bytes(ciphertext, "big")
    if ciphertext_int >= bob_private.n:
        with pytest.raises(ValueError, match="decryption error"):
            rsa.decrypt(bob_private, ciphertext)
        return
    try:
        result = rsa.decrypt(bob_private, ciphertext)
    except ValueError as exc:
        assert str(exc) == "decryption error"
    else:
        assert result != b"for alice only"


def test_decrypt_rejects_wrong_length(alice_keys):
    _, private_key = alice_keys
    with pytest.raises(ValueError, match="decryption error"):
        rsa.decrypt(private_key, bytes(127))
    with pytest.raises(ValueError, match="decryption error"):
        rsa.decrypt(private_key, bytes(129))


def test_decrypt_rejects_out_of_range(alice_keys):
    _, private_key = alice_keys
    with pytest.raises(ValueError, match="decryption error"):
        rsa.decrypt(private_key, private_key.n.to_bytes(128, "big"))
    with pytest.raises(ValueError, match="decryption error"):
        rsa.decrypt(private_key, b"\xff" * 128)


def _raw_encrypt(public_key, em):
    return pow(int.from_bytes(em, "big"), public_key.e, public_key.n).to_bytes(public_key.size_bytes, "big")


def test_decrypt_rejects_bad_padding(alice_keys):
    public_key, private_key = alice_keys
    k = public_key.size_bytes
    bad_type = b"\x00\x01" + b"\xaa" * (k - 8) + b"\x00" + b"hello"
    no_separator = b"\x00\x02" + b"\xaa" * (k - 2)
    short_ps = b"\x00\x02" + b"\xaa" * 7 + b"\x00" + b"\xbb" * (k - 10)
    leading_byte = b"\x01\x02" + b"\xaa" * (k - 8) + b"\x00" + b"hello"
    for em in (bad_type, no_separator, short_ps):
        with pytest.raises(ValueError, match="decryption error"):
            rsa.decrypt(private_key, _raw_encrypt(public_key, em))
    if int.from_bytes(leading_byte, "big") < public_key.n:
        with pytest.raises(ValueError, match="decryption error"):
            rsa.decrypt(private_key, _raw_encrypt(public_key, leading_byte))


def test_decrypt_accepts_minimum_padding(alice_keys):
    public_key, private_key = alice_keys
    k = public_key.size_bytes
    message = b"\xcc" * (k - 11)
    em = b"\x00\x02" + b"\xaa" * 8 + b"\x00" + message
    assert rsa.decrypt(private_key, _raw_encrypt(public_key, em)) == message


def test_sign_verify(alice_keys):
    public_key, private_key = alice_keys
    signature = rsa.sign(private_key, b"signed message")
    assert len(signature) == 128
    assert rsa.verify(public_key, b"signed message", signature)


def test_sign_is_deterministic_and_matches_emsa(alice_keys):
    public_key, private_key = alice_keys
    message = b"deterministic"
    signature = rsa.sign(private_key, message)
    assert signature == rsa.sign(private_key, message)
    em = pow(int.from_bytes(signature, "big"), public_key.e, public_key.n).to_bytes(128, "big")
    t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
    assert em == b"\x00\x01" + b"\xff" * (128 - len(t) - 3) + b"\x00" + t


def test_verify_rejects_modified_message(alice_keys):
    public_key, private_key = alice_keys
    signature = rsa.sign(private_key, b"original")
    assert not rsa.verify(public_key, b"originaL", signature)


def test_verify_rejects_modified_signature(alice_keys):
    public_key, private_key = alice_keys
    signature = bytearray(rsa.sign(private_key, b"original"))
    signature[-1] ^= 0x01
    assert not rsa.verify(public_key, b"original", bytes(signature))


def test_verify_rejects_wrong_key(alice_keys, mallory_keys):
    alice_public, _ = alice_keys
    _, mallory_private = mallory_keys
    signature = rsa.sign(mallory_private, b"i am alice")
    assert not rsa.verify(alice_public, b"i am alice", signature)


def test_verify_returns_false_on_bad_input(alice_keys):
    public_key, private_key = alice_keys
    signature = rsa.sign(private_key, b"m")
    assert not rsa.verify(public_key, b"m", signature[:-1])
    assert not rsa.verify(public_key, b"m", signature + b"\x00")
    assert not rsa.verify(public_key, b"m", b"")
    assert not rsa.verify(public_key, b"m", public_key.n.to_bytes(128, "big"))
    assert not rsa.verify(public_key, b"m", b"\xff" * 128)
    assert not rsa.verify(public_key, b"m", None)
    assert not rsa.verify(public_key, None, signature)
