import pytest

from smp import chacha20poly1305 as c

SUNSCREEN = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."


def test_rfc8439_block_function():
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    expected = (
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
    )
    assert c.chacha20_block(key, 1, nonce).hex() == expected


def test_rfc8439_poly1305():
    key = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    assert c.poly1305_mac(b"Cryptographic Forum Research Group", key).hex() == "a8061dc1305136c6c22b8baf0c0127a9"


def test_rfc8439_aead():
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    ciphertext, tag = c.encrypt(key, nonce, SUNSCREEN, aad)
    assert ciphertext.hex() == (
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
    )
    assert tag.hex() == "1ae10b594f09e26a7e902ecbd0600691"
    assert c.decrypt(key, nonce, ciphertext, tag, aad) == SUNSCREEN


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 63, 64, 65, 300])
def test_roundtrip_lengths(length):
    key, nonce = bytes(range(32)), bytes(12)
    plaintext = bytes(i % 251 for i in range(length))
    ciphertext, tag = c.encrypt(key, nonce, plaintext, b"header")
    assert len(ciphertext) == length and len(tag) == 16
    assert c.decrypt(key, nonce, ciphertext, tag, b"header") == plaintext


@pytest.mark.parametrize("what", ["ciphertext", "tag", "aad", "nonce", "key"])
def test_any_change_fails_authentication(what):
    key, nonce, aad = bytes(range(32)), bytes(range(12)), b"header"
    ciphertext, tag = c.encrypt(key, nonce, b"attack at dawn", aad)
    args = {"key": key, "nonce": nonce, "ciphertext": ciphertext, "tag": tag, "aad": aad}
    value = bytearray(args[what])
    value[0] ^= 1
    args[what] = bytes(value)
    with pytest.raises(c.AuthenticationError):
        c.decrypt(args["key"], args["nonce"], args["ciphertext"], args["tag"], args["aad"])


def test_short_tag_rejected():
    key, nonce = bytes(32), bytes(12)
    ciphertext, tag = c.encrypt(key, nonce, b"x")
    with pytest.raises(c.AuthenticationError):
        c.decrypt(key, nonce, ciphertext, tag[:8])


def test_bad_sizes():
    with pytest.raises(ValueError):
        c.encrypt(bytes(31), bytes(12), b"")
    with pytest.raises(ValueError):
        c.encrypt(bytes(32), bytes(8), b"")
    with pytest.raises(ValueError):
        c.poly1305_mac(b"", bytes(16))
    with pytest.raises(ValueError):
        c.chacha20_block(bytes(32), 1 << 32, bytes(12))


def test_authentication_error_is_value_error():
    assert issubclass(c.AuthenticationError, ValueError)
