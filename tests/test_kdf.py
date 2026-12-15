import pytest

from smp import kdf


def test_rfc5869_case_1():
    ikm = b"\x0b" * 22
    salt = bytes(range(13))
    info = bytes(range(0xF0, 0xFA))
    prk = kdf.hkdf_extract(salt, ikm)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    okm = kdf.hkdf_expand(prk, info, 42)
    assert okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    assert kdf.hkdf(salt, ikm, info, 42) == okm


def test_rfc5869_case_3_empty_salt_and_info():
    okm = kdf.hkdf(b"", b"\x0b" * 22, b"", 42)
    assert okm.hex() == "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"


def test_expand_length_limits():
    prk = bytes(32)
    with pytest.raises(ValueError):
        kdf.hkdf_expand(prk, b"", 0)
    with pytest.raises(ValueError):
        kdf.hkdf_expand(prk, b"", 255 * 32 + 1)
    assert len(kdf.hkdf_expand(prk, b"", 255 * 32)) == 255 * 32


def test_chain_step_is_deterministic_and_separates_keys():
    chain = bytes(range(32))
    message_key, next_chain = kdf.chain_step(chain)
    assert kdf.chain_step(chain) == (message_key, next_chain)
    assert len({chain, message_key, next_chain}) == 3
    assert len(message_key) == len(next_chain) == 32


def test_advance_matches_repeated_steps():
    chain = bytes(32)
    expected = chain
    for _ in range(5):
        expected = kdf.chain_step(expected)[1]
    assert kdf.advance(chain, 5) == expected
    assert kdf.advance(chain, 0) == chain
    with pytest.raises(ValueError):
        kdf.advance(chain, -1)
    with pytest.raises(ValueError):
        kdf.chain_step(bytes(16))
