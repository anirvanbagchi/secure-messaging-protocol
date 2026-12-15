import hashlib
import math

import pytest

from smp import dh


def test_group_14_prime_matches_rfc_formula():
    pi_digits = (
        "3141592653589793238462643383279502884197169399375105820974944592307816406286"
        "2089986280348253421170679821480865132823066470938446095505822317253594081284"
        "8111745028410270193852110555964462294895493038196442881097566593344612847564"
        "8233786783165271201909145648566923460348610454326648213393607260249141273724"
        "5870066063155881748815209209628292540917153643678925903600113305305488204665"
        "2138414695194151160943305727036575959195309218611738193261179310511854807446"
        "2379962749567351885752724891227938183011949129833673362440656643086021394946"
        "3952247371907021798609437027705392171762931767523846748184676694051320005681"
        "271452635608277857713427577896091736371787214684409012249534301465495853710507"
    )
    pi_scaled = int(pi_digits)
    digits_after_point = len(pi_digits) - 1
    floor_pi_term = (pi_scaled << 1918) // (10**digits_after_point)
    expected = 2**2048 - 2**1984 - 1 + 2**64 * (floor_pi_term + 124476)
    assert dh.P == expected
    assert dh.P.bit_length() == 2048


def test_group_constants():
    assert dh.G == 2
    assert dh.PRIVATE_KEY_BITS == 256
    assert dh.P % 2 == 1


def test_generate_private_key_range():
    keys = {dh.generate_private_key() for _ in range(64)}
    assert len(keys) == 64
    for key in keys:
        assert 2 <= key < 2**256
    assert max(k.bit_length() for k in keys) > 250


def test_public_from_private():
    assert dh.public_from_private(2) == 4
    assert dh.public_from_private(10) == 1024
    x = dh.generate_private_key()
    assert dh.public_from_private(x) == pow(2, x, dh.P)


def test_generate_keypair_order():
    private_key, public_key = dh.generate_keypair()
    assert 2 <= private_key < 2**256
    assert public_key == pow(dh.G, private_key, dh.P)
    dh.validate_public_key(public_key)


def test_shared_secret_agreement():
    a, big_a = dh.generate_keypair()
    b, big_b = dh.generate_keypair()
    s_alice = dh.compute_shared_secret(a, big_b)
    s_bob = dh.compute_shared_secret(b, big_a)
    assert s_alice == s_bob
    assert 1 < s_alice < dh.P


def test_different_pairs_give_different_secrets():
    a, _ = dh.generate_keypair()
    _, big_b = dh.generate_keypair()
    _, big_c = dh.generate_keypair()
    assert dh.compute_shared_secret(a, big_b) != dh.compute_shared_secret(a, big_c)


@pytest.mark.parametrize("value", [2, 3, dh.P - 2])
def test_validate_public_key_accepts_boundaries(value):
    dh.validate_public_key(value)


@pytest.mark.parametrize("value", [-1, 0, 1, dh.P - 1, dh.P, dh.P + 5, 2**4096])
def test_validate_public_key_rejects_out_of_range(value):
    with pytest.raises(ValueError):
        dh.validate_public_key(value)


@pytest.mark.parametrize("value", [0, 1, dh.P - 1, dh.P])
def test_compute_shared_secret_rejects_degenerate_peer(value):
    x = dh.generate_private_key()
    with pytest.raises(ValueError):
        dh.compute_shared_secret(x, value)


def test_derive_session_key():
    a, big_a = dh.generate_keypair()
    b, big_b = dh.generate_keypair()
    s = dh.compute_shared_secret(a, big_b)
    salt = bytes(range(32))
    key = dh.derive_session_key(s, salt)
    assert len(key) == 32
    assert key == hashlib.sha256(salt + s.to_bytes(256, "big")).digest()
    assert key == dh.derive_session_key(dh.compute_shared_secret(b, big_a), salt)


def test_derive_session_key_default_salt_and_salt_sensitivity():
    s = 123456789
    assert dh.derive_session_key(s) == hashlib.sha256(s.to_bytes(256, "big")).digest()
    assert dh.derive_session_key(s, b"a") != dh.derive_session_key(s, b"b")
    assert dh.derive_session_key(s) != dh.derive_session_key(s + 1)


def test_derive_session_key_pads_small_secret():
    assert dh.derive_session_key(1) == hashlib.sha256(b"\x00" * 255 + b"\x01").digest()
    assert math.ceil(dh.P.bit_length() / 8) == 256
