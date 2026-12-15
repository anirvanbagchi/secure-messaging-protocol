import pytest


@pytest.fixture(scope="session")
def alice_keys():
    from smp import rsa

    return rsa.generate_keypair(1024)


@pytest.fixture(scope="session")
def bob_keys():
    from smp import rsa

    return rsa.generate_keypair(1024)


@pytest.fixture(scope="session")
def mallory_keys():
    from smp import rsa

    return rsa.generate_keypair(1024)
