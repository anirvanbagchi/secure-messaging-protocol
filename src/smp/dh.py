import hashlib
import secrets

P: int = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
G: int = 2
PRIVATE_KEY_BITS: int = 256


def generate_private_key() -> int:
    return secrets.randbelow(2**PRIVATE_KEY_BITS - 2) + 2


def public_from_private(private_key: int) -> int:
    return pow(G, private_key, P)


def generate_keypair() -> tuple[int, int]:
    private_key = generate_private_key()
    return private_key, public_from_private(private_key)


def validate_public_key(public_key: int) -> None:
    if not isinstance(public_key, int) or isinstance(public_key, bool):
        raise ValueError("DH public key must be an integer")
    if not 2 <= public_key <= P - 2:
        raise ValueError("DH public key out of range")


def compute_shared_secret(private_key: int, peer_public_key: int) -> int:
    validate_public_key(peer_public_key)
    return pow(peer_public_key, private_key, P)


def derive_session_key(shared_secret: int, salt: bytes = b"") -> bytes:
    return hashlib.sha256(salt + shared_secret.to_bytes(256, "big")).digest()
