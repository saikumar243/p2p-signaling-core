"""Self-certifying identity: peer_id = SHA-256(ed25519 public key). Nobody can claim an ID
without the matching private key, and nobody needs a directory to check it."""
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def peer_id_of(pub: bytes) -> str:
    return hashlib.sha256(b"p2pcore/id/v1" + pub).hexdigest()


def verify(pub: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


class Identity:
    def __init__(self, sk: Ed25519PrivateKey = None):
        self._sk = sk or Ed25519PrivateKey.generate()
        self.pub = self._sk.public_key().public_bytes_raw()
        self.peer_id = peer_id_of(self.pub)

    def sign(self, msg: bytes) -> bytes:
        return self._sk.sign(msg)
