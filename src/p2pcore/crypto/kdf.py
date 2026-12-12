"""Mailbox ID derivation.

Both peers share a secret S (out of band). For each session counter they
independently compute two random-looking mailbox IDs, one per direction.
The server never sees S, the roles, or any stable identifier.
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ID_LEN = 32
SALT = b"p2pcore-v0-mailbox"


def _hkdf(secret: bytes, info: bytes, length: int = ID_LEN) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=SALT, info=info).derive(secret)


def derive(secret: bytes, info: bytes, length: int = 32) -> bytes:
    """Public HKDF helper; callers must use distinct `info` labels per purpose."""
    return _hkdf(secret, info, length)


def mailbox_id(secret: bytes, direction: str, session_counter: int) -> str:
    """direction is 'i2r' (initiator -> responder) or 'r2i'. Returns 64 hex chars."""
    if direction not in ("i2r", "r2i"):
        raise ValueError("direction must be 'i2r' or 'r2i'")
    if len(secret) < 16:
        raise ValueError("secret too short")
    info = b"mailbox|" + direction.encode() + b"|" + str(session_counter).encode()
    return _hkdf(secret, info).hex()


def handshake_psk(secret: bytes, session_counter: int) -> bytes:
    """Per-session PSK for Noise, domain-separated from mailbox IDs."""
    return _hkdf(secret, b"psk|" + str(session_counter).encode())
