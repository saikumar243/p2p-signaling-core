"""Hashcash-style stamp required to create a NEW directory entry (anti-spam)."""
import hashlib


def _bits(digest: bytes) -> int:
    n = int.from_bytes(digest, "big")
    return len(digest) * 8 - n.bit_length()


def _h(lid: str, pub: bytes, nonce: int) -> bytes:
    return hashlib.sha256(b"p2pcore/pow/v1" + bytes.fromhex(lid) + pub + nonce.to_bytes(8, "big")).digest()


def check(lid: str, pub: bytes, nonce: int, bits: int) -> bool:
    return 0 <= nonce < 2 ** 64 and _bits(_h(lid, pub, nonce)) >= bits


def mine(lid: str, pub: bytes, bits: int) -> int:
    n = 0
    while not check(lid, pub, n, bits):
        n += 1
    return n
