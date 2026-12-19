"""Contacts and location records.

A CONTACT (shared out of band, like Stage 1's secret) = identity public key + read_key.
From read_key anyone holding the contact derives, per time epoch:
   lookup id  (where the encrypted record sits at the directory)
   record key (decrypts it)
The record itself is signed by the identity key, so the directory can neither read nor forge it.
"""
import base64
import json
import os
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from ..crypto.kdf import derive
from .identity import Identity, peer_id_of, verify

EPOCH = 3600
MAX_LIFETIME = 24 * 3600
DEFAULT_TTL = 1800
SKEW = 120
D_REC = b"p2pcore/v1/location-record\x00"


class RecordError(Exception):
    def __init__(self, reason, detail=""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def epoch_of(now: int) -> int:
    return now // EPOCH


def lookup_id(read_key: bytes, epoch: int) -> str:
    return derive(read_key, b"disc|lid|" + str(epoch).encode(), 32).hex()


def _record_key(read_key: bytes, epoch: int) -> bytes:
    return derive(read_key, b"disc|rec|" + str(epoch).encode(), 32)


def publish_seed_key(publish_seed: bytes, epoch: int) -> bytes:
    """Per-epoch directory-ownership key: not linkable across epochs by the directory."""
    return derive(publish_seed, b"disc|pub|" + str(epoch).encode(), 32)


def bootstrap_secret(read_key: bytes) -> bytes:
    """Stage 1 shared secret S, derived from the contact (so a handshake proves contact membership)."""
    return derive(read_key, b"disc|stage1-psk", 32)


@dataclass
class Contact:
    identity_pub: bytes
    read_key: bytes

    @property
    def peer_id(self) -> str:
        return peer_id_of(self.identity_pub)

    def encode(self) -> str:
        return "p2pcontact1:" + base64.urlsafe_b64encode(self.identity_pub + self.read_key).decode().rstrip("=")

    @classmethod
    def decode(cls, s: str) -> "Contact":
        try:
            if not s.startswith("p2pcontact1:"):
                raise ValueError
            raw = base64.urlsafe_b64decode(s[12:] + "=" * (-len(s[12:]) % 4))
            if len(raw) != 64:
                raise ValueError
            return cls(raw[:32], raw[32:])
        except Exception:
            raise RecordError("bad_format", "cannot parse contact")


def new_contact(identity: Identity):
    """Returns (Contact to share, read_key already inside, publish_seed to keep secret)."""
    c = Contact(identity.pub, os.urandom(32))
    return c, os.urandom(32)


def make_record(identity: Identity, seq: int, now: int, endpoints: dict, ttl: int = DEFAULT_TTL) -> dict:
    if not 0 < ttl <= MAX_LIFETIME:
        raise RecordError("bad_format", "ttl out of policy")
    body = {"v": 1, "id": identity.peer_id, "pub": identity.pub.hex(), "seq": seq,
            "iat": now, "exp": now + ttl, "endpoints": endpoints}
    return {"body": body, "sig": identity.sign(D_REC + canon(body)).hex()}


def seal_record(rec: dict, read_key: bytes, epoch: int) -> bytes:
    nonce = os.urandom(12)
    aad = b"p2pcore/rec/v1|" + str(epoch).encode()
    return nonce + ChaCha20Poly1305(_record_key(read_key, epoch)).encrypt(nonce, canon(rec), aad)


def open_record(blob: bytes, contact: Contact, epoch: int, now: int) -> dict:
    """Decrypt and fully validate a record for `contact`. Returns the body dict."""
    if len(blob) < 12 + 16:
        raise RecordError("bad_format", "short blob")
    try:
        plain = ChaCha20Poly1305(_record_key(contact.read_key, epoch)).decrypt(
            blob[:12], blob[12:], b"p2pcore/rec/v1|" + str(epoch).encode())
        rec = json.loads(plain)
        body, sig = rec["body"], bytes.fromhex(rec["sig"])
        ok = (body["v"] == 1 and isinstance(body["seq"], int) and isinstance(body["iat"], int)
              and isinstance(body["exp"], int) and isinstance(body["endpoints"], dict))
    except (InvalidTag, ValueError, KeyError, TypeError):
        raise RecordError("bad_format", "cannot open record")
    if not ok:
        raise RecordError("bad_format", "malformed record")
    # identity binding: the record must be signed by THE contact's key, not merely a valid key
    if bytes.fromhex(body["pub"]) != contact.identity_pub or body["id"] != contact.peer_id:
        raise RecordError("wrong_identity", "record is for a different identity")
    if not verify(contact.identity_pub, sig, D_REC + canon(body)):
        raise RecordError("bad_signature")
    if body["exp"] - body["iat"] > MAX_LIFETIME:
        raise RecordError("bad_format", "lifetime exceeds policy")
    if now > body["exp"] + SKEW:
        raise RecordError("expired")
    if body["iat"] > now + SKEW:
        raise RecordError("bad_format", "record from the future")
    return body
