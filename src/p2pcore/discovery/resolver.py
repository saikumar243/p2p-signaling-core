"""Publisher and Resolver. Multiple independent directories: any one honest directory suffices
for liveness; none is needed for integrity."""
import json
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import pow as powmod
from .directory import DirectoryError, envelope_sig_input
from .identity import Identity
from .records import (DEFAULT_TTL, Contact, RecordError, epoch_of, lookup_id, make_record, open_record,
                      publish_seed_key, seal_record)


class ResolveError(Exception):
    def __init__(self, reason, detail=None):
        super().__init__(reason)
        self.reason, self.detail = reason, detail or []


class SeenStore:
    """Highest record seq accepted per peer: stops a directory replaying an older (still valid) record.
    Persist it, or rollback protection is lost on restart."""

    def __init__(self, path=None):
        self.path, self.seq = path, {}
        if path and os.path.exists(path):
            with open(path) as f:
                self.seq = json.load(f)

    def get(self, peer_id):
        return self.seq.get(peer_id, -1)

    def bump(self, peer_id, seq):
        if seq > self.get(peer_id):
            self.seq[peer_id] = seq
            if self.path:
                tmp = self.path + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(self.seq, f)
                os.replace(tmp, self.path)


class Publisher:
    def __init__(self, identity: Identity, contact: Contact, publish_seed: bytes, last_seq: int = -1):
        self.id, self.contact, self.seed, self.last_seq = identity, contact, publish_seed, last_seq

    def publish(self, dirs, endpoints: dict, now: int, ttl: int = DEFAULT_TTL, client: str = "publisher"):
        """Publish for the current epoch and pre-publish the next one (defeats squatting at the boundary).
        Returns {(dir_index, epoch): "ok" | error reason}."""
        seq = max(self.last_seq + 1, now)           # time floor keeps seq monotonic even after state loss
        self.last_seq = seq
        rec = make_record(self.id, seq, now, endpoints, ttl)
        out = {}
        for ep in (epoch_of(now), epoch_of(now) + 1):
            lid = lookup_id(self.contact.read_key, ep)
            sk = Ed25519PrivateKey.from_private_bytes(publish_seed_key(self.seed, ep))
            pub = sk.public_key().public_bytes_raw()
            blob = seal_record(rec, self.contact.read_key, ep)
            for i, d in enumerate(dirs):
                try:
                    bits = d.required_bits(lid)
                    env = {"lid": lid, "pub": pub.hex(), "seq": seq, "exp": rec["body"]["exp"],
                           "blob": blob.hex(), "pow": powmod.mine(lid, pub, bits) if bits else 0}
                    env["sig"] = sk.sign(envelope_sig_input(env)).hex()
                    d.put(env, client)
                    out[(i, ep)] = "ok"
                except DirectoryError as e:
                    out[(i, ep)] = e.reason
        return out


class Resolver:
    def __init__(self, contact: Contact, seen: SeenStore = None):
        self.contact, self.seen = contact, seen or SeenStore()

    def resolve(self, dirs, now: int, client: str = "resolver") -> dict:
        cands, errors = [], []
        e0 = epoch_of(now)
        for i, d in enumerate(dirs):
            for ep in (e0 - 1, e0, e0 + 1):       # boundary + clock-skew tolerance
                try:
                    env = d.get(lookup_id(self.contact.read_key, ep), client)
                    if env is None:
                        continue
                    cands.append(open_record(bytes.fromhex(env["blob"]), self.contact, ep, now))
                except (DirectoryError, RecordError, ValueError, KeyError) as ex:
                    errors.append((i, ep, getattr(ex, "reason", "bad_format")))
        if not cands:
            raise ResolveError("not_found", errors)
        floor = self.seen.get(self.contact.peer_id)
        fresh = [c for c in cands if c["seq"] >= floor]
        if not fresh:
            raise ResolveError("rollback", errors)
        best = max(fresh, key=lambda c: c["seq"])
        self.seen.bump(self.contact.peer_id, best["seq"])
        return best
