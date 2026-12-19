"""Untrusted directory (in-process model). It stores opaque encrypted records under lookup IDs.

It can lie, drop, serve stale data or log everything: clients verify signatures themselves.
What it DOES enforce is anti-spam and ownership, with no knowledge of who anyone is:
  * ownership: first publisher of a lookup ID binds its per-epoch key; later puts must be signed by it
  * monotonic seq per lookup ID (a captured old envelope cannot replace a newer one)
  * proof-of-work to create a NEW entry; the difficulty rises as the table fills
  * per-client rate limits, size cap, global entry cap, expiry
"""
import hashlib
import time
from collections import defaultdict, deque

from .identity import verify
from .pow import check as pow_check
from .records import MAX_LIFETIME, SKEW, canon

D_PUT = b"p2pcore/v1/dir-put\x00"


class DirectoryError(Exception):
    def __init__(self, reason, detail=""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def envelope_sig_input(env: dict) -> bytes:
    return D_PUT + canon({"lid": env["lid"], "pub": env["pub"], "seq": env["seq"], "exp": env["exp"],
                          "blob_h": hashlib.sha256(bytes.fromhex(env["blob"])).hexdigest(), "pow": env["pow"]})


class Directory:
    def __init__(self, max_entries=10000, max_blob=2048, base_bits=12, extra_bits=8,
                 rate_limit=60, rate_window=60, clock=time.time):
        self.max_entries, self.max_blob = max_entries, max_blob
        self.base_bits, self.extra_bits = base_bits, extra_bits
        self.rate_limit, self.rate_window, self.clock = rate_limit, rate_window, clock
        self._e, self._hits = {}, defaultdict(deque)

    # --- helpers
    def _rate(self, client):
        now, q = self.clock(), self._hits[client]
        while q and now - q[0] > self.rate_window:
            q.popleft()
        if len(q) >= self.rate_limit:
            raise DirectoryError("rate_limited")
        q.append(now)

    def _purge(self):
        now = self.clock()
        for k in [k for k, v in self._e.items() if v["exp"] < now]:
            del self._e[k]

    def required_bits(self, lid: str = None) -> int:
        """PoW bits needed to create `lid` (0 if it already exists and only needs a signature)."""
        self._purge()
        if lid is not None and lid in self._e:
            return 0
        return self.base_bits + int(self.extra_bits * len(self._e) / self.max_entries)

    # --- API
    def put(self, env: dict, client: str = "?"):
        self._rate(client)
        try:
            lid, pub = env["lid"], bytes.fromhex(env["pub"])
            seq, exp, blob = env["seq"], env["exp"], bytes.fromhex(env["blob"])
            nonce, sig = env["pow"], bytes.fromhex(env["sig"])
            if len(bytes.fromhex(lid)) != 32 or len(pub) != 32 or not isinstance(seq, int) \
                    or not isinstance(exp, int) or not isinstance(nonce, int):
                raise ValueError
        except (KeyError, ValueError, TypeError):
            raise DirectoryError("bad_format")
        if len(blob) > self.max_blob:
            raise DirectoryError("too_large")
        now = self.clock()
        if exp < now or exp > now + MAX_LIFETIME + SKEW:
            raise DirectoryError("bad_expiry")
        if not verify(pub, sig, envelope_sig_input(env)):
            raise DirectoryError("bad_signature")
        self._purge()
        cur = self._e.get(lid)
        if cur is not None:
            if cur["pub"] != env["pub"]:
                raise DirectoryError("owner_mismatch", "lookup id is owned by another key")
            if seq <= cur["seq"]:
                raise DirectoryError("stale_seq")
        else:
            if len(self._e) >= self.max_entries:
                raise DirectoryError("full")
            if not pow_check(lid, pub, nonce, self.required_bits(lid)):
                raise DirectoryError("pow_required")
        self._e[lid] = dict(env)

    def get(self, lid: str, client: str = "?"):
        self._rate(client)
        self._purge()
        e = self._e.get(lid)
        return dict(e) if e else None
