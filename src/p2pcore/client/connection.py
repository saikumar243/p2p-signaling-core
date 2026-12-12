"""Connection: Stage 1 signaling (Noise over mailbox) + Stage 2 data path.

1. Peers finish the Stage 1 handshake (built with CAPS, which are bound into the
   Noise prologue, so a peer that disagrees about capabilities cannot even handshake).
2. Initiator sends `path_init` {secret, candidates, relay} over the encrypted channel.
   The relay address therefore cannot be swapped by the mailbox operator.
3. Both derive PathKeys and run PathTransport.connect(): direct first, relay fallback.
"""
import json
import os

from ..crypto.pathkeys import PathKeys
from ..net.transport import PathTransport

CAPS = b"caps=path-v2;direct,relay"


def _valid_cands(c):
    ok = isinstance(c, list) and 0 < len(c) <= 4 and all(
        isinstance(x, list) and len(x) == 2 and isinstance(x[0], str) and isinstance(x[1], int)
        and 0 < x[1] < 65536 for x in c)
    if not ok:
        raise ValueError("bad candidate list")
    return c


class Connection:
    def __init__(self, peer, relay_addr=None, bind_host="127.0.0.1", advertise_host=None,
                 send_filter=None):
        if peer.caps != CAPS:
            raise ValueError("Peer must be created with caps=CAPS (downgrade protection)")
        if not peer.ns.established:
            raise ValueError("complete the signaling handshake first")
        self.peer, self.relay_addr = peer, relay_addr
        self._tkw = dict(bind_host=bind_host, advertise_host=advertise_host, send_filter=send_filter)
        self.transport = None

    def _make(self, secret, relay):
        keys = PathKeys(secret, self.peer.session_counter, self.peer.initiator)
        return PathTransport(keys, relay_addr=relay, **self._tkw)

    def establish(self, direct_timeout=1.5, switch_timeout=5.0, signaling_timeout=10.0):
        p = self.peer
        if p.initiator:
            secret = os.urandom(32)
            self.transport = self._make(secret, self.relay_addr)
            p.send(json.dumps({"t": "path_init", "secret": secret.hex(),
                               "cands": [list(self.transport.local_addr)],
                               "relay": list(self.relay_addr) if self.relay_addr else None}).encode())
            msg = json.loads(p.recv(signaling_timeout))
            if msg.get("t") != "path_ack":
                raise ValueError("expected path_ack")
        else:
            msg = json.loads(p.recv(signaling_timeout))
            if msg.get("t") != "path_init":
                raise ValueError("expected path_init")
            relay = tuple(msg["relay"]) if msg.get("relay") else None
            self.transport = self._make(bytes.fromhex(msg["secret"]), relay)
            _valid_cands(msg["cands"])
            p.send(json.dumps({"t": "path_ack", "cands": [list(self.transport.local_addr)]}).encode())
        self.transport.set_candidates(_valid_cands(msg["cands"]))
        return self.transport.connect(direct_timeout, switch_timeout)

    # thin pass-throughs
    def send(self, data):
        self.transport.send(data)

    def recv(self, timeout=5.0):
        return self.transport.recv(timeout)

    def upgrade_to_direct(self, **kw):
        return self.transport.upgrade_to_direct(**kw)

    @property
    def path(self):
        return self.transport.path_name

    def close(self):
        if self.transport:
            self.transport.close()
