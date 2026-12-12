import os
import threading

from p2pcore.client.connection import CAPS, Connection
from p2pcore.client.session import Peer


def connect_pair(url, relay_addr, filter_a=None, filter_b=None, counter=1, **est):
    """Handshake via mailbox, then establish the data path. Returns (A, B, pathA, pathB)."""
    S = os.urandom(32)
    pa = Peer(url, S, counter, True, caps=CAPS)
    pb = Peer(url, S, counter, False, caps=CAPS)
    t = threading.Thread(target=pb.handshake); t.start(); pa.handshake(); t.join()
    a = Connection(pa, relay_addr=relay_addr, send_filter=filter_a)
    b = Connection(pb, send_filter=filter_b)
    out = {}
    tb = threading.Thread(target=lambda: out.update(b=b.establish(**est)))
    tb.start()
    out["a"] = a.establish(**est)
    tb.join()
    return a, b, out["a"], out["b"]


BLOCK = lambda dest: False   # simulates a NAT/firewall that drops all direct traffic
