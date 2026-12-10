import os
import threading
import pytest
from p2pcore.client.session import Peer


def pair(url):
    S = os.urandom(32)
    a, b = Peer(url, S, 1, True), Peer(url, S, 1, False)
    t = threading.Thread(target=b.handshake); t.start(); a.handshake(); t.join()
    return a, b


def test_bitflip_rejected(server):
    url, store = server
    a, b = pair(url)
    a.send(b"secret")
    q = store._boxes[a.out_id]
    ts, blob = q.popleft()
    bad = bytearray(blob); bad[10] ^= 1
    q.append((ts, bytes(bad)))
    with pytest.raises(Exception):
        b.recv()


def test_wrong_secret_cannot_handshake(server):
    url, store = server
    a = Peer(url, os.urandom(32), 1, True)
    mallory = Peer(url, os.urandom(32), 1, False)
    with pytest.raises(Exception):
        mallory.ns.read_handshake(a.ns.write_handshake())
