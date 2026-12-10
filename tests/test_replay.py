import os
import threading
import pytest
from p2pcore.client.session import Peer


def pair(url, counter=1, secret=None):
    S = secret or os.urandom(32)
    a, b = Peer(url, S, counter, True), Peer(url, S, counter, False)
    t = threading.Thread(target=b.handshake); t.start(); a.handshake(); t.join()
    return a, b, S


def test_end_to_end(server):
    url, _ = server
    a, b, _ = pair(url)
    a.send(b"candidate 1.2.3.4:5000")
    assert b.recv() == b"candidate 1.2.3.4:5000"


def test_replayed_transport_message_rejected(server):
    url, store = server
    a, b, _ = pair(url)
    a.send(b"one")
    blob = store._boxes[a.out_id][0][1]  # attacker (server) copies the blob
    assert b.recv() == b"one"
    store.put(a.out_id, blob)             # ... and replays it
    with pytest.raises(Exception):
        b.recv()


def test_cross_session_handshake_replay_rejected(server):
    """A handshake captured in session 1 is useless for session 2."""
    url, store = server
    S = os.urandom(32)
    a1 = Peer(url, S, 1, True)
    msg1 = a1.ns.write_handshake()
    b2 = Peer(url, S, 2, False)
    with pytest.raises(Exception):
        b2.ns.read_handshake(msg1)
