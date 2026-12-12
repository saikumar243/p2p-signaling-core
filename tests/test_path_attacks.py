import os
import socket
import threading
import time

import pytest
from helpers import BLOCK, connect_pair
from p2pcore.client.connection import CAPS, Connection
from p2pcore.client.session import Peer
from p2pcore.crypto.pathkeys import HDR, P_DIRECT, P_RELAY, T_SWITCH


def test_malicious_relay_bitflip_is_dropped(server, relay):
    url, _ = server
    flip = {"on": False}

    def evil(data, src, dst):
        if flip["on"]:
            d = bytearray(data); d[-1] ^= 1; return [bytes(d)]
        return [data]
    relay.on_forward = evil
    a, b, *_ = connect_pair(url, relay.address, BLOCK, BLOCK, direct_timeout=0.4)
    flip["on"] = True; a.send(b"tampered")
    with pytest.raises(TimeoutError):
        b.recv(timeout=0.5)
    flip["on"] = False; a.send(b"clean"); assert b.recv() == b"clean"
    a.close(); b.close()


def test_malicious_relay_replay_delivers_once(server, relay):
    url, _ = server
    relay.on_forward = lambda data, src, dst: [data, data, data]  # triplicate every packet
    a, b, *_ = connect_pair(url, relay.address, BLOCK, BLOCK, direct_timeout=0.4)
    a.send(b"only-once")
    assert b.recv() == b"only-once"
    with pytest.raises(TimeoutError):
        b.recv(timeout=0.4)
    a.close(); b.close()


def test_forged_switch_from_outsider_is_ignored(server, relay):
    url, _ = server
    a, b, *_ = connect_pair(url, relay.address, direct_timeout=1.0)
    assert b.path == "direct"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    forged = bytes([2, T_SWITCH, P_RELAY]) + (99).to_bytes(2, "big") + (0).to_bytes(8, "big") + os.urandom(17)
    s.sendto(forged, b.transport.local_addr); time.sleep(0.2)
    assert b.path == "direct" and b.transport.epoch == 0
    a.close(); b.close()


def test_stale_epoch_switch_is_ignored(server, relay):
    """Authentic-but-old SWITCH (e.g. delayed or reordered) cannot roll the path back."""
    url, _ = server
    state = {"blocked": True}
    f = lambda dest: not state["blocked"]
    a, b, *_ = connect_pair(url, relay.address, f, f, direct_timeout=0.4)   # epoch 1 -> relay
    state["blocked"] = False
    assert a.upgrade_to_direct(timeout=2.0)                                  # epoch 2 -> direct
    assert b.transport.epoch == 2 and b.path == "direct"
    stale = a.transport.keys.seal(T_SWITCH, P_RELAY, 1, bytes([P_RELAY]))    # fresh seq, old epoch
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(stale, b.transport.local_addr)
    time.sleep(0.2)
    assert b.path == "direct" and b.transport.epoch == 2
    a.close(); b.close()


def test_captured_switch_replayed_later_is_rejected(server, relay):
    url, _ = server
    state = {"blocked": True}
    f = lambda dest: not state["blocked"]
    a, b, *_ = connect_pair(url, relay.address, f, f, direct_timeout=0.4)
    captured = [d for _, _, d in relay.seen if d[1] == T_SWITCH]
    assert captured
    state["blocked"] = False
    assert a.upgrade_to_direct(timeout=2.0)
    for pkt in captured:                       # relay/attacker replays the old switch packets
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(pkt, b.transport.local_addr)
    time.sleep(0.2)
    assert b.path == "direct"
    a.close(); b.close()


def test_capability_mismatch_fails_handshake_no_silent_downgrade(server):
    url, _ = server
    S = os.urandom(32)
    new = Peer(url, S, 1, True, caps=CAPS)
    old = Peer(url, S, 1, False)               # Stage-1 style peer: no caps in prologue
    with pytest.raises(Exception):
        old.ns.read_handshake(new.ns.write_handshake())


def test_connection_refuses_peer_without_caps(server):
    url, _ = server
    S = os.urandom(32)
    pa, pb = Peer(url, S, 1, True), Peer(url, S, 1, False)
    t = threading.Thread(target=pb.handshake); t.start(); pa.handshake(); t.join()
    with pytest.raises(ValueError):
        Connection(pa)
