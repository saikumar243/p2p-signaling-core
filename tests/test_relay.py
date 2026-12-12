import socket
import time

from p2pcore.crypto.pathkeys import RELAY_HELLO


def sock():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5)
    s.bind(("127.0.0.1", 0)); return s


def hello(s, relay, rid):
    s.sendto(bytes([RELAY_HELLO]) + rid, relay.address)


def test_forwards_between_two_registered(relay):
    a, b, rid = sock(), sock(), b"r" * 16
    hello(a, relay, rid); hello(b, relay, rid); time.sleep(0.1)
    a.sendto(b"ping", relay.address)
    assert b.recvfrom(100)[0] == b"ping"


def test_unregistered_sender_dropped(relay):
    a, b, evil, rid = sock(), sock(), sock(), b"r" * 16
    hello(a, relay, rid); hello(b, relay, rid); time.sleep(0.1)
    evil.sendto(b"spoof", relay.address)
    try:
        b.recvfrom(100); assert False, "should not be forwarded"
    except socket.timeout:
        pass


def test_third_party_cannot_join_full_session(relay):
    a, b, c, rid = sock(), sock(), sock(), b"r" * 16
    hello(a, relay, rid); hello(b, relay, rid); hello(c, relay, rid); time.sleep(0.1)
    c.sendto(b"intruder", relay.address)
    a.settimeout(0.3)
    try:
        a.recvfrom(100); assert False
    except socket.timeout:
        pass
