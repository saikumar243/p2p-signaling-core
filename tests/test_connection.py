from helpers import BLOCK, connect_pair


def test_direct_path_when_reachable(server, relay):
    url, _ = server
    a, b, pa, pb = connect_pair(url, relay.address, direct_timeout=1.0)
    assert (pa, pb) == ("direct", "direct")
    a.send(b"hello direct"); assert b.recv() == b"hello direct"
    b.send(b"back"); assert a.recv() == b"back"
    a.close(); b.close()


def test_falls_back_to_relay_when_direct_blocked(server, relay):
    url, _ = server
    a, b, pa, pb = connect_pair(url, relay.address, BLOCK, BLOCK, direct_timeout=0.5)
    assert (pa, pb) == ("relay", "relay")
    a.send(b"via relay"); assert b.recv() == b"via relay"
    b.send(b"and back"); assert a.recv() == b"and back"
    a.close(); b.close()


def test_relay_only_ever_sees_ciphertext(server, relay):
    url, _ = server
    a, b, *_ = connect_pair(url, relay.address, BLOCK, BLOCK, direct_timeout=0.4)
    a.send(b"TOP-SECRET-PAYLOAD"); b.recv()
    assert relay.seen and not any(b"TOP-SECRET" in d for _, _, d in relay.seen)
    a.close(); b.close()


def test_upgrade_back_to_direct_when_path_opens(server, relay):
    url, _ = server
    state = {"blocked": True}
    f = lambda dest: not state["blocked"]
    a, b, pa, pb = connect_pair(url, relay.address, f, f, direct_timeout=0.4)
    assert pa == "relay"
    state["blocked"] = False
    assert a.upgrade_to_direct(timeout=2.0)
    a.send(b"direct again"); assert b.recv() == b"direct again"
    assert a.path == "direct" and b.path == "direct"
    a.close(); b.close()
