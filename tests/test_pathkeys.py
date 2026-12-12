import os
from p2pcore.crypto.pathkeys import PathKeys, ReplayWindow, T_DATA, P_DIRECT

S = os.urandom(32)


def pair():
    return PathKeys(S, 1, True), PathKeys(S, 1, False)


def test_roundtrip_and_direction_keys():
    a, b = pair()
    r = b.open(a.seal(T_DATA, P_DIRECT, 0, b"hi"))
    assert r and r[4] == b"hi"
    assert a.open(a.seal(T_DATA, P_DIRECT, 0, b"x")) is None  # own packets don't verify (reflection)


def test_tamper_rejected_in_header_and_body():
    a, b = pair()
    pkt = bytearray(a.seal(T_DATA, P_DIRECT, 0, b"hi"))
    for i in (2, 4, 14, len(pkt) - 1):         # path byte, epoch byte, ciphertext, tag
        bad = bytearray(pkt); bad[i] ^= 1
        assert b.open(bytes(bad)) is None


def test_replay_rejected_even_on_other_path_label():
    a, b = pair()
    pkt = a.seal(T_DATA, P_DIRECT, 0, b"once")
    assert b.open(pkt) is not None
    assert b.open(pkt) is None


def test_wrong_session_counter_cannot_decrypt():
    a = PathKeys(S, 1, True)
    b = PathKeys(S, 2, False)
    assert b.open(a.seal(T_DATA, P_DIRECT, 0, b"x")) is None


def test_replay_window_semantics():
    w = ReplayWindow(64)
    assert w.check_and_update(0) and not w.check_and_update(0)
    assert w.check_and_update(10) and w.check_and_update(5) and not w.check_and_update(5)
    assert w.check_and_update(200) and not w.check_and_update(10)   # fell out of window
