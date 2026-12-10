import os
import pytest
from p2pcore.crypto.kdf import mailbox_id, handshake_psk

S = os.urandom(32)


def test_both_sides_derive_same_ids():
    assert mailbox_id(S, "i2r", 1) == mailbox_id(S, "i2r", 1)


def test_ids_differ_by_direction_and_session():
    ids = {mailbox_id(S, d, c) for d in ("i2r", "r2i") for c in (1, 2, 3)}
    assert len(ids) == 6


def test_different_secrets_unlinkable():
    assert mailbox_id(S, "i2r", 1) != mailbox_id(os.urandom(32), "i2r", 1)


def test_psk_separated_from_mailbox_id():
    assert handshake_psk(S, 1).hex() != mailbox_id(S, "i2r", 1)


def test_rejects_bad_input():
    with pytest.raises(ValueError):
        mailbox_id(S, "x", 1)
    with pytest.raises(ValueError):
        mailbox_id(b"short", "i2r", 1)
