import pytest
from p2pcore.discovery.identity import Identity, peer_id_of
from p2pcore.discovery.records import (Contact, RecordError, bootstrap_secret, lookup_id, make_record,
                                       new_contact, open_record, seal_record)
from disc_helpers import ENDPOINTS, T0


def sealed(ident, contact, ep=T0 // 3600, seq=5, now=T0, ttl=1800):
    return seal_record(make_record(ident, seq, now, ENDPOINTS, ttl), contact.read_key, ep)


def test_peer_id_is_self_certifying():
    a = Identity()
    assert a.peer_id == peer_id_of(a.pub) != Identity().peer_id


def test_roundtrip_and_contact_encoding():
    a = Identity(); c, _ = new_contact(a)
    assert Contact.decode(c.encode()) == c
    body = open_record(sealed(a, c), c, T0 // 3600, T0 + 10)
    assert body["endpoints"] == ENDPOINTS and body["id"] == a.peer_id
    for bad in ("", "x", "p2pcontact1:AAAA"):
        with pytest.raises(RecordError):
            Contact.decode(bad)


def test_lookup_ids_unlinkable_across_epochs_and_contacts():
    a = Identity(); c1, _ = new_contact(a); c2, _ = new_contact(a)
    ids = {lookup_id(c.read_key, e) for c in (c1, c2) for e in (1, 2, 3)}
    assert len(ids) == 6


def test_wrong_read_key_or_epoch_cannot_decrypt():
    a = Identity(); c, _ = new_contact(a); other, _ = new_contact(a)
    blob = sealed(a, c)
    with pytest.raises(RecordError):
        open_record(blob, other, T0 // 3600, T0)
    with pytest.raises(RecordError):
        open_record(blob, c, T0 // 3600 + 1, T0)


def test_tampered_blob_rejected():
    a = Identity(); c, _ = new_contact(a)
    b = bytearray(sealed(a, c)); b[20] ^= 1
    with pytest.raises(RecordError):
        open_record(bytes(b), c, T0 // 3600, T0)


def test_valid_record_from_a_different_identity_is_rejected():
    """A malicious contact (has read_key) signs a perfectly valid record with HIS OWN key."""
    alice, mallory = Identity(), Identity()
    c, _ = new_contact(alice)
    forged = seal_record(make_record(mallory, 99, T0, {"mailbox": "http://evil"}), c.read_key, T0 // 3600)
    with pytest.raises(RecordError) as e:
        open_record(forged, c, T0 // 3600, T0)
    assert e.value.reason == "wrong_identity"


def test_inner_signature_forgery_rejected():
    import json
    from p2pcore.discovery.records import canon
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from p2pcore.discovery.records import _record_key
    import os
    alice = Identity(); c, _ = new_contact(alice)
    rec = make_record(alice, 1, T0, ENDPOINTS)
    rec["body"]["endpoints"] = {"mailbox": "http://evil"}          # edit after signing
    nonce = os.urandom(12)
    blob = nonce + ChaCha20Poly1305(_record_key(c.read_key, T0 // 3600)).encrypt(
        nonce, canon(rec), b"p2pcore/rec/v1|" + str(T0 // 3600).encode())
    with pytest.raises(RecordError) as e:
        open_record(blob, c, T0 // 3600, T0)
    assert e.value.reason == "bad_signature"


def test_expiry_future_and_lifetime_policy():
    a = Identity(); c, _ = new_contact(a)
    with pytest.raises(RecordError) as e:
        open_record(sealed(a, c, ttl=600), c, T0 // 3600, T0 + 3600)
    assert e.value.reason == "expired"
    with pytest.raises(RecordError):
        open_record(sealed(a, c, now=T0 + 5000), c, T0 // 3600, T0)       # iat in the future
    with pytest.raises(RecordError):
        make_record(a, 1, T0, ENDPOINTS, ttl=48 * 3600)


def test_bootstrap_secret_is_separate_from_lookup_material():
    a = Identity(); c, _ = new_contact(a)
    assert bootstrap_secret(c.read_key).hex() != lookup_id(c.read_key, 0)
