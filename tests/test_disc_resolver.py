import os
import pytest
from p2pcore.discovery.directory import Directory
from p2pcore.discovery.identity import Identity
from p2pcore.discovery.records import lookup_id, new_contact
from p2pcore.discovery.resolver import Publisher, ResolveError, Resolver, SeenStore
from disc_helpers import ENDPOINTS, T0, advance, mk_dir, setup


def test_publish_and_resolve():
    alice, contact, pub, dirs, res = setup()
    out = pub.publish(dirs, ENDPOINTS, T0 + 10)
    assert set(out.values()) == {"ok"}
    rec = res.resolve(dirs, T0 + 20)
    assert rec["id"] == alice.peer_id and rec["endpoints"] == ENDPOINTS


def test_stranger_without_contact_finds_nothing():
    alice, contact, pub, dirs, _ = setup()
    pub.publish(dirs, ENDPOINTS, T0 + 10)
    stranger_contact, _ = new_contact(alice)                  # right identity, wrong read_key
    with pytest.raises(ResolveError) as e:
        Resolver(stranger_contact).resolve(dirs, T0 + 20)
    assert e.value.reason == "not_found"


def test_directory_sees_only_opaque_ids_and_ciphertext():
    alice, contact, pub, dirs, _ = setup(1)
    pub.publish(dirs, ENDPOINTS, T0 + 10)
    d = dirs[0]
    assert len(d._e) == 2                                     # current + pre-published next epoch
    for lid, e in d._e.items():
        assert alice.peer_id not in lid and alice.peer_id not in str(e)
        assert b"mailbox" not in bytes.fromhex(e["blob"])
    pubs = {e["pub"] for e in d._e.values()}
    assert len(pubs) == 2                                     # per-epoch keys: not linkable across epochs


class Withholding(Directory):
    def get(self, lid, client="?"):
        return None


class Garbage(Directory):
    def get(self, lid, client="?"):
        return {"lid": lid, "blob": os.urandom(100).hex(), "seq": 10 ** 9, "exp": 0, "pub": "00" * 32, "pow": 0, "sig": ""}


def test_one_honest_directory_is_enough():
    alice, contact, pub, dirs, res = setup(1)
    honest = dirs[0]
    pub.publish([honest], ENDPOINTS, T0 + 10)
    mal = [Withholding(clock=lambda: T0), Garbage(clock=lambda: T0), honest]
    assert res.resolve(mal, T0 + 20)["id"] == alice.peer_id


def test_all_directories_malicious_fails_closed():
    alice, contact, pub, dirs, res = setup(1)
    pub.publish(dirs, ENDPOINTS, T0 + 10)
    with pytest.raises(ResolveError):
        res.resolve([Withholding(clock=lambda: T0), Garbage(clock=lambda: T0)], T0 + 20)


def test_rollback_to_older_valid_record_rejected():
    alice, contact, pub, dirs, res = setup(2)
    pub.publish([dirs[0]], {"mailbox": "old"}, T0 + 10)
    old_dir = dirs[0]
    pub.publish([dirs[1]], {"mailbox": "new"}, T0 + 100)
    assert res.resolve([dirs[1]], T0 + 110)["endpoints"]["mailbox"] == "new"
    with pytest.raises(ResolveError) as e:
        res.resolve([old_dir], T0 + 120)                       # malicious/stale directory serves the old one
    assert e.value.reason == "rollback"


def test_newest_valid_record_wins_across_directories():
    alice, contact, pub, dirs, res = setup(2)
    pub.publish([dirs[0]], {"mailbox": "v1"}, T0 + 10)
    pub.publish(dirs, {"mailbox": "v2"}, T0 + 60)
    assert res.resolve(dirs, T0 + 70)["endpoints"]["mailbox"] == "v2"


def test_rollback_protection_survives_restart(tmp_path):
    alice, contact, pub, dirs, _ = setup(2)
    pub.publish([dirs[0]], {"mailbox": "old"}, T0 + 10)
    pub.publish([dirs[1]], {"mailbox": "new"}, T0 + 100)
    path = str(tmp_path / "seen.json")
    Resolver(contact, SeenStore(path)).resolve([dirs[1]], T0 + 110)
    with pytest.raises(ResolveError):
        Resolver(contact, SeenStore(path)).resolve([dirs[0]], T0 + 120)


def test_expired_record_not_returned_and_epoch_boundary_works():
    alice, contact, pub, dirs, res = setup(1)
    pub.publish(dirs, ENDPOINTS, T0 + 3500, ttl=1800)          # published at the end of an epoch
    advance(dirs, T0 + 3700)
    assert res.resolve(dirs, T0 + 3700)["id"] == alice.peer_id  # found via previous/pre-published epoch
    advance(dirs, T0 + 3500 + 1700)
    with pytest.raises(ResolveError):
        Resolver(contact).resolve(dirs, T0 + 3500 + 1800 + 200)  # expired + skew


def test_malicious_contact_cannot_impersonate_alice():
    """Mallory holds Alice's read_key. She can publish at Alice's lookup id (if she gets there first)
    but resolvers reject her record: it is not signed by Alice's identity."""
    alice, contact, pub, dirs, res = setup(1)
    mallory = Identity()
    mpub = Publisher(mallory, contact, os.urandom(32))
    mpub.publish(dirs, {"mailbox": "http://evil"}, T0 + 5)
    with pytest.raises(ResolveError) as e:
        res.resolve(dirs, T0 + 10)
    assert e.value.reason == "not_found"
    assert any(err[2] == "wrong_identity" for err in e.value.detail)


def test_squatting_is_detected_by_the_owner():
    alice, contact, pub, dirs, res = setup(1)
    Publisher(Identity(), contact, os.urandom(32)).publish(dirs, {}, T0 + 1)   # squatter got there first
    out = pub.publish(dirs, ENDPOINTS, T0 + 10)
    assert "owner_mismatch" in out.values()                    # Alice learns the lid is taken -> rotate contact


def test_publisher_seq_is_monotonic_even_after_state_loss():
    alice, contact, pub, dirs, res = setup(1)
    pub.publish(dirs, ENDPOINTS, T0 + 10)
    s1 = pub.last_seq
    fresh = Publisher(alice, contact, pub.seed)                # restarted, lost last_seq
    fresh.publish(dirs, ENDPOINTS, T0 + 20)
    assert fresh.last_seq > s1
