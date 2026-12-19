import hashlib
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from p2pcore.discovery import pow as powmod
from p2pcore.discovery.directory import Directory, DirectoryError, envelope_sig_input
from disc_helpers import T0, mk_dir


def env(lid="ab" * 32, sk=None, seq=1, exp=T0 + 1800, blob=b"x" * 40, bits=8, sign=True):
    sk = sk or Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes_raw()
    e = {"lid": lid, "pub": pub.hex(), "seq": seq, "exp": exp, "blob": blob.hex(),
         "pow": powmod.mine(lid, pub, bits) if bits else 0}
    e["sig"] = (sk.sign(envelope_sig_input(e)) if sign else b"\x00" * 64).hex()
    return e, sk


def code(fn):
    with pytest.raises(DirectoryError) as e:
        fn()
    return e.value.reason


def test_valid_put_and_get():
    d = mk_dir(); e, _ = env(); d.put(e)
    assert d.get(e["lid"])["blob"] == e["blob"]
    assert d.get("00" * 32) is None


def test_bad_signature_and_format_rejected():
    d = mk_dir()
    assert code(lambda: d.put(env(sign=False)[0])) == "bad_signature"
    assert code(lambda: d.put({"lid": "zz"})) == "bad_format"


def test_ownership_cannot_be_squatted_or_overwritten_by_another_key():
    d = mk_dir(); e1, _ = env(); d.put(e1)
    e2, _ = env(seq=2)                                        # same lid, different key
    assert code(lambda: d.put(e2)) == "owner_mismatch"


def test_old_envelope_replay_rejected_newer_accepted():
    d = mk_dir(); e1, sk = env(seq=5); d.put(e1)
    assert code(lambda: d.put(e1)) == "stale_seq"
    old, _ = env(sk=sk, seq=3)
    assert code(lambda: d.put(old)) == "stale_seq"
    d.put(env(sk=sk, seq=6)[0])


def test_proof_of_work_required_for_new_entries_only():
    d = mk_dir(base_bits=10)
    assert code(lambda: d.put(env(bits=0)[0])) == "pow_required"
    e, sk = env(bits=10); d.put(e)
    d.put(env(sk=sk, seq=2, bits=0)[0])                        # update needs no PoW


def test_difficulty_rises_as_table_fills():
    d = mk_dir(max_entries=10, base_bits=4, extra_bits=8)
    low = d.required_bits()
    for i in range(8):
        e, _ = env(lid=hashlib.sha256(bytes([i])).hexdigest(), bits=d.required_bits()); d.put(e)
    assert d.required_bits() > low


def test_global_cap():
    d = mk_dir(max_entries=2, base_bits=0, extra_bits=0)
    for i in range(2):
        d.put(env(lid=hashlib.sha256(bytes([i])).hexdigest(), bits=0)[0])
    assert code(lambda: d.put(env(lid="cd" * 32, bits=0)[0])) == "full"


def test_size_expiry_and_rate_limits():
    d = mk_dir(max_blob=50, rate_limit=5)
    assert code(lambda: d.put(env(blob=b"y" * 100)[0])) == "too_large"
    assert code(lambda: d.put(env(exp=T0 - 1)[0])) == "bad_expiry"
    assert code(lambda: d.put(env(exp=T0 + 10 ** 7)[0])) == "bad_expiry"
    d2 = mk_dir(rate_limit=3)
    for _ in range(3):
        d2.get("00" * 32, client="spammer")
    assert code(lambda: d2.get("00" * 32, client="spammer")) == "rate_limited"
    d2.get("00" * 32, client="someone-else")                  # others unaffected


def test_entries_expire():
    d = mk_dir(); e, _ = env(exp=T0 + 100); d.put(e)
    d.t[0] = T0 + 200
    assert d.get(e["lid"]) is None
