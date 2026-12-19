from p2pcore.discovery.directory import Directory
from p2pcore.discovery.identity import Identity
from p2pcore.discovery.records import new_contact
from p2pcore.discovery.resolver import Publisher, Resolver, SeenStore

T0 = 1_800_000_000          # a multiple of 3600: start of an epoch
ENDPOINTS = {"mailbox": "http://127.0.0.1:1", "relay": ["127.0.0.1", 3478]}


def mk_dir(now=T0, **kw):
    t = [now]
    kw.setdefault("base_bits", 8)
    d = Directory(clock=lambda: t[0], **kw)
    d.t = t
    return d


def setup(n_dirs=2, now=T0):
    alice = Identity()
    contact, seed = new_contact(alice)
    dirs = [mk_dir(now) for _ in range(n_dirs)]
    return alice, contact, Publisher(alice, contact, seed), dirs, Resolver(contact, SeenStore())


def advance(dirs, now):
    for d in dirs:
        d.t[0] = now
