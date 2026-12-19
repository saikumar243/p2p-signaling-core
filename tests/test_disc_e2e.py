"""Find -> meet privately -> connect: discovery feeds Stage 1 (mailbox) and Stage 2 (path)."""
import threading
from p2pcore.client.connection import CAPS, Connection
from p2pcore.client.session import Peer
from p2pcore.discovery.records import bootstrap_secret
from disc_helpers import setup


def test_resolve_then_handshake_then_connect(server, relay):
    import time
    mailbox_url, _ = server
    now = int(time.time()) // 3600 * 3600 + 10
    alice, contact, pub, dirs, res = setup(2, now)
    pub.publish(dirs, {"mailbox": mailbox_url, "relay": list(relay.address)}, now)
    rec = res.resolve(dirs, now + 5)                              # Bob: no secret beforehand, only the contact
    S, counter = bootstrap_secret(contact.read_key), rec["seq"]
    pa = Peer(rec["endpoints"]["mailbox"], S, counter, True, caps=CAPS)
    pb = Peer(rec["endpoints"]["mailbox"], S, counter, False, caps=CAPS)
    t = threading.Thread(target=pb.handshake); t.start(); pa.handshake(); t.join()
    a = Connection(pa, relay_addr=tuple(rec["endpoints"]["relay"]))
    b = Connection(pb)
    out = {}
    tb = threading.Thread(target=lambda: out.update(b=b.establish(direct_timeout=1.0)))
    tb.start(); out["a"] = a.establish(direct_timeout=1.0); tb.join()
    a.send(b"found you"); assert b.recv() == b"found you"
    a.close(); b.close()
