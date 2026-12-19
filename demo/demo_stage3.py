"""Run: python demo/demo_stage3.py   (find -> meet privately -> connect, with hostile directories)."""
import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from p2pcore.client.connection import CAPS, Connection
from p2pcore.client.session import Peer
from p2pcore.discovery.directory import Directory
from p2pcore.discovery.identity import Identity
from p2pcore.discovery.records import bootstrap_secret, new_contact
from p2pcore.discovery.resolver import Publisher, ResolveError, Resolver, SeenStore
from p2pcore.net.relay import UDPRelay
from p2pcore.server.mailbox import serve

now = int(time.time()) // 3600 * 3600 + 10
srv, _ = serve("127.0.0.1", 0)
url = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()
relay = UDPRelay().start()


class Liar(Directory):          # a malicious directory: pretends nothing exists
    def get(self, lid, client="?"):
        return None


alice = Identity()
contact, seed = new_contact(alice)           # Alice hands `contact` to Bob out of band (QR)
honest, d2 = Directory(base_bits=10), Liar()
print(f"[alice] peer_id {alice.peer_id[:16]}...  (hash of her public key; nobody can fake it)")
out = Publisher(alice, contact, seed).publish([honest], {"mailbox": url, "relay": list(relay.address)}, now)
print(f"[alice] published encrypted record to a directory: {sorted(set(out.values()))}")
lids = list(honest._e)
print(f"[directory sees] {len(lids)} random-looking ids like {lids[0][:16]}... + ciphertext. No identity, no endpoints.")

bob = Resolver(contact, SeenStore())
rec = bob.resolve([d2, honest], now + 5)
print(f"[bob] asked a lying directory and an honest one -> got Alice's verified record (seq {rec['seq']})")

try:
    Resolver(new_contact(alice)[0]).resolve([honest], now + 5)
except ResolveError as e:
    print(f"[stranger] without the contact key -> {e.reason}")

S, ctr = bootstrap_secret(contact.read_key), rec["seq"]
pa, pb = (Peer(rec["endpoints"]["mailbox"], S, ctr, i, caps=CAPS) for i in (True, False))
t = threading.Thread(target=pb.handshake); t.start(); pa.handshake(); t.join()
a, b = Connection(pa, relay_addr=tuple(rec["endpoints"]["relay"])), Connection(pb)
res = {}
tb = threading.Thread(target=lambda: res.update(b=b.establish(direct_timeout=0.7))); tb.start()
res["a"] = a.establish(direct_timeout=0.7); tb.join()
a.send(b"found you"); print(f"[connect] path={res['a']}  Bob received: {b.recv().decode()!r}")
a.close(); b.close(); relay.stop(); srv.shutdown()
