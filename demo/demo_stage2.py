"""Run: python demo/demo_stage2.py
Scenario 1: direct path works. Scenario 2: direct path blocked -> relay fallback.
Then the relay's view is printed: only opaque, authenticated packets."""
import os
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from p2pcore.client.connection import CAPS, Connection
from p2pcore.client.session import Peer
from p2pcore.net.relay import UDPRelay
from p2pcore.server.mailbox import serve

srv, _ = serve("127.0.0.1", 0)
url = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()
relay = UDPRelay(record=True).start()


def run(label, block_direct, counter):
    S = os.urandom(32)
    pa, pb = Peer(url, S, counter, True, caps=CAPS), Peer(url, S, counter, False, caps=CAPS)
    t = threading.Thread(target=pb.handshake); t.start(); pa.handshake(); t.join()
    f = (lambda dest: False) if block_direct else None   # simulated NAT/firewall
    a, b = Connection(pa, relay_addr=relay.address, send_filter=f), Connection(pb, send_filter=f)
    res = {}
    tb = threading.Thread(target=lambda: res.update(b=b.establish(direct_timeout=0.7)))
    tb.start(); res["a"] = a.establish(direct_timeout=0.7); tb.join()
    a.send(b"hello from Alice"); got = b.recv()
    print(f"[{label}] path A={res['a']} B={res['b']}  Bob received: {got.decode()!r}")
    a.close(); b.close()


run("direct reachable", False, 1)
n_before = len(relay.seen)
run("direct blocked  ", True, 2)
print(f"[relay view] forwarded {len(relay.seen) - n_before} packets; sample (hex): "
      f"{relay.seen[-1][2][:24].hex()}...  (header + ciphertext, no plaintext)")
relay.stop(); srv.shutdown()
