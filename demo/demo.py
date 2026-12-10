"""Run: python demo/demo.py   (starts a local mailbox server, two peers meet)."""
import os
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from p2pcore.client.session import Peer
from p2pcore.server.mailbox import serve

srv, store = serve("127.0.0.1", 0)
url = f"http://127.0.0.1:{srv.server_address[1]}"
threading.Thread(target=srv.serve_forever, daemon=True).start()

S = os.urandom(32)  # in real use: shared out of band (QR code, in person)
COUNTER = 1
alice = Peer(url, S, COUNTER, initiator=True)
bob = Peer(url, S, COUNTER, initiator=False)

t = threading.Thread(target=bob.handshake)
t.start()
alice.handshake()
t.join()
print("[+] Noise handshake complete via untrusted mailbox")

alice.send(b'{"sdp": "v=0 ... a=candidate:1 udp 2122260223 203.0.113.7 54321"}')
print("[bob received]", bob.recv().decode())
print("[server saw] only 1024-byte opaque blobs under random-looking IDs:")
print("   ", alice.out_id[:16] + "...", alice.in_id[:16] + "...")
srv.shutdown()
