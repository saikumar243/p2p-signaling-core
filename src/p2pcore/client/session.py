"""Client: derive mailbox IDs, run the Noise handshake through the mailbox
server, then exchange encrypted signaling payloads (e.g. SDP / ICE candidates)."""
import time
import urllib.error
import urllib.request

from ..crypto.kdf import mailbox_id
from ..crypto.noise import NoiseSession


class MailboxClient:
    def __init__(self, base_url):
        self.base = base_url.rstrip("/")

    def put(self, mid, blob):
        req = urllib.request.Request(f"{self.base}/m/{mid}", data=blob, method="PUT")
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status

    def get(self, mid):
        try:
            with urllib.request.urlopen(f"{self.base}/m/{mid}", timeout=5) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def wait(self, mid, timeout=10.0, interval=0.1):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            blob = self.get(mid)
            if blob is not None:
                return blob
            time.sleep(interval)
        raise TimeoutError("no message in mailbox")


class Peer:
    def __init__(self, base_url, secret: bytes, session_counter: int, initiator: bool, caps: bytes = b""):
        self.mb = MailboxClient(base_url)
        self.initiator = initiator
        self.caps = caps
        self.session_counter = session_counter
        self.ns = NoiseSession(secret, session_counter, initiator, caps)
        out, inn = ("i2r", "r2i") if initiator else ("r2i", "i2r")
        self.out_id = mailbox_id(secret, out, session_counter)
        self.in_id = mailbox_id(secret, inn, session_counter)

    def handshake(self, timeout=10.0):
        if self.initiator:
            self.mb.put(self.out_id, self.ns.write_handshake())
            self.ns.read_handshake(self.mb.wait(self.in_id, timeout))
        else:
            self.ns.read_handshake(self.mb.wait(self.in_id, timeout))
            self.mb.put(self.out_id, self.ns.write_handshake())
        assert self.ns.established

    def send(self, payload: bytes):
        self.mb.put(self.out_id, self.ns.encrypt(payload))

    def recv(self, timeout=10.0) -> bytes:
        return self.ns.decrypt(self.mb.wait(self.in_id, timeout))
