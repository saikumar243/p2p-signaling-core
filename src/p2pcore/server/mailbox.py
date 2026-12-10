"""Dumb, untrusted store-and-forward mailbox server.

Rules: fixed-size blobs only, TTL, delete-on-read, per-mailbox cap, per-IP
rate limit, no payload logging, no accounts. Standard library only.
"""
import re
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BLOB_SIZE = 1024
ID_RE = re.compile(r"^/m/([0-9a-f]{64})$")


class MailboxStore:
    def __init__(self, ttl=300, max_per_mailbox=8, max_mailboxes=10000,
                 rate_limit=60, rate_window=60, clock=time.monotonic):
        self.ttl, self.max_per_mailbox, self.max_mailboxes = ttl, max_per_mailbox, max_mailboxes
        self.rate_limit, self.rate_window, self.clock = rate_limit, rate_window, clock
        self._boxes = {}
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def _purge(self, now):
        for k in list(self._boxes):
            self._boxes[k] = deque((t, b) for t, b in self._boxes[k] if now - t < self.ttl)
            if not self._boxes[k]:
                del self._boxes[k]

    def allow(self, client):
        now = self.clock()
        with self._lock:
            q = self._hits[client]
            while q and now - q[0] > self.rate_window:
                q.popleft()
            if len(q) >= self.rate_limit:
                return False
            q.append(now)
            return True

    def put(self, mid, blob):
        """Returns status code."""
        if len(blob) != BLOB_SIZE:
            return 400
        now = self.clock()
        with self._lock:
            self._purge(now)
            if mid not in self._boxes and len(self._boxes) >= self.max_mailboxes:
                return 507
            box = self._boxes.setdefault(mid, deque())
            if len(box) >= self.max_per_mailbox:
                return 429
            box.append((now, blob))
            return 204

    def get(self, mid):
        """Pop the oldest message (delete-on-read). None if empty."""
        with self._lock:
            self._purge(self.clock())
            box = self._boxes.get(mid)
            if not box:
                return None
            _, blob = box.popleft()
            if not box:
                del self._boxes[mid]
            return blob


def make_handler(store):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # never log paths or payloads
            pass

        def _reply(self, code, body=b""):
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _mid(self):
            m = ID_RE.match(self.path)
            return m.group(1) if m else None

        def do_PUT(self):
            mid = self._mid()
            if not mid:
                return self._reply(404)
            if not store.allow(self.client_address[0]):
                return self._reply(429)
            n = int(self.headers.get("Content-Length", 0))
            if n != BLOB_SIZE:
                return self._reply(400)
            self._reply(store.put(mid, self.rfile.read(n)))

        def do_GET(self):
            mid = self._mid()
            if not mid:
                return self._reply(404)
            if not store.allow(self.client_address[0]):
                return self._reply(429)
            blob = store.get(mid)
            self._reply(200, blob) if blob else self._reply(404)
    return H


def serve(host="127.0.0.1", port=8080, store=None):
    store = store or MailboxStore()
    return ThreadingHTTPServer((host, port), make_handler(store)), store


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    srv, _ = serve(a.host, a.port)
    print(f"mailbox server on {a.host}:{a.port} (untrusted by design)")
    srv.serve_forever()
