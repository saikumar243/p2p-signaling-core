"""Untrusted UDP relay (TURN-like, but minimal).

Peers register with `0xA5 || relay_id(16)`. The relay then forwards every other
datagram from one registered address to the other. It cannot read, forge, or
(undetectably) modify traffic: payloads are end-to-end AEAD packets.
Standard library only. `on_forward` lets tests turn it into an active attacker.
"""
import socket
import threading
import time

from ..crypto.pathkeys import RELAY_HELLO

MAX_DGRAM = 1500


class UDPRelay:
    def __init__(self, host="127.0.0.1", port=0, idle_ttl=60.0, max_sessions=1000,
                 on_forward=None, record=False):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(0.2)
        self.address = self.sock.getsockname()
        self.idle_ttl, self.max_sessions = idle_ttl, max_sessions
        self.on_forward = on_forward          # fn(data, src, dst) -> list[bytes]
        self.record, self.seen = record, []   # seen: (src, dst, data)
        self._sessions = {}                   # relay_id -> [addr, addr]
        self._by_addr = {}                    # addr -> relay_id
        self._last = {}                       # relay_id -> last activity
        self._run = False
        self._t = None

    def start(self):
        self._run = True
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()
        return self

    def stop(self):
        self._run = False
        if self._t:
            self._t.join(1)
        self.sock.close()

    def _purge(self, now):
        for rid in [r for r, t in self._last.items() if now - t > self.idle_ttl]:
            for a in self._sessions.pop(rid, []):
                self._by_addr.pop(a, None)
            self._last.pop(rid, None)

    def _register(self, rid, addr, now):
        if addr in self._by_addr:
            return
        if rid not in self._sessions:
            if len(self._sessions) >= self.max_sessions:
                return
            self._sessions[rid] = []
        if len(self._sessions[rid]) < 2:      # first two registrants win; extras ignored
            self._sessions[rid].append(addr)
            self._by_addr[addr] = rid
        self._last[rid] = now

    def _loop(self):
        while self._run:
            try:
                data, src = self.sock.recvfrom(MAX_DGRAM + 1)
            except socket.timeout:
                self._purge(time.monotonic())
                continue
            except OSError:
                return
            now = time.monotonic()
            if len(data) > MAX_DGRAM:
                continue
            if len(data) == 17 and data[0] == RELAY_HELLO:
                self._register(data[1:], src, now)
                continue
            rid = self._by_addr.get(src)
            if rid is None:
                continue
            others = [a for a in self._sessions[rid] if a != src]
            if not others:
                continue
            self._last[rid] = now
            out = self.on_forward(data, src, others[0]) if self.on_forward else [data]
            for d in out:
                if self.record:
                    self.seen.append((src, others[0], d))
                try:
                    self.sock.sendto(d, others[0])
                except OSError:
                    pass


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=3478)
    a = ap.parse_args()
    r = UDPRelay(a.host, a.port).start()
    print(f"UDP relay on {r.address} (untrusted by design). Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        r.stop()
