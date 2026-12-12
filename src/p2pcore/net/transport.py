"""UDP data plane with direct-first connection and authenticated relay fallback.

State machine (per peer):  DIRECT --(probe fails)--> RELAY --(probe succeeds)--> DIRECT
Every path change is a SWITCH packet: AEAD-authenticated with the session-derived
key, carrying a strictly increasing epoch, and covered by the replay window.
"""
import os
import queue
import socket
import threading
import time

from ..crypto.pathkeys import (P_DIRECT, P_RELAY, RELAY_HELLO, T_DATA, T_PROBE, T_PROBE_ACK,
                               T_SWITCH, T_SWITCH_ACK)


class PathTransport:
    def __init__(self, keys, relay_addr=None, bind_host="127.0.0.1", advertise_host=None,
                 send_filter=None):
        self.keys = keys
        self.relay_addr = tuple(relay_addr) if relay_addr else None
        self.send_filter = send_filter    # fn(dest)->bool; False drops. Simulates NAT/firewall.
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_host, 0))
        self.sock.settimeout(0.1)
        self.local_addr = (advertise_host or bind_host, self.sock.getsockname()[1])
        self.candidates, self.direct_addr = [], None
        self.path, self.epoch = P_DIRECT, 0
        self._direct_ok = threading.Event()
        self._nonces = set()
        self._pending = None
        self._acked = threading.Event()
        self._inbox = queue.Queue()
        self._tx_lock, self._state = threading.Lock(), threading.Lock()
        self._run = True
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    # ---------- public API ----------
    @property
    def path_name(self):
        return "direct" if self.path == P_DIRECT else "relay"

    def set_candidates(self, cands):
        self.candidates = [tuple(c) for c in cands[:4]]

    def connect(self, direct_timeout=1.5, switch_timeout=5.0):
        """Try direct; otherwise fall back to the relay with an authenticated switch."""
        if self._probe(direct_timeout, abort_on_switch=True):
            return "direct"
        if self.relay_addr is None:
            raise ConnectionError("direct path failed and no relay configured")
        self._hello()
        if self.epoch > 0 and self.path == P_RELAY:   # peer already switched us
            return "relay"
        self._switch(P_RELAY, switch_timeout)
        return "relay"

    def upgrade_to_direct(self, timeout=2.0, switch_timeout=3.0):
        """While on the relay, keep probing; migrate back if a direct path appears."""
        if self.path == P_DIRECT:
            return True
        if not self._probe(timeout, abort_on_switch=False):
            return False
        self._switch(P_DIRECT, switch_timeout)
        return True

    def send(self, data: bytes):
        self._tx(T_DATA, self.path, data)

    def recv(self, timeout=5.0) -> bytes:
        try:
            return self._inbox.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError("no data")

    def close(self):
        self._run = False
        self._t.join(1)
        self.sock.close()

    # ---------- internals ----------
    def _hello(self):
        if self.relay_addr:
            try:
                self.sock.sendto(bytes([RELAY_HELLO]) + self.keys.relay_id, self.relay_addr)
            except OSError:
                pass

    def _tx(self, ptype, path, payload=b"", dest=None, epoch=None):
        with self._tx_lock:
            pkt = self.keys.seal(ptype, path, self.epoch if epoch is None else epoch, payload)
        if path == P_RELAY:
            dest = self.relay_addr
        else:
            dest = dest or self.direct_addr
            if dest is not None and self.send_filter and not self.send_filter(dest):
                return
        if dest is None:
            return
        try:
            self.sock.sendto(pkt, dest)
        except OSError:
            pass

    def _probe(self, timeout, abort_on_switch):
        self._direct_ok.clear()
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self._direct_ok.is_set():
                return True
            if abort_on_switch and self.epoch > 0:
                return False
            nonce = os.urandom(8)
            self._nonces.add(nonce)
            for c in ([self.direct_addr] if self.direct_addr else self.candidates):
                self._tx(T_PROBE, P_DIRECT, nonce, dest=c)
            self._direct_ok.wait(0.1)
        return self._direct_ok.is_set()

    def _switch(self, target, timeout):
        with self._state:
            epoch = self.epoch + 1
            self._pending = (epoch, target)
            self._acked.clear()
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.epoch >= epoch and self.path == target:   # peer switched us concurrently
                return
            if target == P_RELAY:
                self._hello()
            self._tx(T_SWITCH, target, bytes([target]), epoch=epoch)
            if self._acked.wait(0.15):
                return
        raise ConnectionError("path switch was not acknowledged")

    def _apply(self, epoch, target):
        with self._state:
            if epoch > self.epoch:
                self.epoch, self.path = epoch, target
                return True
            return epoch == self.epoch and target == self.path

    def _loop(self):
        while self._run:
            try:
                data, src = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            r = self.keys.open(data)      # authenticate FIRST, then replay-check
            if r is None:
                continue
            ptype, path, epoch, _seq, payload = r
            if ptype == T_DATA:
                self._inbox.put(payload)
            elif ptype == T_PROBE and path == P_DIRECT:
                if self.direct_addr is None:
                    self.direct_addr = src             # peer-reflexive learning
                self._tx(T_PROBE_ACK, P_DIRECT, payload, dest=src)
            elif ptype == T_PROBE_ACK and path == P_DIRECT and payload in self._nonces:
                self.direct_addr = src
                self._direct_ok.set()
            elif ptype == T_SWITCH and len(payload) == 1 and payload[0] in (P_DIRECT, P_RELAY):
                target = payload[0]
                if self._apply(epoch, target):         # stale/older epochs are ignored
                    if target == P_RELAY:
                        self._hello()
                    self._tx(T_SWITCH_ACK, target, payload, dest=src, epoch=epoch)
            elif ptype == T_SWITCH_ACK and len(payload) == 1 and self._pending == (epoch, payload[0]):
                self._apply(epoch, payload[0])
                self._acked.set()
