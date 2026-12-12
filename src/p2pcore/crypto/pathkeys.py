"""Data-plane keys, packet format, and replay window (Stage 2).

Packet = header(13 bytes, authenticated as AAD) || ChaCha20-Poly1305 ciphertext.
  header = ver(1) | type(1) | path(1) | epoch(2) | seq(8)
One key per direction; `seq` is a single counter per direction shared by ALL paths,
so a packet replayed on a different path is still caught by the replay window.
"""
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .kdf import derive

VERSION = 2
HDR = struct.Struct("!BBBHQ")
HDR_LEN = HDR.size  # 13

T_DATA, T_PROBE, T_PROBE_ACK, T_SWITCH, T_SWITCH_ACK = range(5)
P_DIRECT, P_RELAY = 0, 1
RELAY_HELLO = 0xA5  # first byte of a relay registration packet (never equals VERSION)
MAX_PAYLOAD = 1200


class ReplayWindow:
    """Sliding-window anti-replay (RFC 4303 style), 64 packets wide."""

    def __init__(self, size: int = 64):
        self.size, self.max, self.mask = size, -1, 0

    def check_and_update(self, seq: int) -> bool:
        """True if `seq` is fresh. Call ONLY after the packet authenticated."""
        if seq > self.max:
            shift = seq - self.max
            self.mask = (((self.mask << shift) | 1) & ((1 << self.size) - 1)) if shift < self.size else 1
            self.max = seq
            return True
        off = self.max - seq
        if off >= self.size or (self.mask >> off) & 1:
            return False
        self.mask |= 1 << off
        return True


class PathKeys:
    def __init__(self, path_secret: bytes, session_counter: int, initiator: bool):
        c = b"|" + str(session_counter).encode()
        k_i2r = derive(path_secret, b"path|data|i2r" + c)
        k_r2i = derive(path_secret, b"path|data|r2i" + c)
        send, recv = (k_i2r, k_r2i) if initiator else (k_r2i, k_i2r)
        self._send, self._recv = ChaCha20Poly1305(send), ChaCha20Poly1305(recv)
        self.relay_id = derive(path_secret, b"path|relay-id" + c, 16)
        self._seq = 0
        self.window = ReplayWindow()

    def seal(self, ptype: int, path: int, epoch: int, payload: bytes = b"") -> bytes:
        if len(payload) > MAX_PAYLOAD:
            raise ValueError("payload too large")
        seq, self._seq = self._seq, self._seq + 1
        hdr = HDR.pack(VERSION, ptype, path, epoch, seq)
        return hdr + self._send.encrypt(b"\x00" * 4 + struct.pack("!Q", seq), payload, hdr)

    def open(self, packet: bytes):
        """Authenticate, then replay-check. Returns (type, path, epoch, seq, payload) or None."""
        if len(packet) < HDR_LEN + 16 or packet[0] != VERSION:
            return None
        hdr = packet[:HDR_LEN]
        ver, ptype, path, epoch, seq = HDR.unpack(hdr)
        try:
            payload = self._recv.decrypt(b"\x00" * 4 + struct.pack("!Q", seq), packet[HDR_LEN:], hdr)
        except InvalidTag:
            return None
        if not self.window.check_and_update(seq):
            return None
        return ptype, path, epoch, seq, payload
