"""Thin wrapper over Noise_NNpsk0_25519_ChaChaPoly_SHA256.

Authentication = knowledge of the PSK (derived from the shared secret S).
Forward secrecy = ephemeral X25519 keys. The prologue binds the session counter
and protocol version, so a transcript from another session fails to verify.
Wire frames are padded to BLOB_SIZE: 2-byte length || data || zeros.
"""
from noise.connection import NoiseConnection

from .kdf import handshake_psk

PROTOCOL = b"Noise_NNpsk0_25519_ChaChaPoly_SHA256"
BLOB_SIZE = 1024
MAX_PLAINTEXT = BLOB_SIZE - 2 - 16 - 8  # length prefix, AEAD tag, slack


def pad(data: bytes) -> bytes:
    if len(data) > BLOB_SIZE - 2:
        raise ValueError("message too large")
    return len(data).to_bytes(2, "big") + data + b"\x00" * (BLOB_SIZE - 2 - len(data))


def unpad(blob: bytes) -> bytes:
    if len(blob) != BLOB_SIZE:
        raise ValueError("bad frame size")
    n = int.from_bytes(blob[:2], "big")
    if n > BLOB_SIZE - 2:
        raise ValueError("bad frame length")
    return blob[2:2 + n]


class NoiseSession:
    def __init__(self, secret: bytes, session_counter: int, initiator: bool, caps: bytes = b""):
        self.initiator = initiator
        self.n = NoiseConnection.from_name(PROTOCOL)
        self.n.set_psks(handshake_psk(secret, session_counter))
        prologue = b"p2pcore-v0|" + str(session_counter).encode()
        if caps:
            prologue += b"|" + caps  # both sides must agree: no silent downgrade
        self.n.set_prologue(prologue)
        (self.n.set_as_initiator if initiator else self.n.set_as_responder)()
        self.n.start_handshake()

    # handshake (2 messages)
    def write_handshake(self) -> bytes:
        return pad(self.n.write_message())

    def read_handshake(self, blob: bytes):
        self.n.read_message(unpad(blob))

    @property
    def established(self) -> bool:
        return self.n.handshake_finished

    # transport
    def encrypt(self, plaintext: bytes) -> bytes:
        if len(plaintext) > MAX_PLAINTEXT:
            raise ValueError("plaintext too large")
        return pad(self.n.encrypt(plaintext))

    def decrypt(self, blob: bytes) -> bytes:
        return self.n.decrypt(unpad(blob))
