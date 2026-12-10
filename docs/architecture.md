# Architecture

| Component | File | Role |
|---|---|---|
| KDF | `crypto/kdf.py` | HKDF-SHA256: mailbox IDs (per direction, per session) and the Noise PSK, domain-separated by `info` |
| Noise wrapper | `crypto/noise.py` | `Noise_NNpsk0_25519_ChaChaPoly_SHA256`, prologue binds version + session counter, pads frames to 1024 bytes |
| Mailbox server | `server/mailbox.py` | Stdlib HTTP store-and-forward; `PUT/GET /m/<64 hex>` |
| Client | `client/session.py` | `Peer` runs the handshake and exchanges encrypted payloads |

## Design choices
- **Why NNpsk0?** The shared secret provides authentication; ephemeral keys provide forward secrecy. No static keys means nothing long-term to link users across sessions.
- **Why separate mailbox per direction?** Avoids a peer reading its own message and keeps each mailbox a simple queue.
- **Why HTTP?** Easy to run, test, and put behind TLS or Tor. Swap for WebSocket later.
- **Why stdlib server?** Zero dependencies, easy to audit; this is not a performance project.

## Wire format
`frame = len(2 bytes, big endian) || noise_message || zero padding` up to exactly 1024 bytes.
