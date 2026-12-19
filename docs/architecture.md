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

---

# Stage 2 components

| Component | File | Role |
|---|---|---|
| Path keys / packets | `crypto/pathkeys.py` | HKDF per-direction keys, ChaCha20-Poly1305 packet seal/open, sliding replay window |
| Relay | `net/relay.py` | Untrusted UDP forwarder keyed by `relay_id`; max 2 endpoints per session; idle expiry; test hook `on_forward` |
| Transport | `net/transport.py` | Probe, fallback, authenticated switch, upgrade back; receive thread |
| Connection | `client/connection.py` | Bootstraps path keys over the Stage 1 Noise channel, then runs the transport |

Protocol details: [path-switch.md](path-switch.md).

## Design choices
- **Secret delivered inside Noise, not derived from the handshake hash.** Keeps the Noise library behind a small interface and works with any Noise implementation.
- **Separate key per direction and one sequence space across paths.** Prevents reflection and nonce reuse, and makes replay across paths impossible.
- **Receiving is path-agnostic.** A switch only changes where each side sends, so there is no "wrong path" window where valid packets are lost.
- **Threads + blocking sockets.** Simple and deterministic for a prototype; async is an easy later port.
- **Simulated NAT via `send_filter`.** Tests and demo drop direct traffic deterministically, so anyone can reproduce the fallback without special network setups.

---

# Stage 3 components (`src/p2pcore/discovery/`)

| Module | Role |
|---|---|
| `identity.py` | Ed25519 identity, `peer_id = H(pub)`, signature verification |
| `records.py` | Contact, per-epoch ids/keys, signed record, seal/open with all validation checks |
| `pow.py` | Hashcash-style stamp |
| `directory.py` | Untrusted in-process directory with ownership, monotonic seq, PoW, rate limits, caps, expiry |
| `resolver.py` | `Publisher` (publish + pre-publish), `Resolver` (multi-directory, rollback floor), `SeenStore` |

Protocol details: [discovery.md](discovery.md).

## Design choices
- **Capability-gated lookup instead of a global namespace.** Without the contact you cannot even compute where to look, which removes enumeration and makes spam targeting hard. The price is that discovery is for people you share a contact with.
- **Two signatures with different jobs.** The inner (identity) signature authenticates *Alice* to resolvers; the outer (epoch key) signature authenticates *ownership of an entry* to the directory without revealing her identity.
- **Epoch-derived ids and ownership keys** prevent long-term tracking by the directory (Tor v3 onion services use the same idea with key blinding).
- **Plug into earlier stages:** records carry the mailbox and relay endpoints, and the contact yields the Stage 1 secret.
