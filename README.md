# p2p-signaling-core

![tests](https://github.com/saikumar243/p2p-signaling-core/actions/workflows/ci.yml/badge.svg)

> ⚠️ **Experimental research prototype. Not audited. Do not use to protect anything important.**

Private rendezvous for peer-to-peer apps: two peers use an **untrusted mailbox server** to
exchange signaling data (SDP / ICE candidates) while the server learns as little as possible
about **who is connecting to whom**.

**Status:** Stage 1 (private rendezvous). Planned: relay fallback with authenticated path switch (Stage 2),
self-certifying identities and signed location records (Stage 3). See [roadmap](#roadmap).

## How it works

1. Alice and Bob share a secret `S` once, out of band (QR code, in person).
2. For each session counter, both derive two random-looking mailbox IDs with HKDF (one per direction) and a per-session PSK.
3. They run a `Noise_NNpsk0_25519_ChaChaPoly_SHA256` handshake by dropping padded 1 KB blobs into those mailboxes.
4. Signaling payloads are then sent as encrypted, padded, fixed-size blobs.

```mermaid
sequenceDiagram
    participant A as Alice
    participant M as Mailbox (untrusted)
    participant B as Bob
    A->>M: PUT id(i2r, n): Noise msg 1 (padded)
    B->>M: GET id(i2r, n)
    B->>M: PUT id(r2i, n): Noise msg 2 (padded)
    A->>M: GET id(r2i, n)
    Note over A,B: session keys established
    A->>M: PUT encrypted SDP/ICE
    B->>M: GET encrypted SDP/ICE
```

The server enforces: fixed 1024-byte blobs, 5 min TTL, delete-on-read, per-mailbox cap, per-IP rate limit, no payload or path logging.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python demo/demo_stage3.py   # find -> meet privately -> connect
pytest                     # 66 tests: KDF, mailbox rules, replay, tamper
python -m p2pcore.server.mailbox --port 8080   # run the server alone
```

## What the server still sees

Client IP addresses, timing, the fact that two clients used the same mailbox, and approximate
volume. It can also drop messages (denial of service). Details in [docs/threat-model.md](docs/threat-model.md).

## Docs

- [Threat model](docs/threat-model.md)
- [Architecture](docs/architecture.md)
- [Message flows](docs/message-flows.md)
- [Tradeoffs and limitations](docs/tradeoffs.md)
- [References](docs/references.md)
- [Discovery](docs/discovery.md)

## Roadmap

- [x] Stage 1: private rendezvous, replay/tamper tests
- [x] Stage 2: direct attempt, then relay fallback with authenticated, replay-safe path switch
- [x] Stage 3: self-certifying identities, signed expiring location records
- [ ] Companion repo: offline invitations and device recovery

## License

MIT. See [LICENSE](LICENSE).
