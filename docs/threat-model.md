# Threat model (Stage 1)

## Assets
1. Confidentiality and integrity of signaling content (IPs, ICE candidates).
2. Relationship privacy: who is connecting to whom.

## Adversaries
| ID | Adversary | Capabilities |
|---|---|---|
| A1 | Malicious mailbox operator | Reads, drops, delays, replays, reorders, modifies stored blobs; injects blobs |
| A2 | Network observer | Sees traffic between clients and server (TLS recommended on top) |
| A3 | Mailbox scanner | Guesses or enumerates mailbox IDs |

## Protections
| Goal | Mechanism | Tested in |
|---|---|---|
| Content confidentiality / integrity | Noise AEAD (ChaChaPoly) | `test_tamper.py` |
| Peer authentication | PSK derived from shared secret S | `test_tamper.py::test_wrong_secret...` |
| Session unlinkability to server | Mailbox IDs rotate per session counter | `test_kdf.py` |
| Replay rejection | Noise nonce counters; prologue binds session counter | `test_replay.py` |
| Scanner resistance | 256-bit IDs; rate limit; delete-on-read; TTL | `test_mailbox_privacy.py` |
| Size-based leakage | Fixed 1024-byte frames | `test_mailbox_privacy.py` |

## Visible metadata (and why)
- **Client IP addresses**: the server must talk to clients. Mitigate by using Tor/VPN (out of scope).
- **Timing**: when blobs are put/got. Polling interval and jitter could reduce it; not implemented.
- **Co-access of a mailbox**: two IPs touching the same ID reveals they communicate in that session.
- **Rough message count per session.**

## Not protected
- Denial of service: the server can drop messages.
- Compromised endpoint or leaked secret S (no post-compromise recovery in Stage 1).
- Global traffic analysis.
- Session counter synchronization: both peers must agree on the counter out of band.
- No identity hiding from someone who knows S.

## Assumptions
S is high entropy (32 random bytes) and shared over a trusted channel. Noise and HKDF implementations are correct.
