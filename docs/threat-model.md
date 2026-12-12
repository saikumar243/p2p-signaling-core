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

---

# Stage 2 additions: direct path and relay fallback

## New adversaries
| ID | Adversary | Capabilities |
|---|---|---|
| A4 | Malicious relay | Reads, drops, duplicates, reorders, modifies, injects datagrams |
| A5 | On-path network attacker | Same as A4 on the direct path, plus source-address spoofing |
| A6 | Off-path attacker | Can send UDP to a peer's port or to the relay |

## New protections
| Goal | Mechanism |
|---|---|
| Relay learns no content | Data-plane keys derived from a secret delivered *inside* the Noise channel; ChaCha20-Poly1305 |
| Forged/modified packets rejected | AEAD over header + body |
| Replay rejected (any path) | One per-direction sequence space, 64-wide window, checked after authentication |
| Path switch authenticated | SWITCH is an AEAD packet; monotonic epoch; retransmit/ACK |
| No capability or version downgrade | `caps` in the Noise prologue |
| Relay cannot be swapped by the mailbox | Relay address travels inside the Noise channel |
| Forward secrecy of the data plane | `secret` is sent inside a Noise session that uses ephemeral X25519 keys |

## Visible to the relay (and why)
- Both peers' UDP addresses and ports (it must forward to them).
- The `relay_id` (random-looking, constant for the session) and therefore which two addresses talk.
- Packet sizes and timing; the cleartext (authenticated) header: packet type, path, epoch, sequence number. This includes when a path switch happens.

## Not protected in Stage 2
- **Forced relaying / DoS.** Blocking direct UDP forces the relay path; dropping at the relay stops the session.
- **Slot squatting.** Relay registration is unauthenticated (the relay has no key). An attacker who learns a `relay_id` before both peers register can occupy a slot. This is denial of service only, since every packet is end-to-end authenticated.
- **Address redirection.** An on-path attacker who captures a fresh `PROBE_ACK` and forwards it from another source can redirect where a peer sends direct traffic. They cannot read or alter it.
- **Amplification/DoS hardening, congestion control, rekeying** (64-bit sequence space makes exhaustion unrealistic for signaling-sized sessions).
- **Candidate discovery.** There is no STUN-style discovery. Peers advertise the address they bound (configurable with `advertise_host`), so real-world NAT traversal across the internet needs extra work.
- **Concurrent conflicting switches** with equal epoch are not tie-broken (see tradeoffs).
