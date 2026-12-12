# Path setup and authenticated path switch (Stage 2)

## Goals
1. Try a direct UDP path first; fall back to an **untrusted** relay if it fails.
2. Every path change is authenticated, replay-safe, and cannot be used to downgrade
   cryptography or hand the session to a different relay.

## Bootstrap (inside the Stage 1 Noise channel)
Both peers must create their `Peer` with `caps=CAPS` (`b"caps=path-v2;direct,relay"`).
`caps` is appended to the Noise **prologue**, so a peer that disagrees about version or
capabilities fails the handshake. There is no negotiation to attack.

`path_init` (initiator -> responder, Noise-encrypted):
`{secret: 32 random bytes, cands: [[ip,port]], relay: [ip,port] | null}`
`path_ack` (responder -> initiator): `{cands: [[ip,port]]}`

Because both messages travel inside the authenticated channel, the mailbox operator cannot
swap the relay address, candidates, or `secret`.

## Keys (HKDF-SHA256 from `secret`, labelled with the session counter)
| Key | Use |
|---|---|
| `data\|i2r`, `data\|r2i` | ChaCha20-Poly1305, one key per direction (prevents reflection and nonce reuse) |
| `relay-id` (16 bytes) | Random-looking rendezvous label at the relay |

## Packet format
`header (13 bytes, AAD) || AEAD ciphertext`, header = `ver(1) | type(1) | path(1) | epoch(2) | seq(8)`.
Types: `DATA, PROBE, PROBE_ACK, SWITCH, SWITCH_ACK`. Nonce = `0x00000000 || seq`.
`seq` is **one counter per direction across all paths**, checked by a 64-packet sliding window
*after* authentication. The header is cleartext but authenticated: the relay can see types, epochs
and sequence numbers, but cannot change them.

Relay registration (`0xA5 || relay_id`) is the only unauthenticated packet; it grants nothing but a forwarding slot.

## Algorithm
1. **Probe.** Both peers send `PROBE(nonce)` to the other's candidates every 100 ms. A valid probe is answered with `PROBE_ACK(nonce)` to its source address. Receiving an ACK for an outstanding nonce marks the direct path usable.
2. **Fallback.** If no ACK arrives within `direct_timeout`, the peer registers at the relay and sends `SWITCH(target=relay, epoch=e+1)`, retransmitting until it gets `SWITCH_ACK`.
3. **Receiver rule.** Apply a SWITCH only if `epoch > current_epoch`. A repeat of the *same* applied switch is re-ACKed (the first ACK may have been lost); anything older is ignored.
4. **Upgrade.** While on the relay, `upgrade_to_direct()` probes again; on success it sends `SWITCH(target=direct, epoch=e+1)`.
5. **Receiving is path-agnostic**: any authenticated, fresh packet is accepted from any path; the switch only decides where each side *sends*.

## Why this resists the target attacks
| Attack | Defence | Test |
|---|---|---|
| Relay/attacker forges a SWITCH | AEAD with a key the attacker lacks | `test_forged_switch_from_outsider_is_ignored` |
| Replay of a captured SWITCH | replay window + monotonic epoch | `test_captured_switch_replayed_later_is_rejected` |
| Delayed or reordered old (authentic) SWITCH | epoch must increase | `test_stale_epoch_switch_is_ignored` |
| Relay modifies packets | AEAD tag covers header and body | `test_malicious_relay_bitflip_is_dropped` |
| Relay duplicates packets | replay window across paths | `test_malicious_relay_replay_delivers_once` |
| Capability/version downgrade | `caps` bound into the Noise prologue; `Connection` refuses peers without it | `test_capability_mismatch_fails_handshake_no_silent_downgrade`, `test_connection_refuses_peer_without_caps` |
| Substituting an attacker's relay | relay address is inside the Noise channel | by construction |
| Relay reads data | end-to-end AEAD | `test_relay_only_ever_sees_ciphertext` |

## What it does NOT prevent
An attacker who can block or drop direct UDP can **force the relay path**. That is indistinguishable
from a real NAT failure. The defences are limited to: the relay still sees only ciphertext, and peers
keep probing so that the session returns to the direct path as soon as it works.
