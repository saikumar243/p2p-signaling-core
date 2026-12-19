# Tradeoffs and limitations

- **Pre-shared secret vs. discovery.** Stage 1 needs an out-of-band secret, which gives strong privacy but no way to find strangers. Stage 3 addresses discovery with signed records, at some privacy cost.
- **Polling.** Simple and stateless, but leaks timing and costs bandwidth. Long-polling or batching could help.
- **Strict in-order transport.** Noise transport nonces are counters, so a dropped message desyncs a session. Acceptable for short signaling exchanges; reconnect with a new counter.
- **Session counter agreement.** Peers must agree on `n`. A time-window counter (e.g. hour) with a few-window tolerance is a possible improvement.
- **Delete-on-read vs. reliability.** Deleting on read prevents re-reading, but a dropped HTTP response loses the message.
- **Rate limits by IP** can be bypassed with many IPs and may punish NAT-shared users. They are a speed bump, not a defense.
- **No identity hiding from key holders and no post-compromise security.** Leaked S exposes future sessions.
- **Not audited; custom composition.** The primitives are standard, but their composition here is untested by experts.

---

# Stage 2 tradeoffs and limitations

- **Cleartext authenticated header.** Lets the relay see packet types, epochs and sequence numbers (including when a switch occurs). Encrypting the header would hide that, but the relay then cannot cheaply drop obvious junk and the format gets more complex.
- **Unauthenticated relay registration.** The relay has no shared key with peers, so it cannot tell a real peer from an attacker who learned `relay_id`. Fixing this needs relay accounts or credentials, which reintroduces trust and identity. Impact is limited to DoS.
- **Forced relaying cannot be prevented.** If the network blocks direct UDP, we cannot tell attack from NAT. We limit the damage (ciphertext only, periodic upgrade attempts) instead of claiming prevention.
- **Equal-epoch conflicts.** If both sides propose different targets at the same epoch, neither wins deterministically. Probes make this rare because success is symmetric, but a tie-break rule (for example, initiator wins) is future work.
- **No STUN/ICE.** Candidates are the bound local addresses. This keeps the repo runnable and testable anywhere, but real internet traversal needs candidate gathering (RFC 8445/8489) and, for hard NATs, relay allocation like TURN (RFC 8656).
- **Threads and polling timers.** Simple and deterministic; not tuned for thousands of sessions. The relay is a few dozen lines, not a hardened TURN server.
- **Single relay, no congestion control, no rekeying.**
- **Replay window of 64** accepts modest reordering only; heavily reordered traffic would be dropped.

---

# Stage 3 tradeoffs and limitations

- **Discovery needs a contact.** Capability-gated lookup gives privacy and spam resistance, but strangers cannot look each other up. A public mode (a well-known read key) is possible but gives up enumeration resistance.
- **PoW is a blunt tool.** It taxes spammers and laptops alike, and favors attackers with GPUs. We use it together with rate limits and caps, and make difficulty adaptive; it is not a Sybil solution.
- **Contact revocation is all-or-nothing.** Rotating `read_key` re-keys every lookup id and invalidates the contact for everyone who held it.
- **Squatting by contact holders is possible**, mitigated by pre-publish and detection, not prevented.
- **Clock dependence.** Epochs and expiry need roughly synchronized clocks (skew tolerance 2 minutes, plus a neighbour epoch on each side).
- **Seq floor needs persistent state** on the resolver. Losing it re-opens replay of older valid records until they expire.
- **In-process directory.** Real deployments need a network front end, TLS, and operator-side abuse handling.
- **Single endpoint set per record**; no multi-device records yet (Repo 2's device log is the natural place to plug that in).
