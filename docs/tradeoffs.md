# Tradeoffs and limitations

- **Pre-shared secret vs. discovery.** Stage 1 needs an out-of-band secret, which gives strong privacy but no way to find strangers. Stage 3 addresses discovery with signed records, at some privacy cost.
- **Polling.** Simple and stateless, but leaks timing and costs bandwidth. Long-polling or batching could help.
- **Strict in-order transport.** Noise transport nonces are counters, so a dropped message desyncs a session. Acceptable for short signaling exchanges; reconnect with a new counter.
- **Session counter agreement.** Peers must agree on `n`. A time-window counter (e.g. hour) with a few-window tolerance is a possible improvement.
- **Delete-on-read vs. reliability.** Deleting on read prevents re-reading, but a dropped HTTP response loses the message.
- **Rate limits by IP** can be bypassed with many IPs and may punish NAT-shared users. They are a speed bump, not a defense.
- **No identity hiding from key holders and no post-compromise security.** Leaked S exposes future sessions.
- **Not audited; custom composition.** The primitives are standard, but their composition here is untested by experts.
