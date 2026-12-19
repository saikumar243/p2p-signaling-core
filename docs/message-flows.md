# Message flows

## Handshake (Noise NNpsk0)
```mermaid
sequenceDiagram
    participant I as Initiator
    participant M as Mailbox
    participant R as Responder
    Note over I,R: both: psk, id_i2r, id_r2i = HKDF(S, session n)
    I->>M: PUT id_i2r: e, psk-bound payload
    R->>M: GET id_i2r
    R->>M: PUT id_r2i: e, ee
    I->>M: GET id_r2i
    Note over I,R: transport keys derived
```

## Transport
Each payload is AEAD-encrypted with an incrementing nonce, padded to 1024 bytes, and put in the sender's directional mailbox.

## Failure cases
| Event | Result |
|---|---|
| Blob modified | AEAD failure, message rejected |
| Blob replayed after read | Nonce mismatch, rejected |
| Handshake from another session | Prologue/PSK mismatch, rejected |
| Blob dropped | Timeout; peers retry with next session counter |
| Wrong secret | Handshake fails |

---

# Stage 2 flows

## Path setup and fallback
```mermaid
sequenceDiagram
    participant A as Alice
    participant M as Mailbox (untrusted)
    participant R as Relay (untrusted)
    participant B as Bob
    Note over A,B: Stage 1 Noise handshake done (caps bound in prologue)
    A->>M: Noise{path_init: secret, candidates, relay}
    M->>B: (opaque blob)
    B->>M: Noise{path_ack: candidates}
    M->>A: (opaque blob)
    A-->>B: PROBE (direct)
    B-->>A: PROBE_ACK (direct)
    Note over A,B: if ACK arrives -> use direct path, epoch 0
    A--xB: PROBE (blocked)
    Note over A,B: no ACK within timeout
    A->>R: HELLO(relay_id)
    B->>R: HELLO(relay_id)
    A->>R: SWITCH(relay, epoch 1)
    R->>B: SWITCH (forwarded, still authenticated)
    B->>R: SWITCH_ACK(epoch 1)
    R->>A: SWITCH_ACK
    A->>R: DATA (E2E encrypted)
    R->>B: DATA
```

## Upgrade back to direct
```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    Note over A,B: currently on relay, epoch 1
    A->>B: PROBE (direct)
    B->>A: PROBE_ACK
    A->>B: SWITCH(direct, epoch 2)
    B->>A: SWITCH_ACK(epoch 2)
    Note over A,B: old SWITCH(relay, epoch 1) is now rejected (epoch and replay)
```

## Failure cases
| Event | Result |
|---|---|
| Forged SWITCH or data | AEAD failure, dropped |
| Captured SWITCH replayed | Replay window / stale epoch, ignored |
| Relay flips a bit | AEAD failure, dropped |
| Relay duplicates a packet | Delivered once |
| Peers disagree on `caps` | Handshake fails |
| Switch not acknowledged | `ConnectionError` after `switch_timeout` |

---

# Stage 3 flow

```mermaid
sequenceDiagram
    participant A as Alice
    participant D as Directory (untrusted)
    participant B as Bob
    A-->>B: contact (identity pub + read_key), out of band
    A->>D: PUT lid_e: Seal(rk_e, signed record), PoW if new, owner sig
    A->>D: PUT lid_(e+1): pre-publish next epoch
    B->>D: GET lid_(e-1), lid_e, lid_(e+1)
    D->>B: envelopes (or nothing, or lies)
    B->>B: decrypt, check identity binding, signature, expiry, seq floor
    Note over A,B: record gives mailbox + relay; contact gives Stage 1 secret
    A->>B: Stage 1 handshake via mailbox, then Stage 2 path setup
```
