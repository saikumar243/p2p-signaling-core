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
