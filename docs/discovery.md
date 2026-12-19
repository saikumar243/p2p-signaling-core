# Discovery without a trusted directory (Stage 3)

## Goal
Bob wants Alice's *current* rendezvous details (mailbox server, relay) although Alice moves between
networks and the directories may be malicious. Alice's identity must be unforgeable, and the directory must
not become a spam sink or a surveillance point.

## Objects
| Object | Contents | Who has it |
|---|---|---|
| **Identity** | Ed25519 key; `peer_id = SHA-256(pub)` | Alice (private), everyone (public) |
| **Contact** | `identity_pub` + random `read_key` | Alice hands it to people she wants to be findable by (QR, in person) |
| **Record** | `{id, pub, seq, iat, exp, endpoints}` signed by the identity key | published encrypted |
| **Envelope** | what the directory stores: `lid, pub_e, seq, exp, blob, pow, sig` | directory |

Per time epoch `e` (1 hour), from `read_key`:
`lid_e = HKDF(read_key, "lid|e")` (lookup id), `rk_e = HKDF(read_key, "rec|e")` (record key).
`pub_e` is a per-epoch ownership key derived from a secret only Alice holds, so the directory cannot link epochs.
The contact also yields the Stage 1 secret `S = HKDF(read_key, "stage1-psk")`.

## Publish (Alice)
1. `seq = max(last_seq + 1, now)`; build and sign the record with the identity key (ttl default 30 min, max 24 h).
2. For the current epoch **and the next one** (pre-publish): seal the record with `rk_e`, mine a proof-of-work stamp if the lookup id is new, sign the envelope with the epoch key, `PUT` to every directory.

## Resolve (Bob)
For each directory and each epoch in `{e-1, e, e+1}`: `GET lid_e`, decrypt, then **all** of:
1. AEAD opens with `rk_e`;
2. `pub` equals the contact's identity key and `id` equals its hash (**identity binding**);
3. inner signature valid;
4. `iat <= now + skew` and `now <= exp + skew` (expiry);
5. `seq >=` highest seq already accepted for this peer (**rollback protection**, persist `SeenStore`).
Take the highest-seq survivor from any directory. One honest, reachable directory is enough for liveness; none is needed for integrity.

## Directory rules (no identities involved)
| Rule | Purpose |
|---|---|
| First `PUT` to a lookup id binds its epoch key; later puts must be signed by it | nobody can overwrite or hijack an entry without the key |
| `seq` strictly increases per lookup id | captured envelopes cannot replace newer ones |
| Proof-of-work to create a *new* entry; difficulty = `base + extra * fill_ratio` | makes mass fake-entry creation expensive, more so when the table is filling |
| Per-client rate limits, blob size cap, global entry cap | resource bounds |
| Entries expire at `exp` | storage stays bounded |
| Lookup ids are 256-bit, derived from a secret | no enumeration or scraping |

## How the requirements are met
| Requirement | Mechanism | Tests |
|---|---|---|
| Authenticate peers without trusting the directory | self-certifying id + identity binding + signature | `test_valid_record_from_a_different_identity_is_rejected`, `test_inner_signature_forgery_rejected` |
| Limit impersonation | an attacker needs Alice's identity key; even a malicious contact with `read_key` is rejected | `test_malicious_contact_cannot_impersonate_alice` |
| Limit discovery spam | PoW, adaptive difficulty, rate limit, caps, expiry, ownership | `test_disc_directory.py` |
| Resist a malicious operator | multi-directory, withholding/garbage tolerated, rollback floor | `test_one_honest_directory_is_enough`, `test_rollback_to_older_valid_record_rejected` |
| Peers change networks often | short ttl, republish, pre-publish across epoch boundary | `test_expired_record_not_returned_and_epoch_boundary_works` |
| Directory learns little | encrypted records, random per-epoch ids and keys | `test_directory_sees_only_opaque_ids_and_ciphertext` |
| Feeds the rest of the system | endpoints + derived Stage 1 secret | `test_resolve_then_handshake_then_connect` |
