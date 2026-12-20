# Pulse Rust application map

**Current planning estimate:** 45% complete, 55% remaining for the full product. The latest desktop compile check passed. Full workspace and hosted CI validation for the latest revision remain unverified. See the [roadmap](../docs/roadmap.md) for phase estimates and [progress summary](../progress.md) for pending work. Earlier checkpoints below are historical.

## Goal

Build the Rust Pulse server and client from the Phase 0 Halonyx behavior inventory, with a new versioned protocol based on the accepted libsignal architecture. The browser Halonyx implementation remains a behavior reference and is not wire-compatible.

## Current state

| Unit | State | Notes |
| --- | --- | --- |
| Rust server entry point | in progress | Axum startup, loopback-only bind, graceful Ctrl+C, health, authenticated key-directory, and bounded mailbox routes. Queue abuse-limit and malformed-input coverage remains outstanding. |
| Config | done | Loopback-only `PULSE_BIND_ADDR` and OS-local `PULSE_RELAY_DB`; rejects direct non-loopback HTTP. |
| Cryptographic adapter and stores | in progress | Pinned libsignal adapter, encrypted SQLite/keyring vault, UUIDv8 route mapping, and explicit libsignal safety-number verification are implemented. Windows tests prove mapped-address exchange and ratchet recovery across reopen. Cross-platform and corruption gates remain. |
| Relay key directory and mailbox | in progress | Authenticated registration, reads/updates, atomic OPK claims, ciphertext queue, bounded inbox reads, idempotent send receipts, seven-day expiry, and recipient-scoped acknowledgements. A two-client encrypted exchange passes locally; queue abuse limits and cross-platform runs remain. One device per route. |
| AT Protocol identity/discovery | in progress | Session opt-in handle-to-DID lookup exists. It does not validate a DID document, link an account, fetch keys, or publish records. |
| Shared client core | in progress | DLP scanner and custom rules are implemented; DLP settings persist. Read-only ATProto handle resolution is in `pulse-core::atproto`. Local accounts persist verified contacts and trust only exact libsignal safety-number matches. |
| Native desktop client | in progress | Chats, DLP, opt-in AT Protocol lookup, local accounts, verified contacts, relay registration/sign-in, identity-checked pre-key claims, ciphertext send, and inbox decrypt/ack. Relay tokens are memory-only; manual exchange remains available. Mailbox recovery/UX and cross-platform checks remain. |
| Benchmark commands | open | Preserve the original CLI entry points after the application contract is defined. |

## Accepted decisions

See [DECISIONS.md](DECISIONS.md). Relay authentication uses signed XEdDSA challenges and short-lived bearer tokens. The loopback-only mailbox transports encrypted envelopes; remote service exposure and end-to-end security claims remain gated on tests and persistence review.

## Next work

1. Extend relay coverage for broader account isolation and expiry under concurrent traffic; invalid message types, recipient-device isolation, malformed ciphertext, and concurrent recipient queue count limits are covered.
2. Add client recovery for invalid/unverified queued messages so a pending item cannot block later inbox pages; finish key rotation and OPK refill.
3. Extend fail-closed coverage through migrations and run Windows, Linux, and macOS vault/keyring/session/mailbox checks before remote deployment; tampering and orphaned partial database records now fail closed.
4. Implement DID document resolution and bidirectional handle confirmation before using a DID beyond display. Keep AT Protocol record publishing behind its separate authorization gates.

## Checkpoint

The desktop now signs in to the loopback relay, loads a recipient's key bundle only after matching the saved identity key, encrypts after DLP scanning, sends ciphertext, and decrypts/acknowledges messages from verified contacts after local vault commit. Messages that cannot be verified or decrypted appear in a review list by abbreviated sender route and device, with explicit discard through recipient-scoped acknowledgement. Owners can replenish a local queue of up to 100 one-time pre-keys and append only fresh IDs to the relay; publication retries reuse stored pending public keys. Mailbox storage caps each recipient device at 100 messages/16 MiB, expires rows and sender idempotency receipts after seven days, caps receipts at 10,000 per sender device, and purges hourly. Windows MSVC formatting and 37 workspace tests pass, including OPK publish/claim retry, bidirectional encrypted mailbox delivery, invalid message-type rejection, recipient-device isolation, concurrent mailbox queue caps, and tamper/partial-state vault fail-closed behavior. Broader account-isolation coverage, signed-prekey rotation, migration behavior, and hosted Linux/macOS runs on the latest commits remain. The earlier keyring fix passed the full GitHub matrix.
