# Pulse Rust application map

## Goal

Build the Rust Pulse server and client from the Phase 0 Halonyx behavior inventory, with a new versioned protocol based on the accepted libsignal architecture. The browser Halonyx implementation remains a behavior reference and is not wire-compatible.

## Current state

| Unit | State | Notes |
| --- | --- | --- |
| Rust server entry point | in progress | Axum startup, loopback-only bind, graceful Ctrl+C, health and authenticated key-directory routes; no mailbox endpoint. |
| Config | done | Loopback-only `PULSE_BIND_ADDR` and OS-local `PULSE_RELAY_DB`; rejects direct non-loopback HTTP. |
| Cryptographic adapter and stores | in progress | Pinned libsignal adapter, encrypted SQLite/keyring vault, UUIDv8 route mapping, and explicit libsignal safety-number verification are implemented. Windows tests prove mapped-address exchange and ratchet recovery across reopen. Cross-platform and corruption gates remain. |
| Relay key directory | in progress | Authenticated HTTP registration, bundle reads/updates, and atomic OPK claims are implemented. One device per route; mailbox delivery remains open. |
| AT Protocol identity/discovery | in progress | Session opt-in handle-to-DID lookup exists. It does not validate a DID document, link an account, fetch keys, or publish records. |
| Shared client core | in progress | DLP scanner and custom rules are implemented; DLP settings persist. Read-only ATProto handle resolution is in `pulse-core::atproto`. Local accounts persist verified contacts and trust only exact libsignal safety-number matches. |
| Native desktop client | in progress | Chats, DLP preview/scanning, AT Protocol lookup, local account setup, verified contacts, and Settings. It supports experimental manual encrypted-envelope exchange after out-of-band safety-number verification; network transport remains open. |
| Benchmark commands | open | Preserve the original CLI entry points after the application contract is defined. |

## Accepted decisions

See [DECISIONS.md](DECISIONS.md). Relay authentication uses signed XEdDSA challenges and short-lived bearer tokens; only key-directory routes are enabled, and those routes are not yet connected to the desktop. The desktop can exchange encrypted envelopes manually but has no automated chat transport. No end-to-end security claim is made.

## Next work

1. Integrate the relay API into the desktop: register the local bundle, authenticate, publish/refill OPKs, claim peer bundles, and establish sessions only after local safety-number verification.
2. Define mailbox envelope, idempotency/acknowledgements, ordering, retention, and client/server boundaries; keep delivery routes disabled until reviewed and tested.
3. Implement persistent mailbox delivery plus a desktop inbox/outbox client against that contract.
4. Complete corrupt-state recovery and run Windows, Linux, and macOS vault/keyring/session tests before enabling message delivery.
5. Implement DID document resolution and bidirectional handle confirmation before using a DID beyond display. Keep AT Protocol record publishing behind its separate authorization and prekey-claim gates.

## Checkpoint

Desktop milestone remains incomplete. Core messaging APIs establish sessions only for verified contacts, validate signed EC/Kyber bundles, use a claimed OPK when provided, and commit ratchets before exposing ciphertext or plaintext. Relay APIs now support signed single-device registration, persisted one-use challenges, 15-minute token rotation/revocation, authenticated key publication and reads, and atomic OPK claims. The latest Windows MSVC run passed 27 workspace tests (18 core, 9 app), formatting, workspace build, and diff check; HTTP tests exercise registration, login, bundle read/update, OPK claim, logout, and revoked-token rejection. Relay APIs are not connected to the desktop. Mailbox semantics/delivery, corrupt-state recovery, cross-platform verification, and ATProto write authorization remain open. A Windows/macOS/Linux GitHub Actions workflow is present; hosted runs are pending.
