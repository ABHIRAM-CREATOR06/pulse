# Pulse Rust application map

## Goal

Build the Rust Pulse server and client from the Phase 0 Halonyx behavior inventory, with a new versioned protocol based on the accepted libsignal architecture. The browser Halonyx implementation remains a behavior reference and is not wire-compatible.

## Current state

| Unit | State | Notes |
| --- | --- | --- |
| Rust server entry point | done | Axum startup, loopback default, graceful Ctrl+C, `GET /healthz`; workspace build passes on Windows MSVC. |
| Config | done | `PULSE_BIND_ADDR`; validated as a socket address. |
| Cryptographic adapter and stores | in progress | Pinned libsignal adapter, encrypted SQLite/keyring vault, UUIDv8 route mapping, and explicit libsignal safety-number verification are implemented. Windows tests prove mapped-address exchange and ratchet recovery across reopen. Cross-platform and corruption gates remain. |
| Relay key directory | in progress | SQLite bundle storage and single-use atomic OPK claims are implemented and concurrency-tested; no HTTP route until account authentication is specified. |
| AT Protocol identity/discovery | in progress | Session opt-in handle-to-DID lookup exists. It does not validate a DID document, link an account, fetch keys, or publish records. |
| Shared client core | in progress | DLP scanner and custom rules are implemented; DLP settings persist. Read-only ATProto handle resolution is in `pulse-core::atproto`. Local accounts persist verified contacts and trust only exact libsignal safety-number matches. |
| Native desktop client | in progress | Chats, DLP preview/scanning, AT Protocol lookup, local account setup, verified contacts, and Settings. It supports experimental manual encrypted-envelope exchange after out-of-band safety-number verification; network transport remains open. |
| Benchmark commands | open | Preserve the original CLI entry points after the application contract is defined. |

## Accepted decisions

See [DECISIONS.md](DECISIONS.md). The server still exposes only its health endpoint; the crypto vault and relay key directory are not connected to network routes. The desktop can exchange encrypted envelopes manually but has no automated chat transport. No end-to-end security claim is made.

## Next work

1. Complete protocol hardening: cross-platform vault builds, OPK claim route authentication, identity-change review UI, and corrupt-state recovery. Keep message routes disabled until all security gates pass.
2. Define account registration, mailbox envelope, sender authentication, retention, and client/server boundaries against the storage primitives.
3. Implement persistence and relay routes only against that reviewed specification.
4. Implement DID document resolution and bidirectional handle confirmation before using a DID beyond display. Keep AT Protocol record publishing behind its separate authorization and prekey-claim gates.

## Checkpoint

Desktop milestone remains incomplete. The latest Windows MSVC checkpoint passed all 21 workspace tests (18 core, 3 app) and the workspace build. Core messaging APIs establish sessions only for verified contacts, validate signed EC and Kyber keys with libsignal, and commit ratchets before exposing ciphertext or plaintext. Encrypted local history commits atomically with each ratchet update and is bounded/clearable. Tests cover ciphertext tamper/replay rejection, both directions, history persistence/clear, and continuation after vault reopen. Relay key-directory tests cover atomic OPK claiming and consumed-key rejection. A Windows/macOS/Linux GitHub Actions workflow now runs formatting, tests, and builds; hosted runs are pending. The domain-separated XEdDSA relay challenge proof is implemented and tested, but it has no HTTP challenge/token lifecycle yet. Message routes remain disabled; authenticated relay endpoints, corrupt-state recovery, and ATProto write authorization remain open.
