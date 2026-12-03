# Pulse Rust application map

## Goal

Build the Rust Pulse server and client from the Phase 0 Halonyx behavior inventory, with a new versioned protocol based on the accepted libsignal architecture. The browser Halonyx implementation remains a behavior reference and is not wire-compatible.

## Current state

| Unit | State | Notes |
| --- | --- | --- |
| Rust server entry point | done | Axum startup, loopback default, graceful Ctrl+C, `GET /healthz`; workspace build passes on Windows MSVC. |
| Config | done | `PULSE_BIND_ADDR`; validated as a socket address. |
| Cryptographic adapter and stores | open | Wait for the libsignal build/session/persistence spike to pass. |
| Relay persistence and API | open | Requires the revised protocol and storage schema. |
| AT Protocol identity/discovery | in progress | Session opt-in handle-to-DID lookup exists. It does not validate a DID document, link an account, fetch keys, or publish records. |
| Shared client core | in progress | DLP scanner and custom rules are implemented; DLP settings persist. Read-only ATProto handle resolution is in `pulse-core::atproto`. |
| Native desktop client | in progress | Chats, Data protection, AT Protocol lookup, and Settings pages. Only local DLP preview and opt-in public handle lookup are functional; no accounts, messaging, or secure storage. |
| Benchmark commands | open | Preserve the original CLI entry points after the application contract is defined. |

## Accepted decisions

See [DECISIONS.md](DECISIONS.md). The current implementation is only an HTTP process and health endpoint. It does not implement messaging or claim end-to-end encryption.

## Next work

1. Complete the libsignal runtime and platform spike; official and vendored `protoc` executables fail with Win32 error 623, and a source build is being investigated. No replacement cryptography is allowed.
2. Resolve the libsignal `ServiceId` mapping question in `PROTOCOL.md` and `research/libsignal-addressing.md`, then settle account, relay envelope, state schema, failure behavior, and client/server boundaries.
3. Implement persistence and relay routes only against that reviewed specification.
4. Implement DID document resolution and bidirectional handle confirmation before using a DID beyond display. Keep AT Protocol record publishing behind its separate authorization and prekey-claim gates.

## Checkpoint

Desktop milestone remains incomplete. No JS behavior is wired to this Rust app and no app-level replay has been run. The libsignal build gate and ATProto write lifecycle gate remain open. `cargo check --workspace --locked --offline` and `cargo fmt --all -- --check` pass after the read-only lookup changes. No Rust tests have been run.
