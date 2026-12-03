# Rust application handoff

## Current state

- `pulse-app` and `pulse-desktop` build on the current Windows MSVC toolchain.
- The native desktop shell has Chats, Data protection, AT Protocol lookup, account setup, verified contacts, and Settings pages. Local DLP preview and a session opt-in public handle lookup are functional. Account setup creates, opens, and activates local identities backed by the encrypted vault; it does not create a relay account. Contact trust requires a full safety-number comparison and is persisted in the encrypted account vault.
- DLP preferences and custom rules persist; drafts and match details stay in memory only. No audit log is written.
- The AT Protocol page sends the public handle to a fixed XRPC resolver after the user enables lookup. It shows only a DID hint; it does not fetch a DID document, verify the handle bidirectionally, link a Pulse ID, or publish records.
- The server binds to `127.0.0.1:3000` by default. `PULSE_BIND_ADDR` may select another loopback address; non-loopback binding is rejected until the server terminates TLS. `PULSE_RELAY_DB` selects persistent relay SQLite state.
- The relay exposes signed first-device registration, challenge/session/logout endpoints, authenticated public-key reads and updates, and authenticated atomic OPK claims. Registration is limited to device 1. Challenge signatures use the existing libsignal XEdDSA identity key; challenges are one-use and expire after two minutes, and bearer sessions rotate and expire after 15 minutes. The desktop is not wired to these endpoints. There is no mailbox or message transport.
- The core has persistent libsignal sessions, local accounts, verified contact storage, encrypted message history, and local encrypted-envelope APIs. Session setup requires an already verified contact and validates signed EC/Kyber pre-keys. Relay-claimed bundles carry at most one OPK, which libsignal consumes on first-message processing; manual exports omit OPKs. The desktop supports manual session setup, DLP scanning, and envelope copy/paste. There is no file transfer, AT Protocol key discovery, or record publishing.
- Do not present the health endpoint as proof that messaging is ready.

## Commands

From `rust/`:

```powershell
cargo check --workspace
cargo build --workspace
cargo run -p pulse-app
cargo run -p pulse-desktop
```

## Next implementation gates

1. Integrate the new authenticated relay API into the desktop account flow and peer setup.
2. Review and specify the versioned mailbox envelope, acknowledgements, ordering, expiry, deduplication, and retry behavior. Keep delivery endpoints disabled until this contract and the full persistence gates pass.
3. Implement the persistent mailbox and desktop inbox/outbox client against that reviewed contract.
4. Validate corrupt-state recovery and complete Windows, Linux, and macOS persistence/keyring/session runs. ATProto record publishing stays disabled; the user requested read-only validation only.

## Latest Windows checkpoint

Latest Windows MSVC run: 27 workspace tests passed (18 core, 9 app), formatting, workspace build, and `git diff --check` passed. HTTP tests exercise registration, login, bundle read/update, OPK claim, logout, and revoked-token rejection. A Windows/macOS/Linux GitHub Actions workflow is present but has not run on hosted workers. Use a working `protoc` via `PROTOC` for the pinned libsignal SPQR dependency. Build output should go to a temp target directory rather than the repository.

## Files to read first

- [MAP.md](MAP.md)
- [DECISIONS.md](DECISIONS.md)
- [GLOSSARY.md](GLOSSARY.md)
- [REVISED_PLAN.md](../REVISED_PLAN.md)
- [PROTOCOL.md](PROTOCOL.md)
- [libsignal addressing research](research/libsignal-addressing.md)
- [AT Protocol lookup research](research/atproto-readonly.md)
- [SPIKE_REPORT.md](../SPIKE_REPORT.md)
