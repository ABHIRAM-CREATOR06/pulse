# Rust application handoff

## Current state

- `pulse-app` and `pulse-desktop` build on the current Windows MSVC toolchain.
- The native desktop shell has Chats, Data protection, AT Protocol lookup, account setup, verified contacts, and Settings pages. Local DLP preview and a session opt-in public handle lookup are functional. Account setup creates, opens, and activates local identities backed by the encrypted vault; it does not create a relay account. Contact trust requires a full safety-number comparison and is persisted in the encrypted account vault.
- DLP preferences and custom rules persist; drafts and match details stay in memory only. No audit log is written.
- The AT Protocol page sends the public handle to a fixed XRPC resolver after the user enables lookup. It shows only a DID hint; it does not fetch a DID document, verify the handle bidirectionally, link a Pulse ID, or publish records.
- The server binds to `127.0.0.1:3000` by default and serves only `GET /healthz`.
- `PULSE_BIND_ADDR` changes the listener address.
- The core has persistent libsignal sessions, local accounts, verified contact storage, encrypted message history, and local encrypted-envelope APIs. Session setup requires an already verified contact and validates signed EC/Kyber pre-keys. The desktop exports a public bundle with OPKs omitted, imports peer bundles, supports manual session setup, scans text with DLP, and encrypts/decrypts envelopes for copy/paste. Local history is capped and can be cleared per conversation. A domain-separated XEdDSA proof binds relay authentication to route, device, nonce, and expiry; replay-safe challenge storage and the HTTP token lifecycle are not implemented. There is no automated relay transport, file transfer, AT Protocol key discovery, or record publishing.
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

1. Define account registration and device authentication; specify relay key publication/OPK claims before connecting the existing directory to HTTP.
2. Review the versioned envelope and define persistent mailbox delivery, acknowledgements, ordering, expiry, and idempotency. Keep message routes disabled until the reviewed contract and full cross-platform persistence gates pass.
3. Add encrypted message history, identity-change warnings, and safe contact/key rotation after the storage schema is reviewed.
4. Validate corrupt-state recovery and run Windows, Linux, and macOS builds and harnesses. ATProto record publishing stays disabled; the user requested read-only validation only.

## Latest Windows checkpoint

`cargo test --workspace --locked --offline` passed 21 tests (18 core, 3 app), and `cargo build --workspace --locked --offline` passed after adding the relay-auth proof. Formatting passed. A Windows/macOS/Linux GitHub Actions workflow is present but has not run on hosted workers. Use a working `protoc` via `PROTOC` for the pinned libsignal SPQR dependency. Build output should go to a temp target directory rather than the repository.

## Files to read first

- [MAP.md](MAP.md)
- [DECISIONS.md](DECISIONS.md)
- [GLOSSARY.md](GLOSSARY.md)
- [REVISED_PLAN.md](../REVISED_PLAN.md)
- [PROTOCOL.md](PROTOCOL.md)
- [libsignal addressing research](research/libsignal-addressing.md)
- [AT Protocol lookup research](research/atproto-readonly.md)
- [SPIKE_REPORT.md](../SPIKE_REPORT.md)
