# Rust application handoff

## Current state

- `pulse-app` and `pulse-desktop` build on the current Windows MSVC toolchain.
- The native desktop shell has Chats, Data protection, AT Protocol lookup, account setup, verified contacts, and Settings pages. Local DLP preview and a session opt-in public handle lookup are functional. Account setup creates, opens, and activates local identities backed by the encrypted vault. Contact trust requires a full safety-number comparison and is persisted in the encrypted account vault.
- DLP preferences and custom rules persist; drafts and match details stay in memory only. No audit log is written.
- The AT Protocol page sends the public handle to a fixed XRPC resolver after the user enables lookup. It shows only a DID hint; it does not fetch a DID document, verify the handle bidirectionally, link a Pulse ID, or publish records.
- The server binds to `127.0.0.1:3000` by default. `PULSE_BIND_ADDR` may select another loopback address; non-loopback binding is rejected until the server terminates TLS. `PULSE_RELAY_DB` selects persistent relay SQLite state.
- The relay exposes signed first-device registration, challenge/session/logout endpoints, authenticated public-key reads/updates, atomic OPK claims, and the loopback-only ciphertext mailbox. Registration is limited to device 1. Challenges are one-use and expire after two minutes; bearer sessions rotate and expire after 15 minutes.
- Desktop Settings can register/sign in/sign out; tokens stay in memory. Chats can claim a peer bundle after checking its identity against the verified contact, send encrypted envelopes, and check the inbox. The client decrypts only from verified contacts, commits locally, then acknowledges. Manual envelope exchange remains available. There is no file transfer, AT Protocol key discovery, or record publishing.
- Mailboxes cap each recipient device at 100 messages/16 MiB and each sender device at 10,000 idempotency receipts. Messages and receipts expire after seven days; an hourly cleanup task removes expired rows. Unit tests cover queue expiry/idempotency and the authenticated HTTP test covers send, retry, inbox, and ACK; full two-client coverage remains.
- Unverified or undecryptable inbox rows appear in a desktop review list by abbreviated sender route/device, with an explicit recipient-scoped discard action.
- The desktop can replenish up to 100 local one-time pre-keys. Fresh monotonically increasing IDs and pending-publication IDs are persisted in the encrypted account vault. The authenticated append-only relay route is idempotent for identical keys and records consumed public keys to make retries safe after a lost response.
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

1. Add mailbox HTTP and two-client tests for sender metadata, recipient-scoped acknowledgements, idempotent retry, expiry/caps, malformed ciphertext, replay handling, and account isolation.
2. Implement signed-prekey and Kyber-prekey rotation; define retirement and expiry rules.
3. Validate corrupt-state recovery and complete Windows, Linux, and macOS persistence/keyring/session/mailbox runs before remote deployment. ATProto record publishing stays disabled; the user authorized read-only validation only.

## Latest Windows checkpoint

On Windows MSVC, the workspace suite now passes 32 tests (20 core, 12 app), including OPK refill/index recovery, append-publication idempotency, mailbox expiry/idempotency, authenticated HTTP OPK publish/claim and mailbox send/retry/inbox/ACK, and libsignal ratchet coverage. `cargo fmt --check`, workspace `cargo check --locked --offline`, and the earlier workspace build pass. Full two-client mailbox flow remains untested. GitHub Actions passes `GITHUB_TOKEN` to `arduino/setup-protoc` to avoid the unauthenticated API rate limit; the keyring assertion fix was pushed and the hosted rerun is in progress. Use `C:\Users\abhir\AppData\Local\Temp\pulse-protoc-36.2\bin\protoc.exe` and keep build artifacts outside the repository.

## Files to read first

- [MAP.md](MAP.md)
- [DECISIONS.md](DECISIONS.md)
- [GLOSSARY.md](GLOSSARY.md)
- [REVISED_PLAN.md](../REVISED_PLAN.md)
- [PROTOCOL.md](PROTOCOL.md)
- [libsignal addressing research](research/libsignal-addressing.md)
- [AT Protocol lookup research](research/atproto-readonly.md)
- [SPIKE_REPORT.md](../SPIKE_REPORT.md)
