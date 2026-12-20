# Rust application handoff

## Current status

The full-product planning estimate is 45% complete and 55% remaining. The latest desktop visual and navigation changes passed a desktop compile check. Full workspace and hosted CI results for the latest revision remain unverified. See [progress](../progress.md) and the [roadmap](../docs/roadmap.md) for current pending work. The checkpoints below describe earlier work.

## Current state

- `pulse-app` and `pulse-desktop` build on the current Windows MSVC toolchain.
- The native desktop shell has Chats, Data protection, AT Protocol lookup, account setup, verified contacts, and Settings pages. Local DLP preview and a session opt-in public handle lookup are functional. Account setup creates, opens, and activates local identities backed by the encrypted vault. Contact trust requires a full safety-number comparison and is persisted in the encrypted account vault.
- DLP preferences and custom rules persist; drafts and match details stay in memory only. No audit log is written.
- The AT Protocol page sends the public handle to a fixed XRPC resolver after the user enables lookup. It shows only a DID hint; it does not fetch a DID document, verify the handle bidirectionally, link a Pulse ID, or publish records.
- The server binds to `127.0.0.1:3000` by default. `PULSE_BIND_ADDR` may select another loopback address; non-loopback binding is rejected until the server terminates TLS. `PULSE_RELAY_DB` selects persistent relay SQLite state.
- The relay exposes signed first-device registration, challenge/session/logout endpoints, authenticated public-key reads/updates, atomic OPK claims, and the loopback-only ciphertext mailbox. Registration is limited to device 1. Challenges are one-use and expire after two minutes; bearer sessions rotate and expire after 15 minutes.
- Desktop Settings can register/sign in/sign out; tokens stay in memory. Chats can claim a peer bundle after checking its identity against the verified contact, send encrypted envelopes, and check the inbox. The client decrypts only from verified contacts, commits locally, then acknowledges. Manual envelope exchange remains available. There is no file transfer, AT Protocol key discovery, or record publishing.
- Mailboxes cap each recipient device at 100 messages/16 MiB and each sender device at 10,000 idempotency receipts. Messages and receipts expire after seven days; an hourly cleanup task removes expired rows. Tests cover queue expiry/idempotency, authenticated HTTP send/retry/inbox/ACK, and bidirectional encrypted delivery between two registered clients.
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

1. Extend mailbox tests for broader account isolation and expiry under concurrent traffic; invalid message types, recipient-device isolation, malformed ciphertext, and concurrent queue count limits are now covered.
2. Implement signed-prekey and Kyber-prekey rotation; define retirement and expiry rules.
3. Extend fail-closed vault coverage to migration/recovery scenarios, then complete Windows, Linux, and macOS persistence/keyring/session/mailbox runs before remote deployment. Partial database damage is now covered. ATProto record publishing stays disabled; the user authorized read-only validation only.

## Latest Windows checkpoint

On Windows MSVC, the workspace suite now passes 37 tests (22 core, 15 app), including OPK refill/index recovery, append-publication idempotency, invalid message-type and malformed ciphertext rejection, recipient-device isolation, concurrent mailbox queue limits, authenticated HTTP OPK publish/claim, a two-client bidirectional encrypted mailbox exchange, and tampered/partial vault-state fail-closed behavior. `cargo fmt --check` and the full workspace test run pass; the earlier workspace check/build also passed. Hosted cross-platform CI results are tracked on GitHub. Use `C:\Users\abhir\AppData\Local\Temp\pulse-protoc-36.2\bin\protoc.exe` and keep build artifacts outside the repository.

## Files to read first

- [MAP.md](MAP.md)
- [DECISIONS.md](DECISIONS.md)
- [GLOSSARY.md](GLOSSARY.md)
- [REVISED_PLAN.md](../REVISED_PLAN.md)
- [PROTOCOL.md](PROTOCOL.md)
- [libsignal addressing research](research/libsignal-addressing.md)
- [AT Protocol lookup research](research/atproto-readonly.md)
- [SPIKE_REPORT.md](../SPIKE_REPORT.md)
