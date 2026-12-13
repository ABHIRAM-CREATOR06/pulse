<div align="center">
  <img src="pulse_by_halonyx_brand_kit_v2/pulse_by_halonyx_brand_kit/logos/pulse-wordmark-dark.svg" alt="Pulse by Halonyx" width="320">
  <h1>Pulse by Halonyx</h1>
  <p><strong>A private, cross-platform desktop messenger in development.</strong></p>
  <p>Rust desktop client · Rust relay · libsignal protocol core</p>
</div>



> **Prototype status (2026-12-13):** The desktop supports local accounts, out-of-band safety-number verified contacts, authenticated relay sessions, encrypted mailbox send/receive, and seven-day signed EC/Kyber pre-key refresh on sign-in and every ten minutes while connected, with retryable publication. Chat onboarding exposes account, contact, relay, and privacy actions from the empty state. The last verified Windows workspace run passed 42 tests (23 core, 19 app), including rate-limit enforcement, session renewal, and mailbox partial-ack recovery. Current SQLite quota persistence, trusted-proxy handling, and background key maintenance still need a new run; cross-platform CI and persistence recovery also remain. macOS/Linux validation, signed-key expiry, migration/recovery, and multi-host deployment hardening remain open. This is an experimental build; do not use it for sensitive communications. See the [desktop prototype walkthrough](docs/PROTOTYPE.md) and [roadmap](docs/roadmap.md).

## What is Pulse?

Pulse is a native desktop messaging project built with Rust. It is a new protocol design informed by Halonyx; it is not wire-compatible with Halonyx's JavaScript clients. The relay is intended to handle encrypted payloads and opaque routing metadata, while message content and DLP scanning stay on the client.

The protocol core pins [Signal's libsignal](https://github.com/signalapp/libsignal) at commit [`b248c7c0fff748b3a105cdd224e9205144996b6c`](https://github.com/signalapp/libsignal/tree/b248c7c0fff748b3a105cdd224e9205144996b6c). No end-to-end security claim is made: the relay authenticates registered devices and queues ciphertext, but mailbox correctness, cross-platform durable-store recovery, and the security gates remain open.

## Available in this build

- Native desktop shell built with eframe and egui.
- Branded dark appearance by default with a saved light/dark preference, contrast-aware status badge, compact navigation rail, and scrollable page surface.
- Local encrypted account creation and restore, plus an encrypted verified-contact list. Contact trust requires the user to confirm the complete safety number through a separate trusted channel.
- Experimental encrypted messaging: sign in to a relay, load pre-keys only after verifying the contact identity, scan text with DLP, then send encrypted envelopes or exchange them manually. Inbox processing decrypts only messages from verified contacts and acknowledges them after the local vault commits. Local history is encrypted in the account vault.
- Local DLP draft inspection with block, warn, and redact policies, built-in checks, and editable custom regex rules. Drafts stay in memory.
- Session opt-in, read-only AT Protocol handle resolution. A result is a public DID hint, not a trusted messaging identity; the resolver sees the requested public handle and the client's IP address.
- Loopback relay with signed single-device registration, one-use XEdDSA challenge authentication, renewable short-lived bearer sessions, authenticated key publication/discovery, atomic one-time pre-key claims, and a durable mailbox. Mailboxes retain up to 100 messages/16 MiB per device for seven days; inbox rows are acknowledged after client-side decryption and local commit. `PULSE_RELAY_DB` selects its SQLite store; default data is kept outside the repo.
- Encrypted per-account SQLite vault backed by OS credential storage; local libsignal safety-number verification; and trusted post-quantum sessions. The Windows suite covers two-peer ratchet exchange across vault reopen and authenticated mailbox delivery. Linux/macOS tests and runtime validation for the current revision are pending.

## Build and run

Requirements: Rust 1.95 or newer, Cargo, a C/C++ toolchain and CMake, plus `protoc` on `PATH` for SPQR's generated protobufs.

Run workspace tests from the repository root with:

```powershell
cargo test --manifest-path rust/Cargo.toml --workspace --locked
```

If Cargo reports that `protoc` is missing, install Protobuf 36.2 and add its `bin` directory to `PATH`, or set `PROTOC` to the full path of `protoc.exe` before running Cargo.

```powershell
cd rust
cargo run -p pulse-desktop
```

Run the loopback relay in a separate terminal:

```powershell
cd rust
cargo run -p pulse-app
```

The relay accepts loopback `PULSE_BIND_ADDR` values only. To expose it remotely, place a TLS reverse proxy in front of the loopback listener, configure transport-level rate limiting, and review deployment hardening first. Set `PULSE_RELAY_DB` to change the local SQLite path.

## Project map

| Path | Purpose |
| --- | --- |
| [`rust/desktop`](rust/desktop) | Native desktop client |
| [`rust/core`](rust/core) | Shared DLP, AT Protocol lookup, and pinned libsignal integration boundary |
| [`rust/app`](rust/app) | Authenticated Axum relay API and transactional key directory |
| [`rust/PROTOCOL.md`](rust/PROTOCOL.md) | Protocol draft, open decisions, and required security gates |
| [`rust/DECISIONS.md`](rust/DECISIONS.md) | Architecture decisions |
| [`docs/SPEC.md`](docs/SPEC.md) | Legacy Halonyx behavior reference |
| [`docs/PORT_MAP.md`](docs/PORT_MAP.md) | Halonyx-to-Pulse behavior map |
| [`docs/REVISED_PLAN.md`](docs/REVISED_PLAN.md) | Implementation phases |
| [`docs/roadmap.md`](docs/roadmap.md) | Completed work and remaining milestones |
| [`docs/PROTOTYPE.md`](docs/PROTOTYPE.md) | Build, identity verification, and two-person demo walkthrough |
| [`docs/SPIKE_REPORT.md`](docs/SPIKE_REPORT.md) | libsignal and AT Protocol validation evidence |
| [`docs/DEVIATIONS.md`](docs/DEVIATIONS.md) | Recorded differences from the JavaScript reference |
| [`pulse_by_halonyx_brand_kit_v2`](pulse_by_halonyx_brand_kit_v2/pulse_by_halonyx_brand_kit/README.md) | Brand guide, logos, icons, and palette |

## Security gates before remote exposure

The mailbox contract is implemented for loopback development. The desktop supports encrypted send/receive, review and explicit discard of unverified inbox rows, automatic replenishment to a 100-key local one-time pre-key target and seven-day signed EC/Kyber pre-key refresh on sign-in and every ten minutes while connected. Retired private keys remain in the encrypted vault, publication failures are retryable, and the relay rejects rollback or key reuse. The relay applies bounded SQLite-backed IP quotas across authentication, key publication, messaging, acknowledgements, and pre-key claims; same-database processes share quota windows. The last verified Windows suite covered queue expiry/idempotency, malformed messages, per-device queue limits, authenticated HTTP routes, in-memory rate-limit behavior, session renewal, mailbox restart recovery, and bidirectional encrypted delivery; current SQLite quota and trusted-proxy changes need a fresh run. Exact trusted proxy IPs can be configured with `PULSE_TRUSTED_PROXY_IPS`; proxies must replace incoming `X-Forwarded-For` with one verified client address. Multi-host quota sharing remains open. Before remote exposure, define signed-key expiry and last-resort Kyber reuse, complete migration/recovery scenarios, and validate current changes on macOS and Linux. See [`rust/PROTOCOL.md`](rust/PROTOCOL.md) for the remaining gates and evidence.

## Brand tokens

The v2 brand kit defines Signal Ink `#080B0C`, Paper `#F7F8F8`, and Signal Lime `#D8FF4F`, with accessible light and dark surface guidance. The logo artwork is kept in the repository so app packaging and this README use the same approved assets.

## License

Pulse is intended to use AGPL-3.0-only, matching the pinned libsignal license. Review the obligations for redistribution and app-store distribution before release.

## Community

- [Contributing guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security Policy](SECURITY.md)
