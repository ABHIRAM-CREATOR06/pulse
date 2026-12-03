<div align="center">
  <img src="pulse_by_halonyx_brand_kit_v2/pulse_by_halonyx_brand_kit/logos/pulse-wordmark-dark.svg" alt="Pulse by Halonyx" width="320">
  <h1>Pulse by Halonyx</h1>
  <p><strong>A private, cross-platform desktop messenger in development.</strong></p>
  <p>Rust desktop client · Rust relay · libsignal protocol core</p>
</div>



> **Development status:** Pulse is not ready for network messaging. The desktop supports local accounts, safety-number verified contacts, and experimental manual exchange of encrypted envelopes. There is no authenticated relay account or automatic message delivery, and file transfer is not implemented.

## What is Pulse?

Pulse is a native desktop messaging project built with Rust. It is a new protocol design informed by Halonyx; it is not wire-compatible with Halonyx's JavaScript clients. The relay is intended to handle encrypted payloads and opaque routing metadata, while message content and DLP scanning stay on the client.

The protocol core pins [Signal's libsignal](https://github.com/signalapp/libsignal) at commit [`b248c7c0fff748b3a105cdd224e9205144996b6c`](https://github.com/signalapp/libsignal/tree/b248c7c0fff748b3a105cdd224e9205144996b6c). No end-to-end security claim is made: the desktop can encrypt and decrypt locally verified envelopes for manual copy/paste transfer, while the relay has no messaging endpoint and cross-platform durable-store recovery gates remain open.

## Available in this build

- Native desktop shell built with eframe and egui.
- Local encrypted account creation and restore, plus an encrypted verified-contact list. Contact trust requires the user to confirm the complete safety number through a separate trusted channel.
- Experimental manual message exchange: share a versioned signed public bundle without OPKs, verify its identity, establish a post-quantum session, scan text with DLP, then copy/paste encrypted envelopes. Local history is encrypted in the account vault; there is no automated relay transport.
- Local DLP draft inspection with block, warn, and redact policies, built-in checks, and editable custom regex rules. Drafts stay in memory.
- Session opt-in, read-only AT Protocol handle resolution. A result is a public DID hint, not a trusted messaging identity; the resolver sees the requested public handle and the client's IP address.
- Loopback relay shell with `GET /healthz` on `127.0.0.1:3000`.
- Encrypted per-account SQLite vault backed by OS credential storage; local libsignal safety-number verification; a SQLite relay key directory with single-use atomic pre-key claims; and core APIs for trusted post-quantum session setup plus encrypted versioned envelopes and local history. Windows tests exercise two-peer message exchange across vault reopen. Network transport is not implemented; manual envelope copy/paste is experimental and no cross-platform security claim is made.

## Build and run

Requirements: Rust 1.95 or newer, Cargo, a C/C++ toolchain and CMake, plus `protoc` on `PATH` for SPQR's generated protobufs.

```powershell
cd rust
cargo run -p pulse-desktop
```

Run the loopback health service in a separate terminal:

```powershell
cd rust
cargo run -p pulse-app
```

The server can bind to another address with `PULSE_BIND_ADDR`. Keep it on loopback unless you have configured and reviewed a secure deployment.

## Project map

| Path | Purpose |
| --- | --- |
| [`rust/desktop`](rust/desktop) | Native desktop client |
| [`rust/core`](rust/core) | Shared DLP, AT Protocol lookup, and pinned libsignal integration boundary |
| [`rust/app`](rust/app) | Axum relay shell and health endpoint |
| [`rust/PROTOCOL.md`](rust/PROTOCOL.md) | Protocol draft, open decisions, and required security gates |
| [`rust/DECISIONS.md`](rust/DECISIONS.md) | Architecture decisions |
| [`docs/SPEC.md`](docs/SPEC.md) | Legacy Halonyx behavior reference |
| [`docs/PORT_MAP.md`](docs/PORT_MAP.md) | Halonyx-to-Pulse behavior map |
| [`docs/REVISED_PLAN.md`](docs/REVISED_PLAN.md) | Implementation phases |
| [`docs/SPIKE_REPORT.md`](docs/SPIKE_REPORT.md) | libsignal and AT Protocol validation evidence |
| [`docs/DEVIATIONS.md`](docs/DEVIATIONS.md) | Recorded differences from the JavaScript reference |
| [`pulse_by_halonyx_brand_kit_v2`](pulse_by_halonyx_brand_kit_v2/pulse_by_halonyx_brand_kit/README.md) | Brand guide, logos, icons, and palette |

## Security gates before messaging

Message routes stay disabled until Pulse has a reviewed wire contract and completes the remaining recovery and failure gates. The Windows harness proves encrypted persistent ratchet continuation, route-to-ACI mapping, explicit fingerprint trust, and atomic single-use key claims. Open work includes authenticated registration/claim routes, corrupt-state recovery, and Linux/macOS builds. See [`rust/PROTOCOL.md`](rust/PROTOCOL.md) for the full acceptance criteria and current evidence.

## Brand tokens

The v2 brand kit defines Signal Ink `#080B0C`, Paper `#F7F8F8`, and Signal Lime `#D8FF4F`, with accessible light and dark surface guidance. The logo artwork is kept in the repository so app packaging and this README use the same approved assets.

## License

Pulse is intended to use AGPL-3.0-only, matching the pinned libsignal license. Review the obligations for redistribution and app-store distribution before release.
