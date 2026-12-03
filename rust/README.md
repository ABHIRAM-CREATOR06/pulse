# Pulse Rust application

This workspace contains the Rust Pulse server, shared client core, and native desktop app. The desktop app provides local account setup, encrypted verified contacts and history, experimental manual encrypted-envelope exchange, DLP checks, and opt-in read-only AT Protocol handle lookup. Contact trust requires an exact safety-number comparison through a separate trusted channel. The core pins libsignal at commit `b248c7c0fff748b3a105cdd224e9205144996b6c` and has Windows-tested ratchet recovery across vault reopen. The relay implements signed single-device registration, replay-safe challenge authentication, short-lived bearer sessions, authenticated key publication, and atomic one-time pre-key claims. The desktop does not yet use those relay APIs; automated mailbox delivery is not implemented. The server binds to `127.0.0.1:3000` by default. The desktop target uses Rust 1.95 or newer. Building libsignal also requires a working `protoc` compiler for SPQR's generated protobufs.

Run it from this directory with:

```powershell
cargo run -p pulse-desktop
```

Run the relay with `cargo run -p pulse-app`. `PULSE_BIND_ADDR` may select a loopback address and `PULSE_RELAY_DB` selects the SQLite path. Non-loopback binding is rejected; remote deployments require a TLS reverse proxy and rate limiting. The desktop supports local account setup, explicit safety-number trust, DLP checks, and experimental manual encrypted-envelope exchange; message history is stored in the account's encrypted vault. Mailbox delivery, file transfer, DID-document verification, and AT Protocol publishing are not implemented. This is an early development build and makes no end-to-end security claim.

The GitHub Actions workflow checks formatting, tests the workspace, and builds the workspace on Windows, macOS, and Linux. Those hosted platform runs have not yet completed.
