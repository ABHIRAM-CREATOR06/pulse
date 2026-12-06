# Pulse Rust application

This workspace contains the Rust Pulse server, shared client core, and native desktop app. The desktop app provides local account setup, encrypted verified contacts and history, relay sign-in, verified-contact pre-key claims, one-time pre-key replenishment, DLP checks, and opt-in read-only AT Protocol handle lookup. It can send ciphertext through the relay mailbox and decrypt/ack messages from verified contacts; unverified rows can be reviewed by routing metadata and explicitly discarded. Manual envelope exchange remains available. Contact trust requires an exact safety-number comparison through a separate trusted channel. The core pins libsignal at commit `b248c7c0fff748b3a105cdd224e9205144996b6c` and has Windows-tested ratchet recovery across vault reopen. Tests exercise bidirectional encrypted mailbox delivery between two test clients; broader abuse-limit and cross-platform runs remain. The server binds to `127.0.0.1:3000` by default. The desktop target uses Rust 1.95 or newer. Building libsignal also requires a working `protoc` compiler for SPQR's generated protobufs.

Run the desktop from this directory with:

```powershell
cargo run -p pulse-desktop
```

Run the relay separately with `cargo run -p pulse-app`. `PULSE_BIND_ADDR` may select a loopback address and `PULSE_RELAY_DB` selects the SQLite path. Non-loopback binding is rejected. Do not expose the experimental mailbox remotely until its security gates pass; remote deployment will require a TLS reverse proxy and transport-level rate limiting. File transfer, DID-document verification, and AT Protocol publishing are not implemented. This is an early development build and makes no end-to-end security claim.

The GitHub Actions workflow checks formatting, tests the workspace, and builds the workspace on Windows, macOS, and Linux. The 32-test workspace suite passes locally on Windows MSVC; the recent keyring assertion fix still needs hosted macOS and Windows reruns.
