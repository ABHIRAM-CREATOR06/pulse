# Pulse Rust application

This workspace contains the Rust Pulse server, shared client core, and native desktop app. The desktop app provides a local DLP draft preview with editable custom regex rules, plus a session opt-in read-only AT Protocol handle lookup. DLP preferences and rules persist in app settings; draft text remains in memory only. A DID result is only a public discovery hint and is not used as a messaging identity. The core pins libsignal at commit `b248c7c0fff748b3a105cdd224e9205144996b6c`; a test-only in-memory session harness exercises two-peer exchange and rejection cases. The app does not send messages. The server binds to `127.0.0.1:3000` and serves `GET /healthz`. The desktop target uses Rust 1.95 or newer. Building libsignal also requires a working `protoc` compiler for SPQR's generated protobufs.

Run it from this directory with:

```powershell
cargo run -p pulse-desktop
```

Run the server health service with `cargo run -p pulse-app`. Set `PULSE_BIND_ADDR` to change its bind address. Account registration, messaging, durable message storage, cryptographic sessions, file transfer, DID-document verification, and AT Protocol publishing are not implemented yet. The DLP preview does not persist an audit log. Do not use this preview to send or store messages.
