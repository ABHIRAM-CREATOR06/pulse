# Pulse Rust application

This workspace contains the Rust Pulse server, shared client core, and native desktop app. The desktop app provides local account setup, an encrypted verified-contact list, an experimental manual encrypted-envelope exchange, a DLP draft preview with editable custom regex rules, and session opt-in read-only AT Protocol handle lookup. DLP preferences and rules persist in app settings; draft text remains in memory only. A DID result is only a public discovery hint and is not used as a messaging identity. The core pins libsignal at commit `b248c7c0fff748b3a105cdd224e9205144996b6c`; its encrypted SQLite vault and two-peer harness prove Windows ratchet recovery across close/reopen. Contact trust requires an exact safety-number comparison that the user has independently made out of band. There is no network transport or message history. The server binds to `127.0.0.1:3000` and serves `GET /healthz`. The desktop target uses Rust 1.95 or newer. Building libsignal also requires a working `protoc` compiler for SPQR's generated protobufs.

Run it from this directory with:

```powershell
cargo run -p pulse-desktop
```

Run the server health service with `cargo run -p pulse-app`. Set `PULSE_BIND_ADDR` to change its bind address. Account registration, desktop account setup, network messaging, relay message storage, file transfer, DID-document verification, and AT Protocol publishing are not implemented yet. The encrypted local vault and libsignal sessions are only exercised by tests and are not exposed in the desktop app. The DLP preview does not persist an audit log. Do not use this preview to send or store messages.
