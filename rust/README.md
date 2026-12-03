# Pulse Rust application

This workspace contains the Rust Pulse server, shared client core, and native desktop app. The desktop app provides local account setup, an encrypted verified-contact list, an experimental manual encrypted-envelope exchange, a DLP draft preview with editable custom regex rules, and session opt-in read-only AT Protocol handle lookup. DLP preferences and rules persist in app settings; unsent drafts remain in memory only. A DID result is only a public discovery hint and is not used as a messaging identity. The core pins libsignal at commit `b248c7c0fff748b3a105cdd224e9205144996b6c`; its encrypted SQLite vault and two-peer harness prove Windows ratchet recovery across close/reopen. Contact trust requires an exact safety-number comparison that the user has independently made out of band. Local message history is encrypted at rest; there is no network transport. The server binds to `127.0.0.1:3000` and serves `GET /healthz`. The desktop target uses Rust 1.95 or newer. Building libsignal also requires a working `protoc` compiler for SPQR's generated protobufs.

Run it from this directory with:

```powershell
cargo run -p pulse-desktop
```

Run the server health service with `cargo run -p pulse-app`. Set `PULSE_BIND_ADDR` to change its bind address. The desktop supports local account setup, explicit safety-number trust, DLP checks, and experimental manual encrypted-envelope exchange; message history is stored in the account's encrypted vault. Automated network messaging, relay message storage, file transfer, DID-document verification, and AT Protocol publishing are not implemented. This is an early development build and makes no end-to-end security claim.

The GitHub Actions workflow checks formatting, tests the workspace, and builds the workspace on Windows, macOS, and Linux. Those hosted platform runs have not yet completed.
