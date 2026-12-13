# Pulse Rust application

This workspace contains the Rust Pulse server, shared client core, and native desktop app. The desktop app provides local account setup, encrypted verified contacts and history, relay sign-in, verified-contact pre-key claims, automatic sign-in replenishment to a 100-key local one-time pre-key target, seven-day signed EC/Kyber pre-key refresh on sign-in and every ten minutes while connected, DLP checks, and opt-in read-only AT Protocol handle lookup. It can send ciphertext through the relay mailbox and decrypt/ack messages from verified contacts; unverified rows can be reviewed by routing metadata and explicitly discarded. Manual envelope exchange remains available. Contact trust requires an exact safety-number comparison through a separate trusted channel. The desktop follows the repository's Signal Ink/Lime theme, defaults to dark appearance, saves the light/dark preference, fills the workspace at desktop size, and presents first-run actions directly from Chats. Retired pre-key material stays encrypted for in-flight sessions, failed rotations can be republished, and the relay rejects signed-key rollback. The core pins libsignal at commit `b248c7c0fff748b3a105cdd224e9205144996b6c` and has Windows-tested ratchet recovery across vault reopen. The last verified Windows suite passed 42 tests (23 core, 19 app), including bidirectional encrypted delivery, pre-key rotation, malformed input, concurrent queue limits, vault tamper recovery, per-IP quota enforcement, session renewal, and mailbox restart recovery. Current SQLite quota persistence, trusted-proxy handling, and periodic key maintenance still need a new run. The relay stores bounded per-IP quota windows as hashed keys in SQLite, shared across processes using the same database. Configure `PULSE_TRUSTED_PROXY_IPS` with exact proxy addresses before trusting a single overwritten `X-Forwarded-For` value; multi-host quota sharing remains open. The server binds to `127.0.0.1:3000` by default. The desktop target uses Rust 1.95 or newer. Building libsignal also requires Protocol Buffers compiler (`protoc`) 36.2 for SPQR's generated protobufs.

For a step-by-step two-person manual messaging demo, see the [desktop prototype walkthrough](../docs/PROTOTYPE.md).

### Windows build prerequisite

On Windows, run the helper from this directory. It installs pinned `protoc` 36.2 under the ignored `.tools` directory, verifies the official release archive's SHA-256, sets `PROTOC` for the current process, and runs the locked workspace suite:

```powershell
.\scripts\test.ps1
```

If you already installed `protoc` elsewhere, set `$env:PROTOC` to its full path and run `cargo test --workspace --locked` directly. GitHub Actions installs version 36.2 automatically.

Run the desktop from this directory with:

```powershell
cargo run -p pulse-desktop
```

Run the relay separately with `cargo run -p pulse-app`. `PULSE_BIND_ADDR` may select a loopback address, `PULSE_RELAY_DB` selects the SQLite path, and `PULSE_TRUSTED_PROXY_IPS` lists exact comma-separated proxy IPs trusted for client-IP quotas. Non-loopback binding is rejected. Do not expose the experimental mailbox remotely until its security gates pass; remote deployment will require a TLS reverse proxy and transport-level rate limiting. File transfer, DID-document verification, and AT Protocol publishing are not implemented. This is an early development build and makes no end-to-end security claim.

The GitHub Actions workflow checks formatting, tests the workspace, and builds the workspace on Windows, macOS, and Linux. Each runner installs `protoc` before the Cargo steps.
