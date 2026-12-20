# Pulse Rust application

This workspace contains the Rust relay, shared client core, and native desktop app. The local prototype includes account and contact views, chats, privacy tools, and opt-in read-only handle lookup. The desktop uses the Signal Ink/Lime theme with improved typography, light-mode controls, and direct Chats navigation. The server binds to loopback by default. Rust 1.95 or newer and protoc 36.2 are required.

**Planning estimate:** 45% complete, 55% remaining for the full product. The latest desktop compile check passed. Full workspace and hosted CI results for the latest revision remain unverified. See the [progress summary](../progress.md) and [roadmap](../docs/roadmap.md).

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
