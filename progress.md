# Pulse Development Progress

**Updated:** 2026-12-13  
**Current scope:** Native desktop messaging prototype and loopback relay. This status describes implemented repository work; it is not a production-readiness or security assessment.

## Verified recently

- Windows `rust/scripts/test.ps1`: 42 tests passed, 0 failed (23 core, 19 app).
- Locked Rust workspace compile check: passed.
- The desktop has authenticated relay sessions, verified-contact encrypted messaging, encrypted local history, and responsive workspace navigation.
- Active relay sessions renew in place every ten minutes; expired sessions fall back to identity-signed sign-in.
- Authenticated sign-in refreshes signed EC/Kyber keys when they are seven days old and refills the local one-time pre-key pool to a target of 100. Publication failures remain retryable.
- Relay requests have bounded, in-memory per-peer IP quotas. The relay remains loopback-only.
- Windows regression checks cover limiter bucket isolation/reset and `429 Retry-After`, session renewal, and mailbox restart with partial acknowledgement.
- Latest implementation commits are pushed to GitHub and Tangled; this document records the outstanding work.

## Remaining for a dependable prototype

- [ ] Get a clean hosted CI run for the latest revision on Windows, macOS, and Ubuntu.
- [ ] Run the desktop, vault, ratchet, and two-client messaging scenarios on macOS and Linux, including OS keyring behavior.
- [x] Add and run regression coverage for relay IP quotas and verify session-renewal behavior.
- [ ] Expand recovery coverage for account isolation, corrupt or partial vault migrations, mailbox retry behavior, invalid-message recovery, and client recovery after partial inbox acknowledgement.
- [ ] Validate key refresh and one-time pre-key refill failure/retry behavior through end-to-end relay flows.
- [ ] Review the threat model and persistence behavior across supported operating systems before making security claims.

## Required before remote relay deployment

- [ ] Add trusted-proxy client IP handling and deployment-wide rate limits; current quotas use the TCP peer address, reset on restart, and are not shared across relay instances.
- [ ] Define signed-key expiry and background rotation while the desktop is open. The current seven-day refresh runs at authenticated sign-in and does not remove retired private keys.
- [ ] Specify last-resort Kyber pre-key reuse behavior and complete operational request/resource limits.
- [ ] Deploy only with TLS termination and edge rate limits after the security and cross-platform gates pass. The relay currently binds to loopback.

## Later product work

- [ ] Define account recovery, account deletion, and multi-device enrollment.
- [ ] Implement group messaging, including membership changes, partial delivery, retries, and bounded fan-out.
- [ ] Design encrypted attachment transfer with integrity, size limits, resume, expiry, and metadata rules.
- [ ] If public discovery is pursued, complete DID/handle verification, signed key binding, explicit public-link consent, and a separate rotating relay address.
- [ ] Define supported release targets, reproducible packaging, identity recovery guidance, and dependency maintenance.

See the [detailed roadmap](docs/roadmap.md) and [protocol/security notes](rust/PROTOCOL.md) for implementation context and constraints.
