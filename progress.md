# Pulse Development Progress

**Updated:** 2026-12-15
**Current scope:** Native desktop messaging prototype and loopback relay. This status describes implemented repository work; it is not a production-readiness or security assessment.

## Verified recently

- Last verified Windows `rust/scripts/test.ps1` run: 42 tests passed, 0 failed (23 core, 19 app), before the current persistent-quota/proxy/background-maintenance changes.
- Locked Rust workspace compile check: passed.
- The desktop has authenticated relay sessions, verified-contact encrypted messaging, encrypted local history, and responsive workspace navigation.
- Active relay sessions renew in place every ten minutes; expired sessions fall back to identity-signed sign-in.
- Signed EC/Kyber keys refresh after seven days, and OPKs refill to a local target of 100 on sign-in and every ten minutes while connected. Publication failures remain retryable; retired private keys are retained.
- Relay quotas persist as hashed-IP windows in SQLite and are shared by processes using the same database. Optional exact-IP trusted proxies may supply a single `X-Forwarded-For` address. The relay remains loopback-only.
- Windows regression checks cover limiter bucket isolation/reset and `429 Retry-After`, session renewal, and mailbox restart with partial acknowledgement.
- Latest implementation commit `40bd7ea` is pushed to GitHub. Tangled rejected the configured SSH key, and its HTTPS endpoint did not resolve from this environment.

## Remaining for a dependable prototype

- [ ] Get a clean hosted CI run for the latest revision on Windows, macOS, and Ubuntu.
- [ ] Run the desktop, vault, ratchet, and two-client messaging scenarios on macOS and Linux, including OS keyring behavior.
- [x] Add and run regression coverage for in-memory relay IP quotas, session renewal, and mailbox restart/partial acknowledgement.
- [ ] Run the new SQLite-persistence and trusted-proxy quota checks against the current implementation.
- [ ] Expand recovery coverage for account isolation, corrupt or partial vault migrations, mailbox retry behavior, and invalid-message recovery. A client-restart-after-decrypt-before-ack regression case is now added but still needs execution.
- [ ] Validate key refresh and one-time pre-key refill failure/retry behavior through end-to-end relay flows.
- [ ] Review the threat model and persistence behavior across supported operating systems before making security claims.

## Required before remote relay deployment

- [ ] Add multi-host rate-limit sharing; current quotas share only through the same SQLite database.
- [ ] Define signed-key expiry and last-resort Kyber pre-key reuse behavior. Retired private keys remain stored while old bundle validity is unbounded.
- [ ] Add shared multi-host quotas and define edge connection/request limits. The service now caps request bodies, mailbox storage, per-IP request rates, and concurrent requests.
- [ ] Deploy only with TLS termination and edge rate limits after the security and cross-platform gates pass. The relay currently binds to loopback.

## Later product work

- [ ] Define account recovery, account deletion, and multi-device enrollment.
- [ ] Implement group messaging, including membership changes, partial delivery, retries, and bounded fan-out.
- [ ] Design encrypted attachment transfer with integrity, size limits, resume, expiry, and metadata rules.
- [ ] If public discovery is pursued, complete DID/handle verification, signed key binding, explicit public-link consent, and a separate rotating relay address.
- [ ] Define supported release targets, reproducible packaging, identity recovery guidance, and dependency maintenance.

See the [detailed roadmap](docs/roadmap.md) and [protocol/security notes](rust/PROTOCOL.md) for implementation context and constraints.
