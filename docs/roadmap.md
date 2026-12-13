# Pulse Roadmap

Pulse is an experimental desktop messenger and loopback relay. This roadmap records work present in the repository and the remaining work described by the current protocol draft. Completion here means the capability is implemented or documented; it does not imply production readiness or an end-to-end security guarantee.

## Completed

- [x] Defined the product boundary: a new Rust protocol, not wire-compatible with the Halonyx JavaScript client; desktop first; public discovery off by default.
- [x] Added the Halonyx behavior inventory, port map, revised plan, spike report, deviation notes, and protocol draft.
- [x] Integrated libsignal at a pinned source revision, including post-quantum session support and safety-number fingerprints.
- [x] Implemented encrypted per-account SQLite vault storage, OS credential-store key handling, and transactional protocol-store updates.
- [x] Built the native eframe/egui desktop shell with local account setup, verified contacts, encrypted history, DLP inspection, and read-only opt-in handle lookup.
- [x] Applied the v2 brand tokens to the desktop with a persistent dark/light preference, high-contrast experimental badge, compact navigation rail, and scrollable page content.
- [x] Reworked the chat landing view to fill the desktop workspace, replace clipped guidance with responsive empty states, and provide direct first-run links to account, contact, relay, and privacy features.
- [x] Implemented relay challenge authentication, device registration, renewable short-lived bearer sessions, key publication/discovery, and atomic one-time pre-key claims.
- [x] Implemented the loopback SQLite mailbox with encrypted-envelope delivery, deduplication, expiry, bounded queues, inbox acknowledgement, and sender/device isolation.
- [x] Connected desktop relay sign-in, verified-contact session setup, encrypted send/receive, local commit before acknowledgement, unverified-message review/discard, and automatic one-time pre-key refill to a 100-key local target on sign-in.
- [x] Added signed EC/Kyber pre-key rotation, encrypted retention of retired private keys, retryable publication, and seven-day refresh/refill maintenance every ten minutes while signed in.
- [x] Added bounded per-peer rate limits for authentication, key publication, messaging, acknowledgements, and one-time pre-key claims.
- [x] Added Windows regression coverage for per-IP quota isolation, fixed-window reset, `429 Retry-After`, bearer session renewal, and mailbox restart after partial acknowledgement.
- [x] Added Windows `protoc` setup/test automation and a Windows-tested two-client messaging and vault recovery suite.
- [x] Added `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `SECURITY.md`, GitHub bug/feature issue forms, and a pull request template.

## In progress

- [ ] Get a clean CI run for the current `main` revision on Windows, macOS, and Ubuntu. The repository documents successful runs for earlier revisions; re-confirm after changes.
- [ ] Run the same desktop, vault, ratchet, and two-client mailbox scenarios on macOS and Linux, including each platform's keyring behavior.
- [ ] Re-run the Windows suite for the latest SQLite quota, trusted-proxy, and periodic key-maintenance changes; those changes have not yet been executed in this environment.
- [ ] Expand integrated tests for account isolation, partial/corrupt database recovery and migration, mailbox retry behavior, invalid-message recovery, and client recovery after partial acknowledgement.

## Pending before any remote relay deployment

- [ ] Define signed-key expiry and last-resort Kyber-key reuse behavior. Seven-day rotation and a 100-key local OPK target are maintained on sign-in and every ten minutes while connected; retired private keys are retained because stale-bundle validity is not yet bounded.
- [ ] Complete the remaining abuse gates: multi-host rate-limit sharing and operational request limits. Trusted proxy IPs are explicitly configured, and hashed-IP quota windows persist/share across processes using the same SQLite database.
- [ ] Complete cross-platform persistence and recovery validation, then review the full threat model and operational hardening.
- [ ] Deploy only behind TLS termination and transport-level rate limiting after the preceding gates pass. The relay intentionally binds to loopback today.

## Later product work

- [ ] Specify account recovery, account deletion, and multi-device enrollment before implementing those flows.
- [ ] Implement group messaging using the accepted pairwise fan-out model, including membership changes, partial delivery, retries, and bounded work.
- [ ] Design encrypted attachment transfer, including chunk integrity, size limits, resume behavior, expiry, and metadata exposure.
- [ ] If public discovery is pursued, implement DID-document and bidirectional handle verification, signed key binding, explicit public-link consent, and a separate rotating relay address. Keep publishing off by default until lifecycle and privacy behavior are validated.
- [ ] Define packaging, supported release targets, reproducible release builds, user-facing identity verification/recovery guidance, and ongoing dependency maintenance.

## Current release boundary

The desktop and relay are for local development. The relay is loopback-only, AT Protocol lookup is read-only, and no production release or end-to-end security guarantee is provided. See [the protocol draft](../rust/PROTOCOL.md) for implementation details and gate evidence, and [the revised plan](REVISED_PLAN.md) for the phase plan.
