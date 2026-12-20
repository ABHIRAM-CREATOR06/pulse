# Pulse Roadmap

Pulse is an experimental desktop messenger and loopback relay. This roadmap records work present in the repository and the remaining work described by the current protocol draft. Completion here means the capability is implemented or documented; it does not imply production readiness or an end-to-end security guarantee.

**Full-product planning estimate: 45% complete, 55% remaining.** The estimate uses equal weight for the ten phases in the [revised plan](REVISED_PLAN.md), with approximate credit for partial phases. It is not a release-readiness score. The desktop compile check passed for the latest visual pass. The latest full workspace and hosted CI results remain unverified. See [progress.md](../progress.md) for the summary.

| Phase | Estimated completion |
| --- | ---: |
| 0 · Behavior inventory | 100% |
| 1 · Decision spikes | 50% |
| 2 · Product and protocol specification | 80% |
| 3 · Local state and adapter | 70% |
| 4 · Relay and desktop integration | 70% |
| 5 · Optional identity and discovery | 30% |
| 6 · Groups | 0% |
| 7 · Attachments | 0% |
| 8 · Hardening | 40% |
| 9 · Packaging and release | 10% |

## Completed

- [x] Defined the product boundary: a new Rust protocol, not wire-compatible with the Halonyx JavaScript client; desktop first; public discovery off by default.
- [x] Added the Halonyx behavior inventory, port map, revised plan, spike report, deviation notes, and protocol draft.
- [x] Integrated libsignal at a pinned source revision, including post-quantum session support and safety-number fingerprints.
- [x] Implemented encrypted per-account SQLite vault storage, OS credential-store key handling, and transactional protocol-store updates.
- [x] Built the native eframe/egui desktop shell with local account setup, verified contacts, encrypted history, DLP inspection, and read-only opt-in handle lookup.
- [x] Applied the v2 brand tokens to the desktop with a persistent dark/light preference, high-contrast experimental badge, compact navigation rail, and scrollable page content.
- [x] Reworked the chat landing view to fill the desktop workspace, replace clipped guidance with responsive empty states, and provide direct first-run links to account, contact, relay, and privacy features.
- [x] Improved desktop typography, sidebar structure, empty-state cards, light-mode contrast, and Chats action navigation. Added [visual previews and contrast notes](desktop-visual-tokens.md).
- [x] Added a saved interface-size setting with 90%, 100%, 115%, and 130% options. The desktop compile check passed.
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

## Delivery sequence

The following milestones organize the remaining work. Check items off only when the deliverable and its evidence are available. Dates depend on staffing and platform results.

### M1 · Confirm the current prototype

- [x] Compile the desktop after the visual and navigation pass.
- [ ] Record a successful full workspace run for the current revision.
- [ ] Record hosted CI results for Windows, macOS, and Linux.
- [ ] Walk through first-run setup, navigation, light and dark appearance, and two-client messaging on supported platforms.
- [ ] Verify interface-size choices, persistence, and layout at the minimum window size on supported platforms.
- [ ] Record remaining defects and link them to tracked issues.

### M2 · Finish the local product experience

- [ ] Specify account recovery, deletion, and multi-device user journeys.
- [ ] Complete the outstanding recovery and lifecycle milestones above.
- [ ] Validate chat states, retry feedback, keyboard navigation, and window resizing.
- [ ] Update the [prototype walkthrough](PROTOTYPE.md) with confirmed platform results.

### M3 · Expand messaging features

- [ ] Define group creation, membership, history, and delivery expectations.
- [ ] Deliver group conversation screens and validate multi-client behavior.
- [ ] Define attachment size, progress, cancellation, and retry expectations.
- [ ] Deliver attachment UI and validate transfers across supported platforms.
- [ ] Decide whether public discovery belongs in the release scope.

### M4 · Prepare a release candidate

- [ ] Complete the deployment readiness gates above.
- [ ] Choose supported operating systems and packaging formats.
- [ ] Produce reproducible builds and installation instructions.
- [ ] Prepare release notes, user guidance, and a maintenance plan.
- [ ] Record a release decision against the agreed acceptance criteria.

## Tracking conventions

The phase percentages are planning estimates and should change when milestone evidence changes. A checked implementation item can still have separate validation work pending. Update [progress.md](../progress.md) and the README status summary when the overall estimate changes.
