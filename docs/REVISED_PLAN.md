# Revised Pulse architecture and delivery plan

Status: working plan based on the approved defaults below. The two Phase 1 spikes are decision gates; they have not been run.

## Accepted decisions

1. Pulse will intentionally break cryptographic and network compatibility with the JavaScript Halonyx client. Halonyx remains a reference implementation, not a peer for Pulse. Existing JS tests remain useful for behavior that does not depend on the crypto protocol, including DLP, Markdown sanitizing, history semantics, and selected envelope behavior.
2. Public discovery is off by default. AT Protocol identity linking is opt-in and must be explained to users as a public identity association.
3. The first group implementation uses pairwise fan-out. This keeps the group design within the initial session model; sender-key or MLS designs can be evaluated separately if fan-out costs become material.
4. Pulse accepts the additional state and complexity of the post-quantum ratchet provided by the exact pinned libsignal revision. The spike must verify this behavior from that revision; no minimum-version claim is assumed here.
5. The user-facing client targets native desktop first. The browser Halonyx UI is a behavior reference; it is not reused as a Pulse client because its crypto and wire formats are incompatible.

## Architecture decisions

### Cryptographic core

- Use libsignal behind a narrow Pulse adapter. Pin an immutable revision and record its license, API surface, toolchain and build results in the spike report.
- Do not port Halonyx X3DH, Double Ratchet, HKDF labels, AES-GCM framing, JSON crypto envelope, or its Ed25519 signing scheme as Pulse's messaging protocol.
- Use libsignal's identity and fingerprint APIs for safety-number comparison. Values will not match Halonyx safety numbers.
- Keep durable identity, session, signed-prekey, one-time-prekey and Kyber-prekey state per account. Persistence must fail closed on corrupt, incomplete, or mismatched state. The adapter owns serialization boundaries and store transactions; libsignal owns protocol operations.
- Do not claim end-to-end security until session establishment, message authentication, replay handling, persistence restore, identity-change handling and multi-device behavior have explicit tests and review.

### Identity, discovery and relay privacy

- USID remains the private app-level pseudonym. `hashedUsid` remains the relay routing identifier for private mode. The relay account model must not require a DID or email address.
- Private mode exchanges USIDs through QR or a deep link and publishes no identity or key record to an AT Protocol repository.
- Public discovery is opt-in. If enabled, publish only the minimum discovery material required, and make the DID-to-Pulse-identity association clear before publishing. Treat repository records as public and potentially replicated; deletion does not guarantee removal of copies.
- Do not publish `hashedUsid` as a public discovery identifier. Public mode must use a separate rotating relay address so the public DID does not directly expose the private relay route.
- Treat an ATProto-published bundle as a discovery hint, not a trust anchor. Authenticate peers by comparing the libsignal fingerprint through an independent channel.
- One-time prekeys require atomic claim semantics. Public repository records cannot be assumed to provide atomic consumption. The spike must test concurrent reads/writes and identify a safe design; until one exists, do not advertise one-time keys from public records. A relay-side claim endpoint or signed-prekey-only bootstrap are candidate designs, subject to the spike.
- AT Protocol Spaces may provide access control, but are not an E2EE store. Never treat Spaces permissions as cryptographic confidentiality for messages, secrets, or private key material.

### Compatibility and migration

- Version Pulse's wire protocol independently and reject unsupported versions explicitly. Do not silently reinterpret old Halonyx frames as Pulse frames.
- Preserve behavior-level references from `SPEC.md` and `PORT_MAP.md` where they remain relevant. Mark crypto and wire assumptions that conflict with this plan as superseded before implementation begins.
- Old JavaScript golden vectors are not acceptance criteria for libsignal cryptography. Keep or add vectors only for retained, non-cryptographic formats and deterministic behavior.

## Delivery phases

### Phase 0: JavaScript behavior inventory - complete

`SPEC.md` and `PORT_MAP.md` capture the source behavior and tests. `DEVIATIONS.md` is reserved for implementation differences. This inventory is reference material and must not be read as a commitment to preserve the old crypto protocol.

### Phase 1: decision spikes - in progress

See `SPIKE_REPORT.md` for current evidence. The libsignal protocol tests did not run because official and vendored `protoc` binaries both fail to start on this Windows environment with system error 623. ATProto was checked read-only and no account-authorized mutations were attempted. The desktop now has a session opt-in read-only handle lookup; it is not key discovery and does not associate a DID with a Pulse account. Close the crypto and publishing gates before production messaging or ATProto record integration.

### Phase 2: revised product and protocol specification

Update the normative spec for new-version wire frames, identity and trust flows, persistent store schemas, account reset/recovery, contact discovery modes, group fan-out, migration boundaries and error handling. Record the accepted decisions as numbered ADRs in the Rust project plan. Resolve any spike findings that alter the architecture before coding.

### Phase 3: libsignal adapter and local state

Implement the Rust adapter and per-account stores. Gate on all supported platform builds, two-party session setup, bidirectional messages, replay/malformed-input rejection, fingerprint comparison, persistence close/reopen, account isolation, and corrupt-store failure behavior.

### Phase 4: versioned relay and client integration

Implement the new relay message envelope and Rust client integration. The relay stores and forwards ciphertext only. Gate on authenticated sender/recipient routing, offline mailbox behavior, size/rate limits, version negotiation and no plaintext acceptance.

### Phase 5: optional ATProto identity and discovery

Implement handle-to-DID resolution and public custom-record discovery only after explicit user opt-in. Keep private mode independent of ATProto availability. Gate on privacy review, record lifecycle behavior, authentication scopes, key rotation, stale-record handling and documented linkability.

### Phase 6: groups

Implement pairwise fan-out with explicit per-recipient delivery state and bounded work. Define membership changes, partial delivery, replay protection and group history semantics. Revisit sender keys or MLS only through a separate design decision.

### Phase 7: attachments and file transfer

Specify chunk encryption, integrity, size caps, resume behavior, expiry and relay storage cleanup. Keep metadata exposure documented.

### Phase 8: hardening

Complete threat review, fuzzing, dependency update policy, backup/restore and account deletion behavior, platform secure-storage integration, operational limits and incident response notes.

### Phase 9: packaging and release readiness

Package supported targets, publish reproducible build instructions, user-facing identity verification and recovery guidance, and measured resource usage. Do not claim interoperability with Halonyx.

## Go/no-go gates

- **License and distribution:** confirm the pinned libsignal revision's license and obligations for the intended distribution channels.
- **Platform viability:** build and run the same adapter spike on Linux, macOS and Windows MSVC, including required native tools and CI feasibility.
- **API adequacy:** prove the Rust APIs support required stores, session lifecycle, fingerprint verification and durable state restoration without depending on unstable private interfaces.
- **PQ behavior:** inspect the pinned revision and demonstrate the intended post-quantum ratchet behavior in a fresh session and after state restoration.
- **ATProto privacy and lifecycle:** demonstrate opt-in publishing and reading, account authorization, record update/removal, visibility, caching/linkability, and a safe prekey claim design before enabling discovery.
- **Product fit:** confirm account recovery, device changes and account deletion remain viable with the resulting state model.

If a gate fails, revise the design and record the decision before implementation proceeds. A spike is evidence, not a production readiness claim.

## Source notes

- libsignal repository and build requirements: [signalapp/libsignal](https://github.com/signalapp/libsignal)
- libsignal license: [LICENSE](https://github.com/signalapp/libsignal/blob/main/LICENSE)
- Signal post-quantum ratchet background: [SPQR](https://signal.org/blog/spqr/)
- ATProto public repository model: [Repository](https://atproto.com/specs/repository)
- ATProto account identity and DID documents: [Identity](https://atproto.com/guides/identity) and [DID specification](https://atproto.com/specs/did)
- ATProto Spaces confidentiality limits: [Spaces specification](https://atproto.com/specs/space)
- Bluesky built-in DM limitations: [Direct messages](https://bsky.social/about/blog/05-22-2024-direct-messages)
- Germ is a separate MLS integration, not standard ATProto E2EE messaging: [Germ integration](https://www.germnetwork.com/blog/integrating-germ-atproto)
