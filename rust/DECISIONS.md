# Pulse Rust decisions

## ADR-001: Server is the first Rust application entry point

Status: accepted (2026-12-03)

Context: the source analysis identifies `backend/server.js` as the application server entry point. The benchmark scripts are separate CLI entry points. The product plan prioritizes the relay and client integration before packaging.

Decision: start the Rust application as an HTTP server. Keep benchmark commands as later port units.

Consequences: the first Rust binary is not a desktop client and does not yet provide chat. A UI remains a later deliverable.

## ADR-002: Use Axum and Tokio for the server shell

Status: accepted (2026-12-03)

Context: the whole-app migration analysis recommends Axum as the partial replacement for Express. Tokio provides the async runtime required by Axum and the planned WebSocket relay.

Decision: use Axum 0.8 and Tokio for the Rust server. Bind to loopback only until the service has a reviewed TLS deployment; remote access must go through a TLS reverse proxy.

Consequences: HTTP middleware and route behavior still need to be characterized. The server rejects non-loopback `PULSE_BIND_ADDR` values. This decision does not assert Express compatibility.

## ADR-003: Keep the first executable slice non-messaging

Status: accepted (2026-12-03)

Context: the libsignal runtime spike did not run because the current build environment lacks `protoc`; the AT Protocol spike was read-only. The revised architecture prohibits production messaging before the crypto, store, and wire contracts are verified.

Decision: keep mailbox and message-delivery routes disabled until the protocol and persistence gates pass. Health, authentication, and public-key directory endpoints are allowed; never add plaintext or placeholder crypto message routes.

Consequences: the scaffold is not a usable automated chat product yet. Local libsignal messaging and authenticated key discovery exist, while mailbox delivery remains open.

## ADR-004: AT Protocol remains optional and read-only in this slice

Status: accepted (2026-12-03)

Context: the user asked to complete read-only validation and did not authorize account writes. Public discovery is off by default.

Decision: do not add OAuth, repository record, or public discovery routes to the initial server.

Consequences: the current app makes no AT Protocol requests and does not associate a DID with a Pulse identity.

## ADR-005: The user-facing client is a native desktop app

Status: accepted (2026-12-03)

Context: the user selected a desktop client. The existing Halonyx browser client is a behavior reference only because its crypto and network formats are incompatible with the new protocol.

Decision: build a native Rust desktop client with eframe/egui and a separate Rust relay server. Share platform-independent logic through `pulse-core`.

Consequences: the desktop client is the first user interface target. Browser support is not included in the initial application. Application state and key storage must be designed for desktop OS secure storage before account/session implementation.

## ADR-006: Set the workspace MSRV to Rust 1.95

Status: accepted (2026-12-03)

Context: the selected eframe 0.38.0 release requires Rust 1.95. The current build toolchain is Rust 1.97.1.

Decision: set the workspace minimum supported Rust version to 1.95 and retain the current eframe release.

Consequences: Rust 1.93 and 1.94 cannot build the desktop app. CI must include Rust 1.95 or newer.

## ADR-007: Keep AT Protocol lookup read-only and opt-in

Status: accepted (2026-12-03)

Context: the user authorized read-only validation and chose public discovery off by default. A handle lookup can reveal a public DID, but a DID is not a messaging-key trust decision and the handle-to-DID association is public.

Decision: expose a desktop-only, session opt-in lookup through the fixed public `com.atproto.identity.resolveHandle` endpoint. Do not send a Pulse ID or relay address. Do not authenticate, fetch key records, publish records, or link the returned DID to a Pulse account. Treat the result as a discovery hint only.

Consequences: the lookup does not complete public identity discovery or key verification. Before any DID is used for peer identity, Pulse must fetch and validate its DID document, confirm the handle bidirectionally, and still verify the libsignal fingerprint independently. Record publishing remains disabled pending a user-authorized account lifecycle and atomic prekey-claim design.

## ADR-008: Derive an internal libsignal service ID from the relay route

Status: accepted (2026-12-03)

Context: libsignal authenticates protocol addresses only when their names parse as UUID-based ACI/PNI service IDs. Pulse routes use 256-bit `hashedUsid` values that cannot be used directly. Publishing the internal UUID would reveal a stable cross-service identifier.

Decision: derive a local UUIDv8 ACI by hashing `pulse-internal-aci-v1\0 || decoded_hashedUsid` with SHA-256, taking the first 128 bits, and setting the RFC UUIDv8 version and variant bits. Keep the full `hashedUsid` for relay routing. Use libsignal device IDs 1 through 127; the derived UUID never appears in a relay envelope, AT Protocol record, or user-facing identity.

Consequences: clients that use this address scheme derive the same internal service ID for a route, and libsignal includes valid addresses in message authentication. The mapping is pinned by `pulse-core::addressing` tests. Changing the domain or mapping later requires a protocol version migration. This mapping is not an authentication or trust mechanism.

## ADR-009: Require explicit libsignal fingerprint confirmation

Status: accepted (2026-12-03)

Context: silent trust-on-first-use or automatic identity replacement would let a key-directory attacker change the peer identity without a visible trust decision. The new protocol uses libsignal fingerprints, not Halonyx safety numbers.

Decision: compute version 2 display fingerprints with 5,200 iterations through the pinned libsignal fingerprint API. Store reads report unknown or changed identities as untrusted. Session callbacks cannot add or replace a peer key; the account transaction accepts a key only when the supplied display fingerprint matches exactly. The desktop contact flow displays the value, requires an out-of-band comparison acknowledgement, and passes the exact confirmed value to the encrypted account transaction.

Consequences: first-contact session setup and changed-key communication fail closed unless a caller performs the verification step. The core and desktop flow are implemented; the core comparison and persistence behavior is covered by a local test. Peer-to-peer contact exchange remains manual and there is no network message route.

## ADR-010: Authenticate relay devices with libsignal XEdDSA challenges

Status: accepted (2026-12-03)

Context: the relay needs proof of route/device ownership without adding an unrelated signing identity or treating a DID as a trust anchor.

Decision: issue a 32-byte random challenge with a 120-second expiry. The device signs a domain-separated transcript containing its 32-byte route, device ID, challenge, and expiry with its existing libsignal identity key. Consume challenges atomically before proof validation. Store only hashes of the challenge nonce and bearer token. Bearer tokens last 15 minutes and rotate per device.

Consequences: bootstrap registration is first-writer-wins for high-entropy route IDs and limited to device 1. Multi-device authorization, account recovery/deletion, IP-level rate limits, and TLS termination remain separate work. Invalid proof attempts cannot reuse a challenge.

## ADR-011: Require authenticated access to relay key operations

Status: accepted (2026-12-03)

Context: signed bundles and one-time pre-keys are public key material, but unauthenticated registration and claims permit route squatting and OPK draining.

Decision: require an active bearer token for bundle reads, bundle refreshes, and OPK claims. Registration requires a valid identity-signed challenge; the identity key is immutable after first registration. Bundle signatures and key encodings are verified before persistence, and OPK claims remain atomic.

Consequences: a client must bootstrap/refresh a session before using the key directory. The desktop does not yet call these endpoints, and automated message delivery is not implemented.
