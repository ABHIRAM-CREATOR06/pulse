# Pulse protocol draft

Status: design draft. This file is not an interoperability specification. No network message route may be enabled until the libsignal and persistence gates below pass and the open wire fields are reviewed.

## Accepted product constraints

- Pulse intentionally has a new cryptographic protocol and network format; JavaScript Halonyx clients will not interoperate.
- Native desktop is the initial client. The relay handles ciphertext, public pre-key data, and opaque routing metadata only.
- USID remains a private app pseudonym; `hashedUsid` is the private relay routing identifier. The relay does not require email or a DID.
- Public AT Protocol lookup and publishing are off by default. The currently implemented handle lookup is read-only and does not link a DID to a Pulse account.
- Initial group delivery uses pairwise fan-out. Group membership and content remain inside each encrypted message.
- New sessions must use the pinned libsignal revision's post-quantum ratchet. Pulse must not add a silent classical fallback.

## Candidate transport envelope

The relay needs an outer versioned frame to authenticate the sender, route an opaque message to a device, deduplicate mailbox delivery, and reject incompatible clients. The candidate shape is:

```json
{
  "v": 1,
  "id": "<random message id>",
  "recipient": "<hashedUsid>",
  "recipientDevice": 1,
  "kind": "signal | prekey",
  "ciphertext": "<base64 of CiphertextMessage::serialize()>"
}
```

`kind` is required because the pinned libsignal `CiphertextMessage::serialize()` bytes do not carry a standalone message-type discriminator. Map `CiphertextMessageType::Whisper` to `signal` and `CiphertextMessageType::PreKey` to `prekey`; reject other types on the pairwise route. This field list remains provisional and must be finalized with the client/server store schema. The client must base64-encode the exact bytes returned by `CiphertextMessage::serialize()` without parsing or rewriting libsignal protobufs. The relay rejects plaintext frames, invalid base64, unknown outer versions, oversized bodies, unauthenticated senders, and invalid recipient identifiers. It never logs ciphertext bodies or message text.

The sender is established from the authenticated connection; a client-supplied sender field is not trusted. The server adds its authenticated routing identity to delivery metadata. DIDs and USIDs are not placed in message frames. The relay learns the sender/recipient route hashes and timing as unavoidable delivery metadata.

Mailbox retention and caps should preserve the existing seven-day expiry and finite queue behavior unless the reviewed product spec changes them. Delivery must be transactional: a message is either committed once to the recipient mailbox or not accepted. Reconnect delivery is ordered by server acceptance time, with expired rows removed. Server delivery acknowledgement and client acknowledgement fields remain open.

## Key discovery and session setup

- The client publishes libsignal-compatible identity, signed EC pre-key, signed Kyber pre-key, and one-time pre-key public material through the relay's private key directory.
- A sender fetches one recipient device bundle and claims its one-time pre-key atomically in a relay transaction. A pre-key may be returned to at most one successful claimant.
- The relay never publishes one-time pre-keys in an AT Protocol repository. A last-resort Kyber pre-key must follow libsignal's base-key reuse rules and may not be deleted as if it were one-time.
- The sender constructs the exact pinned `libsignal_protocol::PreKeyBundle`, calls `initiate_session`, then encrypts the first payload. The receiver processes the serialized pre-key message before ordinary signal messages.
- `PublicDeviceBundle` version 1 is the device key-directory schema. Clients sign the EC and Kyber signed pre-keys with the device identity, and the relay verifies those signatures and validates public-key encodings. The first release registers device 1 only; multi-device enrollment is not supported.

## Relay device authentication

Relay authentication uses a short-lived, one-use server challenge signed by the device's existing libsignal identity key with libsignal XEdDSA. The signed transcript is the ASCII domain `pulse-relay-auth-v1` followed by NUL, the 32 raw bytes decoded from lowercase hexadecimal `hashedUsid`, the device ID as unsigned 32-bit big-endian, a 32-byte random challenge, and the challenge expiry as unsigned 64-bit Unix milliseconds. The challenge store persists only SHA-256(nonce), route, device, and expiry. Challenges expire after 120 seconds; at most four can be active per route/device. It consumes a challenge atomically before validating the proof, including on invalid proof, so replay cannot mint another token.

Bootstrap registration proves possession of the new identity key with the same challenge transcript, then stores the signed bundle and initial OPKs. The route is the high-entropy `hashedUsid`, and registration is first-writer-wins: the identity key cannot be replaced through the API. Session creation requires the registered identity and returns a random 32-byte bearer token. Only its SHA-256 hash is stored; a new session replaces the previous token for that device. Tokens expire after 15 minutes and can be revoked by logout. All authentication failures return a generic response.

Implemented endpoints:

| Method and path | Authentication | Behavior |
| --- | --- | --- |
| `POST /v1/auth/challenge` | None | Issue a bounded, expiring nonce for a route/device. |
| `POST /v1/auth/register` | Signed challenge | Register the initial device and its signed public bundle. Device ID must be 1. |
| `POST /v1/auth/session` | Signed challenge | Create or rotate the short-lived bearer token. |
| `DELETE /v1/auth/session` | Bearer token | Revoke the current token. |
| `GET /v1/keys/{route}/{device}` | Bearer token | Read signed device identity/pre-key material without consuming an OPK. |
| `PUT /v1/keys/self` | Bearer token | Refresh signed pre-keys and publish additional OPKs for the authenticated device. |
| `POST /v1/keys/{route}/{device}/claim` | Bearer token | Return the public bundle and atomically consume at most one OPK. |

The API caps JSON request bodies at 512 KiB. The service binds only to loopback because it does not terminate TLS; remote deployment requires a TLS reverse proxy and transport-level rate limiting. Relay state is stored in the configured SQLite file (`PULSE_RELAY_DB`, otherwise the OS application-data directory). The server exposes no mailbox or message-delivery endpoint, and the desktop does not yet call these routes. Account recovery/deletion, multi-device enrollment, pre-key expiry/refill policy, and a broader IP-level challenge rate limit remain open.

## Inner payload

The plaintext passed to libsignal is an application payload, not a network fallback. Candidate version 1 carries the existing Halonyx message/reaction envelope fields for text, Markdown, replies, groups, and reactions where those behavior-level semantics are retained. It is encrypted before transport. Network handlers must never accept the legacy local-history plaintext fallback.

DLP scanning runs client-side against plaintext immediately before encryption. The relay has no DLP role and must not receive plaintext matches, drafts, or audit entries.

## Local persistence and identity trust

- Every account's identity pair, registration ID, signed pre-keys, one-time pre-keys, Kyber pre-keys, sessions, trust decisions, and delivery cursors are isolated by account and device.
- Store mutations caused by one receive/encrypt operation must be committed atomically. The libsignal store traits do not provide a multi-store transaction; Pulse must implement a durable transaction boundary or use an equivalent staged commit.
- Session records must be persisted using libsignal serialization, including post-quantum ratchet state. Corrupt, incomplete, wrong-account, or unsupported-version state fails closed; the app must not create a fresh identity silently.
- Private key and session data must be encrypted at rest with an OS-backed key-storage boundary before account creation ships. DLP preferences may remain in the desktop settings store.
- An identity replacement is a visible trust event. Pause messages to/from the changed identity until the user verifies the new libsignal fingerprint out-of-band.
- Message replay and duplicate mailbox delivery must be rejected or idempotently acknowledged without rolling back ratchet state.

## Groups

For a group of N members, the sender encrypts one application payload separately for each member's libsignal session. A group operation has a stable group ID and per-recipient delivery state. Membership changes, partial failures, sender retries, duplicate delivery, and concurrent group updates need explicit behavior and bounded work before the feature ships.

## AT Protocol

The current read-only resolver displays only a public DID hint. It does not fetch a DID document, confirm the handle bidirectionally, link the DID to a Pulse identity, or fetch a key bundle. Before the DID can be trusted for discovery, Pulse must resolve both blessed DID methods, verify the document `id`, validate the current handle in both directions, and bind the key bundle to the DID with a reviewed signature scheme. User opt-in must clearly state that the association is public. One-time pre-key claims remain relay-side and atomic.

## Open protocol decisions

1. Stable UUIDv8 mapping from 256-bit `hashedUsid` to libsignal `ServiceId` and `ProtocolAddress` is implemented as ADR-008 and tested. Relay challenge authentication, single-device registration, session tokens, revocation, and key-directory routes are implemented.
2. Account recovery/deletion and multi-device enrollment policy.
3. Exact outer transport schema, message IDs, status acknowledgements, device routing, payload/body size limits, and expiry.
4. Signed pre-key expiry, key rotation/refill policy, and last-resort Kyber pre-key behavior.
5. OS-backed encryption for persistent local state on each supported desktop OS and crash-safe atomic writes across all libsignal stores.
6. Whether initial release supports one device per account or a multi-device account from day one.

## Required security gate before message routes

Run a two-party protocol harness against the exact pinned libsignal revision. It must establish fresh post-quantum sessions, exchange and authenticate messages in both directions, reject tampering/replay/invalid message types, close and reopen both stores and continue the ratchet, prove one-time pre-key claims are single-use under concurrency, isolate two accounts, preserve safety-number comparisons, pause on identity replacement, and fail closed for corrupt or partial persistence. Run the same build and cases in Windows MSVC, Linux, and macOS CI. No end-to-end security claim is permitted before this gate and review pass.

### Current gate evidence

`pulse-core::vault` now stores each account's libsignal identity and protocol records in a SQLite database encrypted with AES-256-GCM-SIV. A random per-account key is held by the OS credential store (keyring 4.2.0); a keyed record index hides logical record names. Each protocol operation uses one `BEGIN IMMEDIATE` transaction across sessions, identities, EC pre-keys, signed pre-keys, and Kyber pre-keys. Dropping a failed operation rolls it back.

On Windows MSVC, account and messaging tests cover encrypted-at-rest identity records, reopen, rollback, wrong-key rejection, missing-key failure, account key separation, safety-number trust and replacement, post-quantum ratchet continuation, tampering/replay rejection, and bounded encrypted history. Relay tests cover signed bootstrap registration, challenge expiry/replay/bounds, token rotation/revocation, signed bundle validation, authenticated directory operations, and atomic OPK claims. The HTTP integration test exercises registration, login, bundle read/update, OPK claim, logout, and revoked-token rejection. The latest workspace run passes 27 tests (18 core, 9 app), formatting, and the workspace build.

This is local test evidence only. Manually exported bundles omit one-time pre-keys; authenticated claims return at most one OPK, and the client adapter uses it to initialize libsignal. Local message history is stored inside the encrypted per-account vault and commits atomically with ratchet changes; it is bounded and clearable per conversation. Corrupt/partial database recovery, account migration/deletion, Linux/macOS keyring behavior, and hosted CI on other operating systems remain unverified. The desktop can exchange envelopes manually; no mailbox/message route is enabled.
