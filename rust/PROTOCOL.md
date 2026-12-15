# Pulse protocol draft

Status: experimental loopback implementation. This file is not an interoperability specification. Mailbox routes are implemented for local development; do not expose them remotely until the cross-platform persistence and mailbox security gates below pass.

## Accepted product constraints

- Pulse intentionally has a new cryptographic protocol and network format; JavaScript Halonyx clients will not interoperate.
- Native desktop is the initial client. The relay handles ciphertext, public pre-key data, and opaque routing metadata only.
- USID remains a private app pseudonym; `hashedUsid` is the private relay routing identifier. The relay does not require email or a DID.
- Public AT Protocol lookup and publishing are off by default. The currently implemented handle lookup is read-only and does not link a DID to a Pulse account.
- Initial group delivery uses pairwise fan-out. Group membership and content remain inside each encrypted message.
- New sessions must use the pinned libsignal revision's post-quantum ratchet. Pulse must not add a silent classical fallback.

## Version 1 transport envelope

The outer version 1 frame authenticates the sender through the bearer session, routes an opaque message to a device, deduplicates mailbox submission, and rejects incompatible clients. Its shape is:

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

`kind` is required because the pinned libsignal `CiphertextMessage::serialize()` bytes do not carry a standalone message-type discriminator. Map `CiphertextMessageType::Whisper` to `signal` and `CiphertextMessageType::PreKey` to `prekey`; reject other types on the pairwise route. The client base64-encodes the exact bytes returned by `CiphertextMessage::serialize()` without parsing or rewriting libsignal protobufs. The relay validates version, message ID, recipient route/device, base64, and size, but does not inspect libsignal ciphertext. Ciphertext is limited to 96 KiB. The relay does not log message bodies or plaintext.

The sender is established from the authenticated connection; a client-supplied sender field is not trusted. The server adds its authenticated routing identity to delivery metadata. DIDs and USIDs are not placed in message frames. The relay learns the sender/recipient route hashes and timing as unavoidable delivery metadata.

Delivery is transactional: a message is either committed to the recipient mailbox or not accepted. Duplicate submissions from the same sender device with the same message ID and identical destination/payload return the original delivery ID for seven days, even after acknowledgement. Reusing the ID with different content returns a conflict. Inbox reads return the oldest 50 messages without deleting them. The receiver acknowledges each row only after successful decryption and local vault commit; replayed rows may be acknowledged because their plaintext is already in local history. Unverified or undecryptable messages remain pending and are shown in a desktop review list by abbreviated sender route and device. The user can explicitly discard a row through recipient-scoped acknowledgement; the ciphertext and plaintext are not displayed in this list.

## Key discovery and session setup

- The client publishes libsignal-compatible identity, signed EC pre-key, signed Kyber pre-key, and one-time pre-key public material through the relay's private key directory.
- A sender fetches one recipient device bundle and claims its one-time pre-key atomically in a relay transaction. A pre-key may be returned to at most one successful claimant.
- On authenticated sign-in, the client replenishes the local one-time pre-key pool to 100 when below target, and retries publication of pending keys. The owner can also trigger a manual refill. IDs increase monotonically and never reuse consumed IDs. New pre-keys are stored in the encrypted vault before append-only relay publication; pending publication IDs remain recorded until the relay confirms. Repeating an append is idempotent for identical public keys, including after a successful publish whose response was lost.
- The relay never publishes one-time pre-keys in an AT Protocol repository. A last-resort Kyber pre-key must follow libsignal's base-key reuse rules and may not be deleted as if it were one-time.
- The sender constructs the exact pinned `libsignal_protocol::PreKeyBundle`, calls `initiate_session`, then encrypts the first payload. The receiver processes the serialized pre-key message before ordinary signal messages.
- `PublicDeviceBundle` version 1 is the device key-directory schema. Clients sign the EC and Kyber signed pre-keys with the device identity, and the relay verifies those signatures and validates public-key encodings. The first release registers device 1 only; multi-device enrollment is not supported.

## Relay device authentication

Relay authentication uses a short-lived, one-use server challenge signed by the device's existing libsignal identity key with libsignal XEdDSA. The signed transcript is the ASCII domain `pulse-relay-auth-v1` followed by NUL, the 32 raw bytes decoded from lowercase hexadecimal `hashedUsid`, the device ID as unsigned 32-bit big-endian, a 32-byte random challenge, and the challenge expiry as unsigned 64-bit Unix milliseconds. The challenge store persists only SHA-256(nonce), route, device, and expiry. Challenges expire after 120 seconds; at most four can be active per route/device. It consumes a challenge atomically before validating the proof, including on invalid proof, so replay cannot mint another token.

Bootstrap registration proves possession of the new identity key with the same challenge transcript, then stores the signed bundle and initial OPKs. The route is the high-entropy `hashedUsid`, and registration is first-writer-wins: the identity key cannot be replaced through the API. Session creation requires the registered identity and returns a random 32-byte bearer token. Only its SHA-256 hash is stored; a new session replaces the previous token for that device. Tokens expire after 15 minutes, can be renewed by the current bearer token while valid, and can be revoked by logout. Renewal extends the existing token rather than replacing it. The desktop renews active sessions every ten minutes and falls back to identity-signed sign-in if a renewal has already expired. All authentication failures return a generic response.

Implemented endpoints:

| Method and path | Authentication | Behavior |
| --- | --- | --- |
| `POST /v1/auth/challenge` | None | Issue a bounded, expiring nonce for a route/device. |
| `POST /v1/auth/register` | Signed challenge | Register the initial device and its signed public bundle. Device ID must be 1. |
| `POST /v1/auth/session` | Signed challenge | Create or rotate the short-lived bearer token. |
| `POST /v1/auth/session/renew` | Bearer token | Extend the current token by 15 minutes while it remains valid. |
| `DELETE /v1/auth/session` | Bearer token | Revoke the current token. |
| `GET /v1/keys/{route}/{device}` | Bearer token | Read signed device identity/pre-key material without consuming an OPK. |
| `PUT /v1/keys/self` | Bearer token | Refresh signed pre-keys and publish additional OPKs for the authenticated device. |
| `POST /v1/keys/{route}/{device}/claim` | Bearer token | Return the public bundle and atomically consume at most one OPK. |
| `POST /v1/messages` | Bearer token | Validate and queue an encrypted envelope for a registered recipient device; duplicate submission is idempotent for seven days. |
| `GET /v1/messages` | Bearer token | Read up to 50 oldest pending envelopes for the authenticated device. |
| `DELETE /v1/messages/{delivery_id}` | Bearer token | Acknowledge a pending row, scoped to the authenticated recipient; repeated acknowledgements succeed. |

Each recipient device is limited to 100 pending messages and 16 MiB of queued envelope JSON. Envelopes and sender idempotency receipts expire after seven days; each sender device may retain 10,000 receipts in that window. A background task purges expired rows hourly, and send/inbox operations also remove expired rows as a fallback. Requests are capped at 512 KiB, inbox responses at 8 MiB, and the service processes at most 128 requests concurrently; excess concurrent requests receive `503 Service Unavailable` with `Retry-After: 1`. Relay state is stored in the configured SQLite file (`PULSE_RELAY_DB`, otherwise the OS application-data directory); mailbox rows contain ciphertext and routing metadata. The service binds only to loopback because it does not terminate TLS; remote deployment still requires a TLS reverse proxy, transport-level rate limiting, and the remaining security gates. The desktop supports relay registration/sign-in, automatic session renewal, verified-contact pre-key claims, automatic sign-in refill to a 100-key local OPK target, seven-day age-based signed EC/Kyber pre-key refresh on sign-in and every ten minutes while the desktop has an active relay session, encrypted send, inbox decrypt/ack, and explicit discard of unverified rows. Failed publication remains pending and is retried during the next ten-minute maintenance pass; retired private pre-key records remain encrypted for pending sessions. Account recovery/deletion, multi-device enrollment, signed-key expiry, last-resort Kyber reuse rules, and multi-host rate-limit sharing remain open.

### Prototype request rate limits

The HTTP router applies fixed one-minute quotas per TCP peer IP: 30 challenge issues, 10 device registrations, 30 session creations, renewals, and revocations, 30 signed-bundle publications, 30 one-time pre-key publications, 120 message sends, 120 inbox reads, 120 message acknowledgements, and 120 one-time pre-key claims. Rejected requests return `429 Too Many Requests` with `Retry-After: 60`. Quota windows are stored in SQLite under SHA-256 IP hashes, capped at 16,384 active IP/bucket keys, and shared by relay processes using the same `PULSE_RELAY_DB`; stale windows are purged during requests. Direct connections use the socket peer IP. `PULSE_TRUSTED_PROXY_IPS` accepts comma-separated exact proxy IPs, and only those peers may supply a single `X-Forwarded-For` IP. The proxy must overwrite incoming forwarding headers with one verified client IP; missing, malformed, or chained values fall back to the proxy IP. Multi-host deployments still need a shared rate-limit service.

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

1. Stable UUIDv8 mapping from 256-bit `hashedUsid` to libsignal `ServiceId` and `ProtocolAddress` is implemented as ADR-008 and tested. Relay challenge authentication, single-device registration, session tokens, revocation, key-directory routes, and the initial mailbox contract are implemented.
2. Account recovery/deletion and multi-device enrollment policy.
3. Group delivery retries, unverified-message handling, mailbox abuse limits, and client recovery after partial inbox acknowledgement.
4. Signed pre-key expiry, key rotation/refill policy, and last-resort Kyber pre-key behavior.
5. OS-backed encryption for persistent local state on each supported desktop OS and crash-safe atomic writes across all libsignal stores.
6. Whether initial release supports one device per account or a multi-device account from day one.

## Required security gate before remote exposure or security claims

The Windows two-client harness establishes a fresh post-quantum session and exchanges encrypted messages in both directions through the authenticated HTTP mailbox, committing plaintext to each local vault and acknowledging deliveries. The Windows tests cover authenticated sender metadata, recipient-scoped acknowledgements, duplicate submissions, expiry, OPK claims, safety-number trust, ratchet continuation, malformed ciphertext, invalid message types, and bounded queues. Remaining gate work is broader account isolation and corrupt/partial persistence recovery, client-level recovery after partial acknowledgement, plus successful macOS/Linux runs of the same scenarios. No end-to-end security claim is permitted before the remaining gate work and review pass.

### Current gate evidence

`pulse-core::vault` now stores each account's libsignal identity and protocol records in a SQLite database encrypted with AES-256-GCM-SIV. A random per-account key is held by the OS credential store (keyring 4.2.0); a keyed record index hides logical record names. Each protocol operation uses one `BEGIN IMMEDIATE` transaction across sessions, identities, EC pre-keys, signed pre-keys, and Kyber pre-keys. Dropping a failed operation rolls it back.

On Windows MSVC, account and messaging tests cover encrypted-at-rest identity records, reopen, rollback, wrong-key rejection, missing-key failure, tampered identity-record and partial-database rejection, account key separation, safety-number trust and replacement, post-quantum ratchet continuation, replay rejection, and bounded encrypted history. Relay tests cover signed bootstrap registration, challenge expiry/replay/bounds, token rotation/revocation, signed bundle validation, authenticated directory operations, atomic OPK claims and replenishment, mailbox expiry/idempotency, invalid message-type and malformed ciphertext rejection, recipient-device isolation, concurrent recipient queue limits, and a bidirectional encrypted two-client HTTP mailbox exchange. The last verified Windows workspace run passed 42 tests (23 core, 19 app), before the SQLite quota and trusted-proxy changes. Broader account-isolation, partial-database migration/recovery, and cross-platform evidence remain.

This is local Windows test evidence only. Manually exported bundles omit one-time pre-keys; authenticated claims return at most one OPK, and the desktop checks its identity against the saved contact before claiming. Local message history is stored inside the encrypted per-account vault and commits atomically with ratchet changes; it is bounded and clearable per conversation. The last verified Windows run passed 42 tests, including in-memory rate-limit isolation and quota responses, session renewal, and mailbox restart with partial acknowledgement. SQLite quota persistence, trusted-proxy parsing, and active-session key maintenance are newer changes that still need execution validation. Mailbox retry behavior, broader corrupt/partial database recovery, account migration/deletion, Linux/macOS keyring behavior, and hosted CI on other operating systems remain unverified. Signed EC/Kyber keys refresh after seven days on sign-in and every ten minutes while connected; key expiry and last-resort Kyber reuse rules remain open.
