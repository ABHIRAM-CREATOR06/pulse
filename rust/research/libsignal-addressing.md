# libsignal address mapping question

## Source reviewed

Pinned libsignal source: commit `b248c7c0fff748b3a105cdd224e9205144996b6c`.

- `rust/core/src/address.rs`: `ServiceId` is a typed UUID (ACI or PNI). `parse_from_service_id_string` accepts a hyphenated UUID as ACI and `PNI:<hyphenated UUID>` as PNI.
- `rust/protocol/src/protocol.rs`: `SignalMessage::serialize_addresses` parses both `ProtocolAddress` names as service IDs; when either name is invalid it returns `None`, and the MAC input has no serialized address pair. When valid, the fixed-width sender and recipient IDs and device IDs are authenticated as part of the message MAC.
- `rust/protocol/src/identity_key.rs`: `IdentityKey::is_same_account` also relies on equal identity keys and valid service IDs.

## Consequence for Pulse

Pulse relay routes are SHA-256-sized `hashedUsid` values, not Signal ACI/PNI UUIDs. Passing a 64-character hex route directly as `ProtocolAddress::name()` means libsignal cannot serialize the two addresses into the message MAC. Pulse must not make that assumption silently.

## Candidate to evaluate, not accepted

Derive a stable internal ACI UUID for each `hashedUsid` using a domain-separated SHA-256 digest, take 128 bits, encode as a canonical UUID, and keep it local to the client protocol address. Keep the 256-bit `hashedUsid` for relay routing. Do not expose the internal UUID as an account identifier. A collision is extremely unlikely but this construction and identifier binding need explicit review and cross-peer tests. Device IDs still need a product rule.

## Required proof

1. Both peers derive the same valid service ID from the same canonical route identifier.
2. Different account route identifiers do not map to the same internal service ID in generated cases.
3. Signal messages authenticated for one pair of service/device IDs fail verification for a different pair.
4. The service ID does not leak into relay metadata, AT Protocol records, or user-facing identity displays.
5. The implementation is pinned to the libsignal revision and retested when that revision changes.

Do not add this mapping to `pulse-core` or use it in production until the protocol decision and the libsignal runtime gate are complete.
