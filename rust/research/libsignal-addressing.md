# Libsignal service ID mapping

## Source reviewed

Pinned libsignal source: commit `b248c7c0fff748b3a105cdd224e9205144996b6c`.

- `rust/core/src/address.rs`: `ServiceId::parse_from_service_id_string` accepts only canonical hyphenated UUID syntax for ACI/PNI service IDs.
- `rust/protocol/src/protocol.rs`: `SignalMessage::serialize_addresses` parses both `ProtocolAddress` names as service IDs. When either name is invalid, it omits address serialization from the message MAC input. Valid names bind service IDs and device IDs into that authentication value.
- `rust/protocol/src/identity_key.rs`: account identity comparisons also rely on valid service IDs.
- `rust/protocol/src/fingerprint.rs`: `Fingerprint::new` uses the identity keys and IDs to generate a symmetric display value; the pinned implementation supports version 2 and validates iteration counts.

## Accepted mapping (ADR-008)

`pulse-core::addressing::protocol_address` accepts a canonical lowercase 64-hex-character `hashedUsid`, decodes its 32 bytes, and computes:

```text
SHA-256("pulse-internal-aci-v1\\0" || decoded_hashedUsid)
```

The first 128 digest bits become an RFC 9562 UUIDv8 ACI after setting its version and variant bits. Libsignal device IDs are validated in the range 1 through 127. The internal UUID stays local; the relay sees only the full `hashedUsid` route. The versioned domain string is part of the protocol contract. A later mapping change requires a protocol migration.

The mapping binds a route to a valid authenticated protocol address; it does not authenticate the owner of that route. Account authentication and safety-number verification are still required. UUIDv8 leaves 122 hash-derived bits, so collision probability follows the birthday bound for 122 bits; no UUID is used as a trust anchor.

## Evidence

- Tests check canonical input validation, service ID parsing, device ID separation, deterministic mapping, and no collisions across 1,024 generated route IDs.
- The durable two-peer test uses mapped addresses for all session setup, and a message delivered under the wrong sender route is rejected.
- The test build uses the exact libsignal revision listed above.
- No relay or AT Protocol record currently includes the internal UUID; those network paths are not implemented.
