# AT Protocol read-only handle lookup

## Scope

The desktop lookup is an optional, read-only feature. It sends only the handle entered by the user to the fixed public endpoint `https://bsky.social/xrpc/com.atproto.identity.resolveHandle`. It does not authenticate, look up a Pulse ID, fetch or publish keys, or mutate a repository record. The DID shown is a discovery hint, not an identity-key trust decision.

## Protocol findings

- AT Protocol handles are ASCII, case-insensitive hostnames with at least two labels and a 253-character maximum. Labels are 1 to 63 ASCII letters, digits, or hyphens; labels cannot start or end with a hyphen. The final label cannot start with a digit. Normalize to lowercase before making requests. UI input may include `@`, which must be stripped before using the API. (`https://atproto.com/specs/handle`)
- The handle specification lists reserved suffixes that must fail resolution: `.alt`, `.arpa`, `.example`, `.internal`, `.invalid`, `.local`, `.localhost`, and `.onion`. `.test` is for development and should fail in real-world environments. (`https://atproto.com/specs/handle`)
- Clients may use a network service's `com.atproto.identity.resolveHandle` endpoint rather than implementing DNS and HTTPS handle resolution themselves. The returned DID should not be treated as a confirmed handle unless the DID document also claims the handle and resolution is checked bidirectionally. (`https://atproto.com/specs/handle`, `https://atproto.com/specs/did`)
- The currently blessed DID methods are `did:plc` and `did:web`. A resolved DID document's `id` must match the DID used to fetch it. (`https://atproto.com/specs/did`)
- Reqwest 0.13.5 supports async and blocking clients, JSON, query parameters, configurable redirects and timeouts. The current UI calls its blocking API from a worker thread so network waits do not block the egui frame. Its JSON and query helpers require the matching Cargo features. (`https://docs.rs/reqwest/0.13.5/reqwest/`, `https://docs.rs/reqwest/0.13.5/reqwest/redirect/`)
- Reqwest is dual-licensed MIT or Apache-2.0. (`https://docs.rs/crate/reqwest/0.13.5`)

## Guardrails

- Default off; the user must enable lookup for the current app session before the Resolve button works.
- The UI explains that the public service receives the entered handle and can observe the network IP address, and that no Pulse ID or relay address is sent.
- Requests use a fixed HTTPS endpoint, do not follow redirects, have a 10-second timeout, and stream at most 8 KiB plus one byte before rejecting an oversized response.
- Only a syntactically valid `did:plc` or `did:web` result is displayed. It is not linked to a Pulse account or accepted as a messaging identity.
- This implementation does not fetch a DID document or perform the required bidirectional confirmation. It must not be used for key discovery, authentication, or account linking until that verification is implemented and reviewed.

## Not established

- The fixed `bsky.social` service is a single resolution service, not an independently verified authority.
- DID document resolution for both blessed DID methods is not implemented.
- OAuth, profile records, custom key records, record lifecycle, public pre-key publication, and atomic pre-key claims remain out of scope.
- No live requests were made by the Rust implementation during this change.
