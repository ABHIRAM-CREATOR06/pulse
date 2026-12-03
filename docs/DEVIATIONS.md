# Current differences from the JavaScript reference

- `rust/core` supports Rust regular-expression syntax for custom DLP rules. JavaScript look-around and backreferences are not accepted; a custom rule using unsupported syntax fails configuration rather than being silently changed.
- DLP match indices are UTF-8 byte offsets rather than JavaScript UTF-16 code-unit offsets.
- The desktop UI does not yet implement accounts, encrypted messaging, secure persistence, or audit persistence.
- AT Protocol lookup is a new opt-in read-only feature through `bsky.social`, not behavior inherited from Halonyx. It sends the queried public handle and network IP to that service, does not send a Pulse ID or relay address, and displays only a DID hint. It does not validate a DID document or bind the DID to a Pulse identity.
