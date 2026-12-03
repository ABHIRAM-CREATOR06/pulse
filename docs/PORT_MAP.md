# Halonyx JavaScript to Rust port map

This map records the Phase 0 JavaScript behavior inventory. It is a reference, not a commitment to preserve Halonyx's crypto or network protocol. The accepted Pulse architecture intentionally replaces the old cryptographic protocol with pinned libsignal and is not wire-compatible with browser Halonyx. Rust paths below are target design names; see [the current implementation map](rust/MAP.md) and [Pulse protocol draft](rust/PROTOCOL.md) for authoritative Pulse state.

## Current Pulse implementation

| Current Rust module | Status |
| --- | --- |
| `pulse-core::dlp` | Built-in and custom regex scanning; DLP settings persist in the desktop app. The app does not send drafts. |
| `pulse-core::atproto` | Session opt-in read-only handle-to-DID lookup. No account binding, DID document resolution, key fetch, OAuth, or record write. |
| `pulse-app` | Loopback Axum process with `GET /healthz` only. No account or messaging routes. |
| `pulse-desktop` | Native eframe app with Chats, Data protection, AT Protocol lookup, and Settings pages. No Pulse account or messaging workflow. |

Legacy source mapping updates for the new crypto architecture:

- `protocol/crypto_utils.js`, `protocol/x3dh.js`, `protocol/double_ratchet.js`, and the old `protocol/signal_protocol.js` are not direct Rust ports. The selected protocol engine is the pinned `signalapp/libsignal` source; the Pulse adapter and its store layer are still open.
- Old Halonyx safety-number values are not reused. Pulse will use libsignal fingerprints after the runtime/store gates pass.
- The old envelope, reaction, DLP, Markdown, and history behavior remain candidate app-level behavior. Each still needs a Rust implementation and appropriate behavior cases before it can be called complete.
- The old REST routes, JWT/account model, SQLite tables, and WebSocket frames are not the new Pulse network contract. See the versioned contract and unresolved fields in `rust/PROTOCOL.md`.

## JavaScript modules

| JavaScript source | Rust destination |
| --- | --- |
| `protocol/crypto_utils.js` | `halonyx-protocol::crypto` |
| `protocol/x3dh.js` | `halonyx-protocol::x3dh` |
| `protocol/double_ratchet.js` | `halonyx-protocol::ratchet` |
| `protocol/signal_protocol.js` | `halonyx-protocol::session` and `halonyx-protocol::safety_number`; orchestration later in `halonyx-client::session` |
| `protocol/envelope.js` | `halonyx-protocol::envelope` |
| `protocol/idb_key_store.js` | `halonyx-protocol::state_validation`, persistence in `halonyx-client::key_store` |
| `protocol/key_management.js` | `halonyx-client::key_store` |
| `protocol/session.js` | `halonyx-client::session` |
| `protocol/email_utils.js` | `halonyx-desktop` account/share UI; relay mail delivery in `halonyx-relay::email` |
| `backend/server.js` | `halonyx-relay::routes`, `::websocket`, `::mailbox`, `::udp`, `::static` |
| `backend/db/connection.js` | `halonyx-relay::database::open_database` |
| `backend/db/schema.sql`, `identity_schema.sql`, `key_schema.sql` | `halonyx-relay::database::schema` |
| `backend/db/migrations/001_profile_bio.sql` | `halonyx-relay::database::migrations` (keep migration immutable; idempotent presence check) |
| `backend/utils.js` | `halonyx-protocol::identity` for pure USID/hash operations; relay route validation where applicable |
| `backend/email.js` | `halonyx-relay::email` |
| `backend/test_udp.js` | `halonyx-relay` UDP integration tests |
| `frontend/js/app.js` | `halonyx-desktop` UI calling `halonyx-client`; crypto orchestration remains in client/protocol |
| `frontend/js/groups.js` | `halonyx-protocol::groups` data/reduction rules and `halonyx-client::groups` fan-out/storage |
| `frontend/js/dlp.js`, `aegisus.js` | `halonyx-protocol::dlp` pure detectors/rules; prompts and local incident UI in desktop |
| `frontend/js/reactions.js` | `halonyx-protocol::reactions` |
| `frontend/js/history_store.js` | `halonyx-client::history` (encrypted v2 persistence) |
| `frontend/js/markdown/actions.js`, `render.js`, `toolbar.js` | `halonyx-protocol::markdown` sanitizer/parser rules and `halonyx-desktop` editing/rendering UI (`egui_commonmark`) |
| `frontend/index.html`, `frontend/css/style.css`, static assets | Compatibility target served unchanged by relay in Phase 3; desktop visual behavior mapped in Phase 5 |
| `scripts/benchmark/*.js` | `halonyx-relay`/`halonyx-protocol` Criterion suites in Phase 9; `benchmark-guide.md` is methodology source |
| `simulator/*` | `halonyx-testvec` where it provides protocol vectors; otherwise retain as JS-only reference until Phase 9 mapping review |

## JavaScript tests (all 43 `tests/*.test.js` files)

| Test file | Rust destination / coverage |
| --- | --- |
| `auth_connect.test.js` | `halonyx-relay` auth/connect integration |
| `benchmark_cli_normal.test.js` | Phase 9 benchmark CLI/config test |
| `benchmark_engine.test.js` | Phase 9 measurement/statistics tests |
| `benchmark_sqlite.test.js` | Phase 9 SQLite fixture/policy tests |
| `benchmark_transport.test.js` | Phase 9 transport benchmark methodology tests |
| `crypto_utils.test.js` | `halonyx-protocol::crypto` vectors/unit tests |
| `db_connection.test.js` | `halonyx-relay::database` pragmas and temp DB tests |
| `dlp.test.js` | `halonyx-protocol::dlp` rules and Luhn tests |
| `double_ratchet.test.js` | `halonyx-protocol::ratchet` tests and vectors |
| `email_utils.test.js` | `halonyx-protocol`/desktop email formatting tests |
| `group_integration.test.js` | `halonyx-client` pairwise fan-out integration |
| `groups.test.js` | `halonyx-protocol::groups` data model tests |
| `history_storage.test.js` | `halonyx-client::history` encrypted history tests |
| `idb_key_store.test.js` | `halonyx-protocol::state_validation` and `halonyx-client::key_store` fail-closed tests |
| `logout_button.test.js` | `halonyx-desktop` logout behavior; client secret clearing |
| `mailbox_flush.test.js` | `halonyx-relay::mailbox` ordering, TTL, rollback tests |
| `markdown_actions.test.js` | `halonyx-desktop` Markdown action behavior |
| `markdown_code_cards.test.js` | `halonyx-desktop` code-card rendering |
| `markdown_dlp.test.js` | `halonyx-protocol::dlp` plus Markdown integration |
| `markdown_envelope.test.js` | `halonyx-protocol::envelope` Markdown format tests |
| `markdown_sanitize.test.js` | `halonyx-protocol::markdown` sanitizer tests |
| `markdown_toolbar.test.js` | `halonyx-desktop` toolbar behavior |
| `message_send_event.test.js` | `halonyx-client` send pipeline and DLP decision tests |
| `peer_connection.test.js` | `halonyx-client` two-sided X3DH/ratchet and mailbox tests |
| `reactions_envelope.test.js` | `halonyx-protocol::envelope` reaction validation |
| `reactions_reducer.test.js` | `halonyx-protocol::reactions` bounds, ordering, scope, expiry |
| `relay_metadata_static.test.js` | `halonyx-relay` plaintext rejection, metadata and frontend static compatibility |
| `reply_envelope.test.js` | `halonyx-protocol::envelope` reply validation/round trip |
| `rest_cleanup.test.js` | `halonyx-relay` cleanup routes |
| `rest_connect.test.js` | `halonyx-relay` connect route |
| `rest_contacts.test.js` | `halonyx-relay` contact routes |
| `rest_harness_smoke.test.js` | shared black-box relay harness and isolation checks |
| `rest_keys.test.js` | `halonyx-relay` key bundle routes and rate limits |
| `rest_profile.test.js` | `halonyx-relay` profile/bio and visibility |
| `rest_pubkey.test.js` | `halonyx-relay` public-key routes |
| `rest_signup.test.js` | `halonyx-relay` signup route and rate limit |
| `safety_number.test.js` | `halonyx-protocol::safety_number` vectors |
| `simulator_static.test.js` | `halonyx-relay` static asset compatibility / simulator fixture |
| `slack_threading.test.js` | `halonyx-protocol::envelope` reply threading behavior |
| `utils.test.js` | `halonyx-protocol::identity` and shared validation |
| `websocket_presence.test.js` | `halonyx-relay::websocket` registration race and recipient normalization |
| `x25519_protocol.test.js` | `halonyx-protocol::x3dh` / X25519 interoperability |
| `x3dh.test.js` | `halonyx-protocol::x3dh` 3-DH/4-DH tests |

`tests/rest_harness.js` is not itself a `*.test.js` entry. Port its temporary DB directory, ephemeral loopback listener, environment restoration, JSON request helper, token helper, teardown, and “real DB unchanged” guarantees into shared Rust relay integration-test support. Phase 3 also needs one shared black-box contract runner against both relays as specified in the pasted request.
