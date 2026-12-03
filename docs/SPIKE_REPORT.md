# Phase 1 spike report

Date: 2026-12-03

## Outcome

| Spike | Result | Decision |
| --- | --- | --- |
| A: libsignal Rust sessions | Source review completed; repeated test build blocked before tests because downloaded and vendored `protoc` binaries both fail to start with Win32 error 623. No two-peer adapter harness ran. | **Revise** - repeat in a Windows environment where the compiler executable can start, and on Linux and macOS, before adopting. |
| B: AT Protocol identity and records | Read-only public handle, DID document, PDS, and profile record checks passed. No account-authorized mutation tests ran, per user direction to finish read-only validation. | **Revise** - read-only discovery is feasible; opt-in record publishing and atomic prekey claims remain unverified. |

These are feasibility observations, not a security review or production readiness claim.

## Spike A: libsignal

### Pin and license

- Source snapshot: `signalapp/libsignal` commit `b248c7c0fff748b3a105cdd224e9205144996b6c` (the `main` branch at clone time).
- Workspace version at that commit: `0.108.8`.
- Workspace and protocol crate declare `AGPL-3.0-only`. This matches Pulse's AGPL intent in principle; distribution and app-store obligations still need legal review.
- The source README says use outside Signal is unsupported. It also says non-bridge Rust APIs receive best-effort versioning, while all APIs and implementations may change without notice. Pulse should assume it owns ongoing adaptation to upstream changes.
- The protocol crate is a member of the source workspace (`rust/protocol`) with package name `libsignal-protocol`, version `0.1.0`. This spike did not establish a stable third-party Rust distribution path; Pulse should plan to pin the source commit through a git dependency or maintained fork unless a supported distribution is verified separately.

### Source review findings

- Store traits are `IdentityKeyStore`, `SessionStore`, `PreKeyStore`, `SignedPreKeyStore`, and `KyberPreKeyStore`; the umbrella `ProtocolStore` combines these. They are async traits and take mutable access for writes. Identity trust is an explicit callback with sending/receiving direction; identity replacement is reported as `IdentityChange::ReplacedExisting`.
- `session_management::initiate_session` and `message_encrypt` are exposed entry points. The session-management module delegates crypto to the Triple Ratchet.
- At the pinned commit, fresh Alice and Bob session initialization invokes SPQR with `version: V1` and `min_version: V1`, and the source comment says this requires SPQR. `SessionRecord` serialization contains the PQ ratchet state. This confirms the intended requirement in source, but not a completed wire exchange in this spike.
- Fingerprints are available through `Fingerprint::new(version, iterations, local_id, local_identity_key, remote_id, remote_identity_key)`. The implementation derives each side's fingerprint using SHA-512 iterations, and provides display and scannable representations. The caller supplies identity IDs and keys; the API does not itself establish that the IDs were independently authenticated.
- The Kyber store docs say the library makes no distinction between one-time and last-resort prekeys; `mark_kyber_pre_key_used` must delete one-time keys and prevent reuse of last-resort prekeys for the same base key.
- Session processing accepts store interfaces separately. A Pulse adapter will need to make a sequence of store mutations durable and consistent; the Rust traits do not provide a cross-store transaction abstraction.

### Build attempt

- Environment: Windows MSVC target. `rustc 1.97.1 (8bab26f4f 2026-07-14)`, `cargo 1.97.1 (c980f4866 2026-06-30)`.
- `cmake`, `clang`, `protoc`, and `cl` were not initially found on `PATH`. A Visual Studio 18 Community installation was located and its MSVC environment initialized for the retry.
- Command: `cargo test -p libsignal-protocol --lib --no-fail-fast` from the pinned checkout, using the installed `stable-x86_64-pc-windows-msvc` toolchain.
- Cargo fetched the pinned dependencies and began compiling, including SPQR `v1.7.0` at commit `3a69df8f`. The build stopped in SPQR's build script: `Could not find protoc`. No protocol tests executed.
- Initial attempts: downloaded the official protobuf v36.2 Windows archive and tried the Cargo `protoc-bin-vendored` binary, version 3.3.0. Both failed with Win32 `ERROR_ILLEGAL_DLL_RELOCATION` (623). The official archive SHA-256 was `F0C128DC0D8492ECEECE83BB459A4C0E316764B929FFBF1AA416357FD644EDD3`.
- Workaround: built protobuf v27.2 from cached `protobuf-src` source with Visual Studio 18 CMake/MSVC into a temporary directory outside the repo. The first build exposed a static/dynamic MSVC runtime mismatch between protobuf and Abseil (`LNK2038`); reconfiguring both to the dynamic runtime fixed it. `protoc.exe --version` reports `libprotoc 27.2`.
- Command: `PROTOC=<temporary source-built protoc.exe> CARGO_TARGET_DIR=<temporary directory> cargo +stable test --manifest-path spikes/libsignal-source/Cargo.toml -p libsignal-protocol --lib --no-fail-fast --offline`.
- Result: the pinned `libsignal-protocol` crate compiled on Windows MSVC and all 81 upstream library unit tests passed (0 failed, 0 ignored). The source checkout remained pinned at `b248c7c0fff748b3a105cdd224e9205144996b6c`.
- Pulse integration: the two-peer test harness against the pinned Git dependency uses encrypted SQLite-backed `pulse-core::vault` stores. It uses Kyber1024-backed bundles and UUIDv8 service IDs derived from private route identifiers; it exchanges messages in both directions, rejects tampering, replay, wrong claimed sender address, and wrong outer message kind, then closes and reopens both account handles and continues the ratchet. The core suite also covers account creation with a signed Kyber bundle and 100 OPKs, encrypted persistence, rollback, account key separation, missing-key failure, and explicit fingerprint trust. The relay key-directory suite covers concurrent single-use OPK claims and consumed-key rejection. This is Windows-only evidence.
- The earlier error 623 was a startup issue with the downloaded compiler binaries, not a libsignal failure. Compiling protobuf locally avoided those binaries. This workaround is machine-specific and is not a product dependency.
- Cleanup after validation: the temporary `spikes/libsignal-source` checkout and `rust/tools/protoc-path` helper were removed. The Pulse dependency remains pinned to the exact libsignal commit in `rust/core/Cargo.toml` and `rust/Cargo.lock`. Re-running the upstream-only library command requires cloning that commit again; the Pulse integration harness runs from the Rust workspace.
- Linux and macOS builds were not run. Platform feasibility remains open.

### Gate assessment

- Upstream libsignal protocol unit tests on Windows: **81 passed**.
- Pulse encrypted-vault two-peer adapter harness on Windows: **passed**; cross-platform persistence and corrupt-state recovery: **not verified**.
- Store-close/reopen and post-restore messages: **passed** on Windows.
- Tamper/replay rejection through the adapter: **passed** on Windows.
- Fingerprint comparison and explicit trust/replacement behavior: **passed** in local tests.
- SPQR-backed session state persistence: **passed** across vault close/reopen on Windows.
- Latest Windows MSVC checkpoint after adding relay authentication and key-directory routes: **27 workspace tests passed** (18 core, 9 app); workspace build, formatting, and diff checks passed. The UI was compile-checked, not manually exercised in a desktop session. Auth service persistence and route construction are tested, but HTTP handlers have not yet been exercised with request-level tests and the desktop is not connected to them.
- Linux/macOS/Windows build matrix: **not passed**.
- License/API risk: source and license identified; distribution counsel review **open**.

### Recommendation

Do not begin the production adapter yet. Resolve the Windows system error or run the pinned build in a provisioned environment, then run the exact two-peer plus persistence cases from `SPIKE_PROMPT.md`. Add Linux and macOS CI runs before accepting the dependency. Keep the SHA pin in this report; do not replace it with a moving branch.

## Spike B: AT Protocol read-only checks

### Live checks performed

All requests were unauthenticated and read-only. The account used was the public `bsky.app` account, not a disposable account controlled by Pulse.

1. Called `com.atproto.identity.resolveHandle` for `bsky.app`; it returned `did:plc:z72i7hdynmk6r22z27h6tvur`.
2. Read that DID document from `plc.directory`. Its `id` matched the resolved DID, `alsoKnownAs` contained `at://bsky.app`, and its `#atproto_pds` service endpoint was `https://puffball.us-east.host.bsky.network`. The document exposed a public `#atproto` verification method.
3. Called `com.atproto.repo.getRecord` without credentials against that PDS for `app.bsky.actor.profile/self`. It returned the public record URI, CID and profile fields.

This observed one valid handle-to-DID-to-PDS path and unauthenticated public record retrieval. It did not test invalid handles, bidirectional mismatch handling, PDS outage, authentication, or any write lifecycle.

### API contract review

- ATProto's public repository specification says repository contents are public and verifiable. Record deletion does not leave a deletion tombstone in the current repo contents, but repository records may be copied or observed by other services; deletion cannot be treated as revocation of information already read.
- The current `com.atproto.repo.putRecord` and `deleteRecord` lexicons require authorization and define `swapRecord` and `swapCommit` conditional-write fields. This is a plausible compare-and-swap mechanism for per-record key claims, but no concurrent claim test ran. A first-contact prekey design must prove that the chosen PDS enforces the conditional delete atomically and clients only proceed after a successful claim response.
- `com.atproto.repo.applyWrites` supports transaction-level `swapCommit` for a batch. It is another possible claim mechanism, but was not exercised.
- OAuth is the expected authorization flow for user-facing clients. The protocol supports granular repository permissions; the exact minimum scope for Pulse's custom collection and the user-facing consent need to be tested with a disposable account.
- Spaces were not used. ATProto Spaces access control must not be treated as E2EE confidentiality.

### Unverified gates

- OAuth authorization and minimum collection scope: **not run**.
- Create/read/update/delete of a Pulse test record: **not run**.
- Public visibility and stale/cache behavior after mutation or deletion: **not run**.
- Concurrent prekey claim and failure behavior: **not run**.
- PDS migration, key rotation, revocation and account deletion: **not run**.
- Private mode making zero ATProto requests: **not run**; no Pulse client flow exists yet.

### Recommendation

The public identity lookup and record read path is viable for optional discovery. Do not enable publishing yet. Continue to keep discovery off by default and exclude public OPKs until an authorized disposable-account test validates the chosen conditional claim flow. Keep the relay address separate from DID and USID as planned.

## Sources

- [libsignal README](https://github.com/signalapp/libsignal) and [pinned source commit](https://github.com/signalapp/libsignal/tree/b248c7c0fff748b3a105cdd224e9205144996b6c)
- [libsignal license](https://github.com/signalapp/libsignal/blob/b248c7c0fff748b3a105cdd224e9205144996b6c/LICENSE)
- [Protobuf v36.2 release](https://github.com/protocolbuffers/protobuf/releases/tag/v36.2)
- [Signal SPQR background](https://signal.org/blog/spqr/)
- [ATProto handle specification](https://atproto.com/specs/handle), [DID specification](https://atproto.com/specs/did), and [repository specification](https://atproto.com/specs/repository)
- [putRecord lexicon](https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/repo/putRecord.json), [deleteRecord lexicon](https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/repo/deleteRecord.json), and [applyWrites lexicon](https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/repo/applyWrites.json)
- [OAuth specification](https://atproto.com/specs/oauth) and [permission specification](https://atproto.com/specs/permission)
