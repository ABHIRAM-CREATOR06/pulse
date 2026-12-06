# Contributing to Pulse

Thanks for helping improve Pulse. The project is experimental and makes no end-to-end security claim; contributions must not overstate its security properties.

## Before you start

- Check existing issues and pull requests to avoid duplicate work.
- For a substantial change, open an issue first to discuss its scope.
- Do not include real message content, account identifiers, credentials, private keys, or other personal data in issues, logs, fixtures, or commits.
- For a suspected vulnerability, follow [SECURITY.md](SECURITY.md); do not report it in a public issue.

## Development setup

Install Rust 1.95 or newer, Cargo, a C/C++ toolchain, CMake, and Protocol Buffers compiler (`protoc`) 36.2. From the repository root, run:

```sh
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
cargo test --manifest-path rust/Cargo.toml --workspace --locked
```

On Windows, the helper in `rust` installs and verifies the pinned `protoc` release before running the workspace tests:

```powershell
cd rust
.\scripts\test.ps1
```

To launch the desktop app or local relay, see the [Rust application guide](rust/README.md).

## Pull requests

- Keep changes focused and explain the user-visible behavior and design choices.
- Update documentation when behavior, setup, or security assumptions change.
- Include tests for behavior changes where practical; never use real user data in tests.
- Run formatting and the relevant workspace checks before opening a pull request.
- Describe platform coverage and any checks you could not run.
- Review the privacy and security impact, especially changes to key handling, persistence, relay metadata, or message processing.
- Do not claim the system is production-ready or end-to-end secure.

By contributing, you agree that your contributions are provided under the repository's [AGPL-3.0-only license](LICENSE).
