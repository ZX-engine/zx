# Contributing to ZX Engine

Thanks for considering a contribution. ZX is an active-development Rust project; correctness, explicit failure behavior, and truthful documentation matter more than feature volume.

## Before you start

- For bugs and feature proposals, open a GitHub issue with a minimal reproduction, observed result, expected result, platform, and `zx --version`.
- For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue with exploit details.
- Do not include API keys, passwords, tokens, personal file paths, private project data, or unrelated third-party source in issues, commits, fixtures, or logs.

## Development setup

- Install Rust `1.95.0` with `rustfmt` and `clippy` (pinned by `rust-toolchain.toml`).
- On Windows, install Visual C++ Build Tools for the MSVC target.
- The repository uses a standard Cargo workspace (`cargo build --locked --release -p zx-cli`).

Run the required local gates before sending a pull request:

```sh
cargo fmt --all -- --check
cargo check --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
```

The configured CI workflow runs those gates plus release-mode subsystem tests on Windows, Linux, and macOS runners. Do not claim a platform or job passed unless you observed its actual result.

## What to keep in mind

- **Preserve workspace confinement.** Path resolution must remain rooted in the retained workspace filesystem capability; never add a bypass through ambient paths or shell shortcuts.
- **Keep failure behavior truthful.** Mutations must not report success unless the final state is verified. If a request can fail after changing state (for example a recovery cleanup error), document that clearly and add a regression test.
- **Respect the protocol contract.** ZXWP has an exact-version codec; new fields or enum values require a protocol version change and compatibility tests. Do not silently reinterpret existing codes or tags.
- **Keep dependencies justified.** New dependencies need a clear purpose, license compatibility with `MIT OR Apache-2.0`, and review of their transitive impact. Prefer standard library or existing workspace crates.
- **Avoid over-claiming.** Zero `bugs` findings is not proof of correctness. Bounded tests and benchmarks must report environment, sample counts, and limitations; never fabricate results.
- **Do not commit generated state.** `.zx/`, `target/`, release archives/binaries, `.zx-tmp-*`, `.zx-recovery-*`, logs, website output, and machine-local reports are excluded by `.gitignore`.
- **Documentation changes should stay in sync.** Update `README.md`, `CHANGELOG.md`, or relevant docs when changing user-visible behavior. Keep English docs clear and avoid marketing superlatives.

## Code and test expectations

- Keep changes focused and consistent with the surrounding crate boundaries and error model.
- Add or update tests for behavior changes, including error/recovery paths, stale references, and security boundaries where relevant.
- Prefer existing test helpers and temporary workspaces; clean up test artifacts.
- Do not weaken `unsafe_code` lints or Clippy gates without an explicit, well-justified reason.
- Update `Cargo.lock` only through Cargo when dependencies change.

## License

By contributing, you agree that your contributions are licensed under the repository's dual license, `MIT OR Apache-2.0`, without additional terms. You confirm that you have the right to submit the contribution.
