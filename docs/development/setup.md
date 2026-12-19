# Development setup

The repository currently requires Rust 1.95.0 with `rustfmt` and `clippy`; `rust-toolchain.toml` installs these through rustup.

On Windows, the default MSVC host also requires Visual C++ Build Tools. A configured GNU Rust toolchain and MinGW toolchain can instead be selected explicitly (for example, `cargo +1.95.0-x86_64-pc-windows-gnu test --workspace`).

```text
cargo fmt --all -- --check
cargo check --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo run -p zx-cli -- info .
cargo run -p zx-cli -- doctor .
```

The workspace implements contained filesystem access, indexing, exact search,
editing, transactions/recovery, verification, ZXWP 2.13 protocol/runtime
transports, native MCP stdio, and bounded analysis (`bugs`). See
[`status.md`](status.md) for current verification limits and open defects.
Historical performance examples remain under crate `examples/`; do not treat
their output as a current benchmark unless rerun on the current tree.
