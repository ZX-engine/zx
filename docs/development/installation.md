# Installation

No ZX package is published on crates.io, WinGet, Homebrew, or an operating-system
store. The only supported prebuilt artifact for `1.2.3` is the Windows x64 MSVC
release archive on the GitHub Releases page.

## Prebuilt Windows x64 archive

1. Download `zx-v1.2.3-x86_64-pc-windows-msvc.zip` and its `.sha256` file from
   <https://github.com/ZX-engine/zx/releases>.
2. Verify the archive's SHA-256.
3. Extract the archive. It contains `zx.exe`, `README.md`, and `release.json`.
4. Run `.\zx.exe --version`; it should report `zx 1.2.3`.

The archive is portable: `zx.exe` embeds the CLI, MCP server, one-request stdio
transport, and protocol codec. No separate `zx-ai.exe` is required or packaged.
Binaries are unsigned; checksum verification is not a substitute for code signing.

## Build from source

Prerequisites: Rust `1.95.0` with `rustfmt` and `clippy` (see
`rust-toolchain.toml`). Windows MSVC builds also require Visual C++ Build Tools.

```sh
cargo build --locked --release -p zx-cli
./target/release/zx --version
```

On Windows the executable is `target\release\zx.exe`. Linux and macOS builds are
configured in CI but have not been verified natively for this release.

## Packaging and offline installer scripts

`distribution/package.ps1` builds or packages one explicit Rust target and emits
an archive plus `.sha256` and `.json` metadata:

```powershell
./distribution/package.ps1 -Target x86_64-pc-windows-msvc
```

`distribution/install.ps1` and `distribution/install.sh` install from a local
archive whose checksum is supplied separately. They validate archive members,
release metadata, exact binary version, and an ownership marker, and manage only
the PATH entry they own. Their archive format expects exactly the three files
emitted by `package.ps1`.

These scripts are development/distribution tooling included in the source tree;
package-manager manifests must not be treated as published identities, and no
signed installer is provided.

## Verified runtime commands

The CLI exposes `info`, `init`, `status`, `read`, `doctor`, `index`, `search`,
`skills`, and AI/transport commands (`schema`, `mcp`, `stdio`, `ipc`, `mailbox`,
`bridge`, `mcp-engine`). There are no public `zx edit` or `zx verify` CLI commands;
those services are exposed through the protocol/compact tool layer. Run
`zx --help` or `zx <command> --help` for the exact contract of the installed build.
