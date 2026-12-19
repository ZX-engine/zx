# Toolchains and build matrix

The repository pins Rust 1.95.0 with `rustfmt` and `clippy`. The native release
matrix covers the eight mainstream OS/architecture/ABI combinations that have hosted
runners and can execute their own binaries during CI:

| Platform | Target | Native runner | Release status |
|---|---|---|---|
| Windows x64 | `x86_64-pc-windows-msvc` | `windows-latest` | official release target |
| Windows ARM64 | `aarch64-pc-windows-msvc` | `windows-11-arm` | official release target |
| Linux x64 GNU | `x86_64-unknown-linux-gnu` | `ubuntu-latest` | official release target |
| Linux x64 MUSL | `x86_64-unknown-linux-musl` | `ubuntu-latest` | official release target |
| Linux ARM64 GNU | `aarch64-unknown-linux-gnu` | `ubuntu-24.04-arm` | official release target |
| Linux ARM64 MUSL | `aarch64-unknown-linux-musl` | `ubuntu-24.04-arm` | official release target |
| macOS x64 | `x86_64-apple-darwin` | `macos-15-intel` | official release target |
| macOS ARM64 | `aarch64-apple-darwin` | `macos-15` | official release target |

Every native CI target runs formatting, `cargo check`, strict all-target/all-feature
Clippy with warnings denied, all-feature workspace tests, release-mode subsystem
tests, and protocol/runtime release baseline smoke runs. The release workflow
repeats the format/check/Clippy/test gates on the target's native runner before it
creates an archive, then executes the packaged binaries through the platform
installer lifecycle. A failed target therefore does not produce a publishable
release artifact.

Windows uses named pipes and the Windows filesystem/replacement implementation.
Linux and macOS use Unix-domain sockets and the Unix capability filesystem path.
Architecture-specific release jobs run natively rather than pretending that a
cross-compiled executable has been runtime-tested.

The source retains generic `cfg(unix)` boundaries where practical, so additional
Rust-supported Unix targets are not intentionally blocked. They are not official
release targets until a native or otherwise trustworthy runtime test environment
is added. This distinction avoids claiming FreeBSD, other BSDs, ARM32, or other
Rust targets are release-ready without execution evidence.

The hosted x64 Windows runner is newer than Windows 10. Windows-version-specific
filesystem and named-pipe behavior should therefore continue to be exercised on
Windows 10 x64 during compatibility testing where that environment is available,
in addition to the hosted release matrix.
