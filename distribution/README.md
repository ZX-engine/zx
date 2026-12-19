# ZX release infrastructure

This directory contains reproducible packaging and offline-installation tools.
It intentionally contains no published package identity, URL, checksum, or
built executable.

- `package.ps1` builds or packages one explicit Rust target and emits an archive
  containing only the integrated `zx` executable, README, release metadata, a
  SHA-256 file, and machine-readable artifact metadata. MCP is invoked as `zx mcp`.
- `install.ps1` validates target/version/ownership, installs a verified Windows
  archive, and manages only the exact ZX PATH entry it owns.
- `install.sh` validates target/version/ownership and installs a verified Unix
  archive, user-locally by default.
- `manifests/New-WinGetManifest.ps1` generates a real WinGet portable manifest
  only when supplied a published identity and immutable artifact data.
- `manifests/New-HomebrewFormula.ps1` does the same for an unpublished Homebrew
  formula source.

The checked-in scripts can be tested with local artifacts. Public package-manager
availability must not be claimed until generated metadata is validated against a
published release and installation is exercised from the package manager.

## Native release matrix

The hosted release workflow gates and packages Windows x64, Windows ARM64, Linux
x64/ARM64 in GNU and MUSL variants, macOS x64, and macOS ARM64. Each artifact is created on a
native runner, installation-tested there, and uploaded only after target-local
format/check/Clippy/test gates pass. Tagged builds aggregate all eight archives,
checksums, and metadata files into the GitHub Release, together with aggregate
`SHA256SUMS` and `zx-release-index.json` files for deterministic artifact selection.

Additional Rust targets may be packaged manually with `package.ps1`, but they are
not official release targets until equivalent runtime validation exists.
