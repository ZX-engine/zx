# Releases

`release-history.json` records version bumps and released executable metadata.
`distribution/package.ps1` is the packaging entry point. It uses
`cargo build --locked --release --package zx-cli --target <target>` (or an
explicit `-BinaryPath`), stages only the integrated `zx` executable, `README.md`,
and a checksum-covered `release.json`, and emits:

- `zx-v<version>-<target>.zip` on Windows or `.tar.gz` on Unix;
- an adjacent `.sha256` file in standard hash/file form;
- an adjacent `.json` file with schema, product, version, target, size, and hash.

Built artifacts belong under ignored `release/` or an external output directory;
they must not be committed to source control.

## Current public release (`v1.2.3`)

The first public release is a manual GitHub Release containing the verified
Windows x64 MSVC artifact:

- `zx-v1.2.3-x86_64-pc-windows-msvc.zip`
- `zx-v1.2.3-x86_64-pc-windows-msvc.zip.sha256`
- `zx-v1.2.3-x86_64-pc-windows-msvc.zip.json`
- `zx-v1.2.3-x86_64-pc-windows-msvc.exe` and its `.sha256`
- project license texts

Only Windows x64 MSVC was built and exercised for this release. No package-manager
manifests or signed installers are published.

## Planned native matrix

The `.github/workflows/ci.yml` workflow is configured for eight targets:

- Windows x64 MSVC: `x86_64-pc-windows-msvc`
- Windows ARM64 MSVC: `aarch64-pc-windows-msvc`
- Linux x64 GNU: `x86_64-unknown-linux-gnu`
- Linux x64 MUSL: `x86_64-unknown-linux-musl`
- Linux ARM64 GNU: `aarch64-unknown-linux-gnu`
- Linux ARM64 MUSL: `aarch64-unknown-linux-musl`
- macOS x64: `x86_64-apple-darwin`
- macOS ARM64: `aarch64-apple-darwin`

`.github/workflows/release.yml` is manual-dispatch only for now. It is intended
to run the gates and packaging/install lifecycle for all eight targets once those
native runners are actually verified. A target remains unverified until its own
workflow run is green; merely listing a target in a matrix is not execution
evidence. A `v*` tag should not be treated as automatically verified for other platforms.

## Signing and package managers

No signing identity or notarization credentials are available. SHA-256 validates
integrity relative to the checksum you obtained; it does not authenticate a
publisher. WinGet and Homebrew manifest generators require real published
identity, immutable HTTPS URLs, version, and hash values; generated manifests
must be installation-tested against a published release before availability is
claimed. Do not invent package IDs or checksums.
