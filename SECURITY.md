# Security Policy

## Supported versions

ZX Engine is under active development. Only the latest published release (`1.2.3` at the time of writing) is intended to receive security fixes. Older releases and unreleased snapshots are not supported.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability that includes exploit details, credentials, or private project data.

Use GitHub's private vulnerability reporting for this repository:

- <https://github.com/ZX-engine/zx/security/advisories/new>

If private reporting is unavailable, open a minimal issue asking the maintainers for a private channel, without technical details. Include in the private report:

- affected version and platform;
- a minimal description of the issue and security impact;
- reproduction steps or a proof of concept, if available;
- whether the issue is already publicly known.

This is a volunteer-maintained project; no response SLA is promised. Please allow time for investigation and a coordinated fix before public disclosure.

## Security model in brief

ZX is designed as a local-only project execution layer:

- Workspace file operations are intended to resolve only inside an explicitly opened workspace directory through a retained directory capability. Traversal, absolute/drive/UNC paths, reserved `.zx` metadata paths, and reparse-point/symlink substitution are rejected in tested paths.
- Content identity and mutation checks use file identity plus BLAKE3-256 content hashes. Edits, deletes, and transaction steps validate expected state before applying changes.
- The normal MCP transport is local stdio. Internal IPC transports are local only (Windows named pipes or Unix-domain sockets) and use a caller-supplied token. ZX does not open a network listener or require network access for normal operations.
- `.zx` state, index generations, journal, staging, and recovery artifacts are reserved internal data. Do not copy them into unrelated projects or expose them as untrusted inputs without review.
- ZX is not a sandbox for arbitrary code. Build, test, and tool execution occur outside ZX through the host's terminal. Data sent by an AI client to a remote model provider is governed by that client and provider.

See [`docs/security/model.md`](docs/security/model.md) for the detailed design description.

## Known limitations relevant to security and reliability

These are already known in `1.2.3`; please do not treat a duplicate of these as a new report unless you have a distinct impact or exploit:

- Killing the runtime during a transaction can leave an unexpected `stage/.zx-tmp-<pid>-<n>` artifact that makes recovery fail closed on next MCP runtime startup. `zx status` and `zx index` can still operate. Manual quarantine of the unexpected temp file allowed recovery in reproduction.
- The protocol error codec mis-maps `Canceled`/`InternalEngineFailure` and rejects code `15` as malformed, which can mask runtime errors with a protocol error.
- Separate MCP processes writing the same workspace concurrently can fail or return an error after creating the requested file.
- A read-only file edit can report failure after replacing the file, leaving a `.zx-recovery-*` artifact that `recover` does not remove.
- Binary files can be read as lossy UTF-8, and whole-file/byte-0 edit and `mkdir_parents` transaction handling have known defects documented in [README.md](README.md#known-limitations).

## Not yet provided

- No independent security audit has been performed.
- No Windows Authenticode signing or Apple notarization is provided; verify SHA-256 checksums from the GitHub Release page.
- Windows token-file ACL validation and some cross-platform rollback paths are not implemented or not tested; only Windows x64 was verified for this release.
- `cargo-deny` was not available for pre-release checks; dependency review used `cargo metadata`, license inspection, and `cargo audit`. After upgrading the affected dependencies, `cargo audit` reported 0 vulnerabilities.

## Dependency and disclosure hygiene

Do not commit credentials, tokens, private keys, personal usernames or absolute home paths, private project names, or unrelated third-party source. Pre-release secret scanning is performed with `gitleaks` and a custom path/secret check; found issues should be fixed before publication and reported only as redacted locations.
