# Security model

## Assets and trust boundaries

Assets are workspace source, metadata integrity, transaction undo data, authorization tokens, and source confidentiality. Untrusted inputs include AI/client requests, paths, protocol bytes, regexes, source files, language adapters, watcher events, and build/test output. The local daemon and core are trusted code; external tools and same-user processes are not assumed trustworthy.

Authorization is rooted in an explicitly opened workspace directory capability. Possessing a path, `FileId`, or `WorkspaceId` is not authorization.

## Path resolution policy

All operation paths are workspace-relative. Lexical validation rejects absolute paths, Windows drive/UNC prefixes, root components, and any parent component before I/O. That validation is defense in depth, not the security boundary.

`WorkspaceFs` first converts the supplied root to a lexical absolute name, then acquires the `cap_std::fs::Dir`; there is no filesystem validation step before that root open. The resulting handle is the authorization decision. Reads, metadata, hashing, directory/file creation, atomic temporary writes, rename/move, and explicit deletion resolve from that handle. No final operation reopens `workspace_root.join(input)` with ambient authority. `resolve_existing` returns only a capability-relative canonical path, never an ambient absolute authority.

`cap-std`/`cap-primitives` resolves path components one at a time while retaining directory handles. `..` manipulates the retained-handle stack and cannot climb above its start. Symlink/reparse destinations are resolved within the same capability; an absolute or outward destination returns `ReparsePointEscape`. If a path disappears, ZX returns `FileDisappeared`. Ordinary permission failures remain `PermissionDenied`.

Platform behavior:

- Linux/macOS/Unix: directory-descriptor-relative capability operations; symlink substitution and workspace-path replacement tests prove the retained descriptor remains authoritative.
- Windows: directory-handle-relative, reparse-aware capability operations. The root handle is opened with the sharing constraints required to prevent directory replacement races. Component resolution treats junctions and symlinks as reparse destinations and refuses destinations outside the root.

String-prefix containment is not used as a final boundary. Case behavior remains filesystem-native. Absolute drive and UNC inputs are rejected before capability resolution.

## Index security boundary

`zx-index` receives an existing `Arc<WorkspaceFs>` rather than a root path. Directory enumeration, metadata, source hashing, exact reads, `.zx/index` directory creation, and generation publication all use that same capability. Discovery reports symlinks/reparse points but never descends through them, so an outward Unix symlink or Windows junction contributes no outside files. Exact range reads retain one file handle across hash/seek/read/re-hash and never reopen an ambient absolute path.

Phase 2 regression tests create an isolated outward junction/symlink and prove the outside file is not indexed. Windows capability absence fails the junction test with an explicit requirement rather than silently skipping it. Index tests also preserve the existing Phase 1 traversal and junction-swap suites.

## Search security boundary

`zx-search` accepts only an `Arc<ProjectIndex>` and has no `zx-fs` or ambient filesystem dependency. Project, file, directory, and block candidates come from a validated immutable index snapshot. Relative path scopes/filters reject absolute, Windows prefix/UNC, root, and parent components; they are metadata selectors rather than filesystem authority.

Actual bytes are obtained through `ProjectIndex::read_file_state` and `read_lines_state`, supplying the snapshot's expected `FileId`, relative path, and BLAKE3 hash. These methods reopen only through the retained `WorkspaceFs` capability and reject publication races, rename, deletion, replacement, or changed bytes as stale. Binary/ignored files are never opened for text search. Phase 3 tests prove an isolated outward junction/symlink contributes no searchable bytes and fail explicitly when the Windows junction capability is unavailable.

## Race regression coverage

The deterministic race tests create a legitimate `target`, validate the relative request, replace `target` before the capability open, and point it outside the workspace. Unix uses a directory symlink. Windows uses a real NTFS junction through the test-only `junction` crate, which does not require administrator privileges. Read/open, metadata, create/write, rename, and deletion attempts are rejected; the outside bytes remain unchanged.

The Windows test fails with an explicit capability requirement if junction creation is unavailable; it is never silently skipped. The native MSVC CI job runs this test on `windows-latest`. Linux and macOS CI run the Unix substitution coverage.

## Filesystem mutation controls

- Phase 4 edits require indexed ID/hash/path state, a current matching filesystem identity, and exactly one hard link. Text edits reject detected binary content and unsupported/lossy encoding conversions.
- Replacement uses a capability-relative same-parent temporary file, durable file synchronization, temporary verification, destination revalidation, a single atomic rename/replace, and committed-byte verification. No ambient absolute target is reopened.
- Deletes require an exact ID/hash/identity and explicit delete operation. Recursive deletion is not implemented.
- Create/rename/move/copy reject destination collisions unless the operation explicitly declares and preconditions replacement.
- Hard links are a strict deny policy for every Phase 4 mutation: a missing/unknown count or count other than one returns `HardLinkAmbiguous`.
- Special files, sockets, devices, and reparse points are rejected by default.

The same-process lock registry makes concurrent ZX edits deterministic. It does not lock out arbitrary same-user processes. On Windows, retained handle sharing rules plus precommit identity/hash validation narrow substitution races. POSIX has no portable atomic compare-inode-and-rename primitive; ZX reopens and verifies the leaf immediately before rename, but an adversarial external process with write access can race in the final syscall interval. The replacement remains capability-contained and cannot land outside the workspace, but this residual same-directory name race is a documented platform limitation rather than a stronger claimed guarantee.

## Protocol and resource defenses

Before allocation or work, ZX bounds frames, nesting depth, field counts, strings, decompressed bytes, operation counts, regex complexity/time, result bytes, and concurrency. Malformed messages never panic the daemon. Deadlines/cancellation and per-session quotas mitigate expensive reads/searches. Logs redact source payloads and credentials.

## Daemon access

IPC endpoints and runtime directories are restricted to the current user. Peer credentials/ACLs are checked where available. Opening a workspace additionally requires explicit registration or interactive authorization. Tokens are random, scoped, rotatable, and stored outside `.zx`. The daemon binds no network port by default.

Same-user malware may inherit that user's file privileges and is outside the complete protection boundary; ZX still avoids making attacks easier through broad endpoints or bearer material in project files.

Phase 7 implements this boundary as mandatory first-frame authentication on
every local IPC connection using a random 32-byte token and constant-time
comparison. Tokens are loaded from a small regular file outside `.zx`; Unix
rejects group/other-readable token files and creates the socket parent/socket as
`0700`/`0600`. Windows uses a local-only named pipe plus the token; independent
Windows token-file ACL validation is not yet implemented. Stdio is authorized by
the directly spawning process relationship and has no shared listener.

Malformed frames, oversized requests, failed authentication, idle disconnects,
and abrupt peers close only the affected connection. The runtime never logs
tokens or source payloads. It queries peer credentials where available, but
does not claim that as a portable same-user identity proof. No TCP/network
transport exists.

## Transaction and recovery boundary

Phase 5 creates staging, undo, and journal files only through the retained
`WorkspaceFs` capability under `.zx/transactions/<id>`. Transaction IDs are
opaque names, not authorization. All decoded journal/artifact paths pass the
same relative-path validation, and all later reads/mutations remain
handle-relative. A Windows junction or Unix symlink substituted for the staging
directory is rejected without touching the outside directory.

Before final mutation the complete operation list validates indexed and actual
hashes, filesystem identities, single-link policy, text encoding, ranges, and
namespace collisions. Immediately before edit/create commit, staged bytes must
match the journaled result hash. Final operations reuse Phase 4's preconditioned
replace/create/delete/rename primitives; an unexpected external replacement is
preserved and causes conflict/recovery state.

Recovery treats journals and the filesystem as mutually untrusted evidence. It
verifies journal checksums and bounds, then classifies actual operations as a
strict final prefix plus original suffix. It does not rely solely on a progress
counter, so a crash between mutation and journal append is recoverable. Rollback
modifies a path only when its current hash/existence state is exactly the
journaled ZX result and verifies undo hashes before restoration. Ambiguity stops
with `RecoveryConflict`; corrupt evidence stops with
`RecoveryJournalCorrupt`. External bytes are never guessed over.

The transaction guarantee is controlled commit plus rollback/recovery, not
simultaneous cross-file visibility. Same-user processes can observe or modify an
in-progress prefix. Exact preconditions and recovery conflict checks prevent ZX
from silently overwriting such changes. Individual files and journals are
durably synchronized by the existing primitives; portable parent-directory
durability is not claimed on every platform.

## Adapters and verification subprocesses

Language adapters receive bounded content/snapshots through traits, not unrestricted paths by default. In-process adapters must be trusted Rust dependencies. Future third-party adapters require a process sandbox/capability protocol before being advertised as safe.

Build/test verification is opt-in, runs with the workspace as an explicit working directory, uses an argument vector rather than shell interpolation, has time/output limits, and does not imply network isolation. Untrusted repositories can execute code through builds; the client must authorize that verification level.

## Metadata and recovery

Checksums detect corruption, not malicious tampering by the workspace owner. Metadata is never trusted to authorize an out-of-root path. Transaction journals are validated independently and unknown/corrupt recovery state blocks affected writes rather than being discarded. Undo/staging files use user-private permissions and are excluded from search/context.

## Required security tests

Phase 1 tests cover relative/nested traversal, absolute/drive/UNC paths, case
variation on Windows, static symlink escape, deterministic symlink/junction
substitution, workspace-path replacement on Unix, capability-relative
metadata/read/create/write/rename/delete, metadata corruption, binary detection,
and destination collisions. Phase 4 adds junction/symlink directory substitution
during editing, stale identity/hash, wrong ID, hard-link ambiguity, atomic
replacement, injected precommit failures, binary/encoding corruption, and index
publication failure/rebuild coverage.

Phase 5 adds real NTFS junction/Unix symlink staging substitution, path and
destination collision inheritance, journal corruption/truncation, staged-byte
corruption, stale/hard-link/external replacement, concurrent stale loser,
first/middle/last commit failures, rollback/index/verification/cleanup failures,
recovery conflict preservation, journaled interruption, and a subprocess abort
in the post-mutation/pre-progress-journal crash window. Unix-specific execution
remains CI-dependent; Windows x64 MSVC now passes locally.

Phase 8 adds a retained-mutation capability test that prepares an authorized
file, substitutes a different file containing identical bytes at the live name,
and proves commit rejects the changed filesystem identity. Adaptive EDIT never
receives an ambient absolute path. Its verified source handle and parent
capability are retained through construction; the live name is reopened and
identity/hash checked immediately before replacement, and committed bytes are
checked afterward. Multi-file EDIT uses the unchanged Phase 5 recovery boundary.

## Release and installer integrity

Phase 8 packaging stages only the native ZX executable, documentation, and
checksum-covered release metadata, then emits target/version/size metadata and
an adjacent SHA-256. Offline installers refuse missing, malformed, or mismatched
checksums, metadata, targets, or executable versions. Installation is staged in
a unique sibling directory; ownership markers prevent collision with unrelated
installations. Windows retains the previous directory until replacement
succeeds, while Unix atomically moves one verified executable into an explicit
user-local directory.

PATH management owns only the exact ZX entry. Installers do not rewrite or
discard unrelated entries, require an explicit install directory for nondefault
placement, and expose uninstall. Remote production URLs are absent, so scripts
cannot silently fall back to an unverified download. The runtime remains
local-only after installation.

SHA-256 detects artifact corruption but is not publisher authentication. Code
signing, Windows signing, Apple notarization, and a trusted public release origin
remain unimplemented until project identities/credentials exist. Generated
WinGet/Homebrew metadata requires immutable HTTPS URLs and hashes and must not be
described as published before package-manager validation and install testing.
