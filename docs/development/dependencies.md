# Dependency policy and initial choices

The workspace and lockfile now contain only dependencies required by implemented phases. Later candidates remain documented but are not dependencies until their owning phase justifies them.

| Need | Candidate | Reason / constraint |
|---|---|---|
| cryptographic content hashing | `blake3` | fast cross-platform exact-byte hashes |
| opaque IDs | `uuid` with minimal features, or a small internal 128-bit type | serialization-independent identity; random generation only where needed |
| structured errors | internal enums plus `thiserror` if it materially reduces boilerplate | stable public codes remain owned by ZX |
| traversal | `ignore` or `walkdir` after measurement | mature traversal/ignore handling; path security remains ZX-owned |
| parallel scan | `rayon` after benchmarks | bounded data-parallel hashing/parsing |
| file watching | `notify` behind an adapter | cross-platform watcher hint source; reconciliation remains ZX-owned |
| regex search | `regex` | linear-time Rust regex dialect and explicit capability reporting |
| async runtime | `tokio` with narrowly selected features if daemon evidence warrants it | local IPC/concurrency; not required in leaf crates |
| logging | `tracing` with compact subscribers at binary boundary | structured correlation IDs and bounded output |
| CRC32C | small mature crate or measured internal implementation | frame corruption check, not authentication |
| temporary test workspaces | `tempfile` (development only) | race-safe cleanup and reusable isolated fixtures across platforms |
| capability filesystem boundary | `cap-std` | maintained cross-platform directory-handle-relative sandboxing for Linux, macOS, and Windows; prevents path-resolution escape races |
| portable capability metadata extensions | `cap-fs-ext` | exposes device/inode or volume/file-index identity and hard-link counts from capability metadata without ambient path reopening |
| capability-relative temporary replacement | `cap-tempfile` | creates and atomically replaces a file inside an already-open `cap-std::fs::Dir`; avoids ambient path authority and contains its platform-specific implementation |
| NTFS junction regression fixture | `junction` (Windows development only) | deterministic real reparse-point creation without requiring administrator privileges |
| local IPC | `interprocess` | one synchronous cross-platform API mapping to local-only Windows named pipes and Unix-domain sockets; avoids a network listener and confines platform code to `zx-runtime` |
| AI adapter JSON boundary | `serde` + `serde_json` | mature, bounded JSON parsing/serialization only at the external `zx-ai` edge; canonical ZXWP and `.zx` formats remain dedicated codecs |

No serialization framework is used for ZXWP or `.zx`; their canonical tagged
codecs remain dedicated modules with fuzz/property tests. `serde` is confined to
the generic external AI adapter's JSON schema. SQLite, a web framework, and a
parser framework are not baseline dependencies.

Every added dependency must document purpose, enabled features, license compatibility, maintenance evidence, transitive cost, and why the standard library/internal code is insufficient. CI will audit advisories and duplicate versions without treating audit tooling as a substitute for review.

## License review for 1.2.3

`cargo metadata --locked` reported 140 resolved packages: 30 workspace crates and 110 external packages from `Cargo.lock`. All 30 workspace crates declare `MIT OR Apache-2.0`. Every external package declares SPDX license metadata using permissive or permissive-compatible alternatives (primarily `MIT OR Apache-2.0`, Apache-2.0 with LLVM exception, BSD-2-Clause, 0BSD, `Unicode-3.0`, `CC0-1.0`, or `Unlicense`). One package offers `LGPL-2.1-or-later` only as an alternative alongside `MIT OR Apache-2.0`; no package was GPL-only or AGPL-only. This is a manual review of declared metadata, not legal advice; `cargo-deny` was not installed during pre-release checks.
