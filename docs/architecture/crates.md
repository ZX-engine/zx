# Crate boundaries and dependencies

The workspace contains 30 Rust crates. All workspace crates declare
`license = "MIT OR Apache-2.0"` and inherit workspace package settings. The
dependency edges below are generated from `cargo metadata --no-deps --locked`
for version `1.2.3`.

## Crate groups

### File, index, and transaction engine

| Crate | Responsibility |
|---|---|
| `zx-types` | Shared I/O-free identifiers, hashes, enums, and structured error vocabulary |
| `zx-fs` | Capability-contained filesystem access, containment, path policy, and atomic file primitives |
| `zx-project` | Language-independent project discovery and configuration/manifest evidence |
| `zx-index` | Deterministic project scanning, immutable checksummed index generations, and persisted file metadata |
| `zx-search` | Exact literal text search, pagination, stale-checked reads, and bounded context retrieval |
| `zx-edit` | Freshness-checked exact byte/span edits plus create, delete, rename/move primitives |
| `zx-transaction` | Staged multi-file transaction lifecycle, journal, rollback, and recovery |
| `zx-verify` | Post-commit verification of filesystem and index state |
| `zx-core` | High-level engine orchestration and sessions over the engine crates |

### Protocol, runtime, and agent interface

| Crate | Responsibility |
|---|---|
| `zx-protocol` | Compact, bounded ZXWP 2.13 wire messages, codecs, dispatch, and error mapping |
| `zx-runtime` | Long-lived runtime, retained workspace state, stdio, and authenticated local IPC |
| `zx-process` | Owned child-process supervision and process-tree cleanup |
| `zx-ai` | Vendor-neutral compact JSON adapter and native MCP stdio server |
| `zx-cli` | `zx` executable: CLI commands, MCP startup, runtime transports, and schema/help |
| `zx-skills` | Resolves the ZX agent skills directory |

### Analysis stack for bounded defect search (`bugs`)

| Crate | Responsibility |
|---|---|
| `zx-analysis` | Bounded defect-search orchestration, evidence, rankings, coverage, and frontiers |
| `zx-semantic-ir` | Conservative language-neutral semantic facts with explicit uncertainty |
| `zx-compiler-frontends` | Static-safe and optional compiler-assisted frontend routing |
| `zx-dataflow` | Interprocedural def-use and call-graph analysis over semantic IR |
| `zx-alias` | Flow-sensitive, bounded points-to/heap abstraction |
| `zx-abstract` | Bounded reduced-product abstract interpretation |
| `zx-path` | Bounded path-feasibility checks with optional external SMT solver |
| `zx-taint` | Interprocedural taint analysis with sanitizer handling |
| `zx-concurrency` | Conservative lock-state and lock-order reasoning |
| `zx-binary` | Safe binary inspection and bounded disassembly; never executes target binaries |
| `zx-firmware` | Conservative raw-firmware profile recovery |
| `zx-sca` | Dependency extraction and local advisory matching |
| `zx-proof` | Explicit opt-in proof/fuzz backend orchestration |

### Tooling

| Crate | Responsibility |
|---|---|
| `zx-bench` | Objective evaluator for release-gate/quality measurements |
| `xtask` | Workspace release tooling (`bump`, `release`) and `release-history.json` maintenance |

## Internal dependency edges

Arrows point from dependent crate to its direct workspace dependencies; the list
is deterministic and can be reproduced with `cargo metadata`:

```text
xtask -> (none)
zx-abstract -> zx-compiler-frontends, zx-path, zx-semantic-ir, zx-types
zx-ai -> zx-analysis, zx-core, zx-process, zx-protocol, zx-runtime, zx-types
zx-alias -> zx-compiler-frontends, zx-semantic-ir, zx-types
zx-analysis -> zx-abstract, zx-alias, zx-binary, zx-compiler-frontends, zx-concurrency,
               zx-dataflow, zx-firmware, zx-fs, zx-index, zx-path, zx-project, zx-proof,
               zx-sca, zx-semantic-ir, zx-taint, zx-types
zx-bench -> (none)
zx-binary -> zx-process, zx-semantic-ir, zx-types
zx-cli -> zx-ai, zx-core, zx-process, zx-protocol, zx-runtime, zx-skills, zx-types
zx-compiler-frontends -> zx-process, zx-semantic-ir, zx-types
zx-concurrency -> zx-compiler-frontends, zx-semantic-ir, zx-types
zx-core -> zx-edit, zx-fs, zx-index, zx-project, zx-search, zx-transaction, zx-types, zx-verify
zx-dataflow -> zx-compiler-frontends, zx-semantic-ir, zx-types
zx-edit -> zx-fs, zx-index, zx-project, zx-types
zx-firmware -> zx-binary
zx-fs -> zx-types
zx-index -> zx-fs, zx-project, zx-types
zx-path -> zx-process
zx-process -> (none)
zx-project -> zx-types
zx-proof -> zx-process
zx-protocol -> zx-analysis, zx-core, zx-fs, zx-index, zx-project, zx-types
zx-runtime -> zx-core, zx-protocol, zx-types
zx-sca -> (none)
zx-search -> zx-fs, zx-index, zx-project, zx-types
zx-semantic-ir -> zx-types
zx-skills -> (none)
zx-taint -> zx-abstract, zx-alias, zx-binary, zx-compiler-frontends, zx-concurrency,
            zx-dataflow, zx-firmware, zx-fs, zx-index, zx-path, zx-proof, zx-sca,
            zx-semantic-ir, zx-types
zx-transaction -> zx-edit, zx-fs, zx-index, zx-project, zx-types, zx-verify
zx-types -> (none)
zx-verify -> zx-fs, zx-index, zx-project, zx-types
```

## Boundary rules

- `zx-types` has no internal crate dependency and no I/O.
- Engine crates own their low-level behavior; `zx-core` composes them without
  duplicating filesystem or editing logic.
- ZXWP remains the runtime wire contract. `zx-protocol` owns message DTOs and
  codecs; domain crates do not depend on wire DTOs.
- `zx-ai` translates compact JSON at the boundary and does not hold an ambient
  filesystem handle or execute edits itself.
- Analysis crates are observational. They do not mutate project files, and
  compiler-assisted frontends require explicit mode selection while static-safe
  mode never executes project code.
- Crate boundaries are enforced by the workspace lints and dependency structure;
  when adding an edge, keep the graph acyclic and update this document.
