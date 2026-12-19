# ZX Deep Bug Search

ZX Deep Bug Search is an agent-first defect-discovery subsystem. It is deliberately
separate from repair: ZX searches, correlates, ranks, and binds evidence to an exact
workspace generation; the AI agent decides how to repair a finding through ZX's
existing transactional edit/transaction/verification operations.

## P0 implemented in this tree

The first implementation lives in `zx-analysis` and is exposed over ZXWP 2.2 as
`BugSearch` and through the compact AI operation `bugs`.

A run is bounded by:

- file count;
- aggregate source bytes;
- a 64 MiB per-file source bound;
- returned findings;
- a hard ranked candidate reservoir;
- a hard cross-file contract-fact reservoir.

Every evidence site carries `FileId`, relative path, exact content hash, byte range,
line, and index generation. The engine reuses the existing `ProjectIndex` and
verified state-bound reads. It never edits source.

## Warm-search behavior and freshness

Repeated identical searches are intentionally fast. Each request first asks the
`ProjectIndex` to scan/revalidate the workspace. The analysis cache is then keyed by
the resulting immutable index generation plus the complete `BugSearchRequest`. If
neither changed, ZX returns the generation-bound report instead of reopening and
reanalyzing the same source. A new indexed generation invalidates that cache key and
forces analysis of the new snapshot. Evidence reads remain bound to file identity,
path, and content hash, so a stale reference is rejected rather than silently moved
to different bytes.

This cache is an optimization, not a second source of truth: workspace discovery and
index revalidation happen before a cached report can be reused.

P0 performs language/path-aware discovery for:

- diagnostic/CI suppression that reduces verification visibility, including Rust
  `allow/expect`, Python ignores, JS/TS suppressions, Go `nolint`, JVM suppressions,
  PowerShell/shell forced-success patterns, and CI `continue-on-error`;
- ignored/disabled tests across Rust, Python, JS/TS, Go, JVM, .NET, and common C++
  test conventions;
- explicit unfinished production behavior (`todo!`, `unimplemented!`, Python
  `NotImplementedError`, common JS/TS/.NET/Go/JVM not-implemented throws/panics);
- Rust `unsafe` sites without a nearby documented `SAFETY:` invariant;
- explicitly discarded results of failure-sensitive Rust operations;
- explicitly swallowed Python exceptions and empty JS/TS/C#/C++ catch handlers;
- contract-like numeric constants that drift across related files inside the same
  initial project component.

These classes do not all mean the same thing. A suppression can be **proven to
reduce observability** without proving that a hidden defect exists. Unsafe and
contract-drift rules remain hypotheses until stronger evidence is available.
Status, severity, and confidence are therefore separate fields.

The candidate reservoir is rank-aware: reaching its hard bound does not cause early
low-value findings to hide later high-severity findings. Lower-ranked candidates are
discarded first and the loss is recorded in `unexplored`.

## Agent surface

Recommended default project scope (zero configuration):

```json
{"op":"bugs"}
```

Advanced project scope:

```json
{"op":"bugs","args":{"depth":"deep","max_findings":20}}
```

Directory scope:

```json
{"op":"bugs","args":{"dir":"crates/zx-protocol","depth":"deep","max_findings":20}}
```

Available depths are `fast`, `deep`, and `exhaustive`. In P0, `exhaustive` means
exhaustive only within the implemented rules and declared budgets. ZX explicitly
reports the advanced engines that were not run.

The compact response contains:

- snapshot-stable `B...` finding IDs;
- rule, status, severity, confidence, class, summary, and violated invariant;
- reusable evidence refs (`M...`) rather than repeated source text;
- graph summary;
- coverage counters;
- `unexplored` frontiers plus `residual_risk`;
- `truncated` when a hard/requested frontier affects the run.

`fast` explicitly reports the deeper local/cross-file passes it did not execute.
If `max_findings` omits ranked findings, the omitted count is also reported as an
`unexplored` finding-budget frontier rather than being hidden behind a boolean.

An evidence ref can be sent directly to `read` and later used by the agent when
planning an edit. Mutation invalidation follows the existing compact-session rules.

## Not implemented yet

The P0 report deliberately records these as unexplored instead of pretending the
workspace is bug-free:

- targeted symbolic/model checking;
- controlled thread/process interleaving exploration;
- sandboxed dynamic proof/reproduction;
- full language semantic/type/control/data-flow frontends;
- semantic dependency expansion outside a strict directory scope;
- external Git/advisory/web variant research.

Later phases will add program-semantic/effect graphs, state/failure exploration,
differential and metamorphic checks, mutation-assisted blind-spot detection,
concurrency scheduling, targeted solver work, proof artifacts, history-aware
analysis, and external research. The common finding/evidence protocol is designed
so those engines can strengthen an existing finding rather than invent separate
agent tools.

## Reporting rule

ZX must not convert a green compiler/test/linter run, or a zero-finding Bug Search
run, into the statement "no bugs exist". It reports what was scanned, what evidence
was found, and which frontiers remain unexplored.

## Agent-native skills and zero-configuration discovery

The AI-facing ZX surface must not require an agent to learn the internal analysis
architecture before it can use it correctly. The compact tool schema therefore
advertises intent-level behavior and `{"op":"bugs"}` is a complete valid request:
it defaults to a bounded `fast` project survey to keep routine agent calls
responsive. Agents request `{"op":"bugs","args":{"depth":"deep"}}` or
`{"op":"bugs","args":{"depth":"exhaustive"}}` when they need cross-file
semantic or binary analysis. Every depth returns ranked findings/evidence and
explicit `unexplored`/`residual_risk` metadata.

`{"op":"help"}` is local and makes no runtime request. It returns compact skill
recipes for code understanding, defect discovery, deepest bounded search, and safe
repair. This is documentation-on-demand: ordinary agents should infer the right
operation directly from the tool schema; agents that need the mechanics can ask
for help without consuming repository context or IPC calls.

The contract is deliberately asymmetric: ZX discovers/correlates/proves defects;
the AI agent decides and applies repairs through ZX transactions, then reruns bug
search and verification. Zero findings are never represented as proof of zero bugs.
