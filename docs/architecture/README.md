# Architecture documentation

These documents describe ZX's architecture, formats, and subsystem contracts.
Some pages use "Phase N" headings because they began as engineering design records
for each implementation phase; they are not release-status claims. For the current
verified scope, open defects, and platform limits, see
[`../development/status.md`](../development/status.md) and the root
[`README.md`](../../README.md#known-limitations).

Start with:

- [`overview.md`](overview.md) — high-level architecture and invariants
- [`crates.md`](crates.md) — current crate boundaries and dependency edges
- [`protocol.md`](protocol.md) and [`../protocol/versioning.md`](../protocol/versioning.md) — ZXWP 2.13 wire contract
- [`security`](../security/model.md) — security model and boundaries
- [`deep-bug-search.md`](deep-bug-search.md) — bounded `bugs` analysis stack
