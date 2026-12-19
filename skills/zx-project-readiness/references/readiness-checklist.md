# ZX readiness checklist (copy into your working notes)

## Decision tree

```
Start
  │
  ├─ zx --version returns expected release? ── no → stop, report version/executable mismatch
  │ yes
  ├─ zx status <root> reports workspace tied to intended root?
  │   ├─ no / wrong root → stop; ask user for intended root (never guess)
  │   ├─ metadata: missing → CASE 2/3: zx init <root> (if authorized), then re-check
  │   ├─ metadata: invalid / different workspace root → stop; report; do not delete .zx
  │   └─ metadata: valid → CASE 1: do not re-init
  │
  ├─ MCP --workspace scope == intended root?
  │   └─ unknown/mismatch → ask user; do not write to a possibly wrong tree
  │
  ├─ Search needed?
  │   ├─ index present & current → proceed
  │   └─ missing/stale → zx index --path <root> (CLI), then re-check
  │
  ├─ Harmless MCP call OK? ({"op":"help"}; optional {"op":"project"})
  │
  └─ READY → load the focused skill and start the task
```

## Gate (all boxes required before modifications)

- [ ] Intended project root written down: `______________________`
- [ ] `zx --version` = `zx 1.2.3` (or the user's expected release)
- [ ] `zx status <root>` = `metadata: valid (schema 1.0)`, `configuration: valid`
- [ ] `zx info <root>` workspace/project paths match the intended root
- [ ] MCP `--workspace` equals the intended root (verified or user-confirmed)
- [ ] Index state known; built/refreshed if search is required
- [ ] `zx doctor <root>` self-checks pass (or failure understood and reported)
- [ ] `{"op":"help"}` succeeds; `{"op":"project"}` succeeds if the task needs files
- [ ] User authorization exists for any write/edit/delete/transaction

## Recording format (report this once, then work)

```
ZX READINESS
engine:    zx 1.2.3
root:      <absolute workspace root>
metadata:  valid (schema 1.0)
scope:     MCP --workspace == root: yes (how verified)
index:     generation <n> / built with `zx index --path <root>`
doctor:    containment self-check passed
probe:     {"op":"help"} ok; {"op":"project"} ok
decision:  CASE 1 (already ready) | CASE 2/3 (initialized now)
```
