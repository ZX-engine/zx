# ZX 1.2.3 — MCP operations reference (verified against the live tool)

Source of truth: installed `zx.exe` 1.2.3 `tools/list` response and `crates/zx-ai/schema/zx-tool.schema.json`.
Re-discover at any time with `zx schema` (offline, no runtime contact) or MCP `tools/list`.

## Call shape

The MCP server exposes exactly one tool named `zx`. Each call selects one operation:

```json
{"op":"<operation>","args":{ ... }}
```

Operations with no parameters omit `args` entirely (`help`, `project`, `recover`). Sending an
unexpected `args` field to those is rejected as `MALFORMED`.

## Operations and arguments (17 oneOf variants in 1.2.3)

| op | required args | optional args / notes |
|---|---|---|
| `help` | — | returns workflow guidance; no engine work |
| `project` | — | indexed files + stable `P#` path refs |
| `resolve_path` | `ref` | resolves a stored path reference |
| `search` | `q` | `ci`, `dir`, `limit` 1..20; exact literal search |
| `inspect` | `q` | `before`/`after` 0..50, `max_bytes`, `ci`, `dir`, `limit` 1..20; search + bounded contexts in one request |
| `bugs` | — | `depth` (`fast` default, `deep`, `exhaustive`), `dir`, `include_low_confidence`, `max_bytes`, `max_files`, `max_findings`, `semantic_mode` (`static_safe` default, `compiler_assisted`) |
| `read` | ref, or inline identity | use one of: `ref`; or `file_id`+`hash`+`start`+`end`+`path` (+ optional `generation`); plus `full`, `lines {first,last}`, `fresh` |
| `read_many` | `items` | array of known refs/items; preserves request order |
| `context` | `ref` | `before`, `after` (bounded line context for a search ref) |
| `edit` | `changes` | each change: `ref` plus either `old` selector or `start`/`end` relative offsets; `text`; optional `replace_file:true` only for a whole-file span |
| `create` | `path`, `content` | `mkdir_parents` (single-file create) |
| `delete` | `ref` | deletes the file identified by a current ref |
| `rename` or `move` | `ref`, `to` | both values are accepted for the same operation |
| `verify` | `refs` | expects files still matching the referenced identity/hash state |
| `transaction` | `operations` | 1..256 operations; all-or-nothing commit with rollback/recovery |
| `recover` | — | inspect/recover interrupted transactions |
| `batch` | `operations` | 1..16 independent read-only compact operations; per-item outcomes preserved |

## References

Session-bound handles returned by operations:

- `P#` — a workspace-relative path.
- `M#` — a search match (file + line span).
- `R#` — a verified read span.
- `E#` — an edit result.

Refs are validated against file identity/content hash. Any successful mutation
(`edit`, `create`, `delete`, `rename`/`move`, mutation-bearing `transaction`) invalidates
previously acquired refs. `BAD_REF` means the ref is missing/expired: re-acquire by
`search`/`read`/`project` rather than reusing the number.

## Response envelopes

Success:

```json
{"ok":true,"...operation fields...":"...","ref":"M1","m":{"requests":1}}
```

Failure:

```json
{
  "ok": false,
  "error": "BAD_REF | STALE | STALE_INDEX | SECURITY | CONFLICT | INVALID_ARGUMENT | MALFORMED | CANCELED | TRANSACTION | VERIFY_FAILED | ENGINE | UNSUPPORTED_OP | ...",
  "detail": "bounded human message",
  "engine_code": "optional Rust engine code (e.g. WriteFailed, DestinationExists)",
  "retryable": false,
  "fs_changed": null,
  "recover": "retry | refresh | replan | repair | denied | fatal"
}
```

`retryable` follows the recoverability contract (`retry`/`refresh` are retryable); the
deterministic `CONFLICT` class is documented as not retryable for the same request.

## Representative real responses (captured from 1.2.3)

Search:

```json
{"ok":true,"matches":[{"ref":"M1","file":"notes.txt","path_ref":"P1","line":2}]}
```

Read a search ref:

```json
{"ok":true,"ref":"R2","file":"notes.txt","content_state":"fresh",
 "hash":"<64-hex>","content":"old","start":0,"end":3}
```

Create:

```json
{"ok":true,"changed":1}
```

Recover on a clean workspace:

```json
{"ok":true,"recovered":0}
```

Bad reference:

```json
{"ok":false,"error":"BAD_REF","detail":"reference is missing or expired",
 "retryable":false,"fs_changed":false,"recover":"refresh",
 "hint":"ZX_INVALID_REFERENCE: re-run the search or read operation"}
```

## Do not invent

- There is no `audit` op, no `index` op, no `list` op, no arbitrary shell op.
  Indexing is a CLI action (`zx index --path <DIR>`); `project` lists indexed files.
- There is no path argument on `delete`/`rename`; you must hold a current ref.
- `search` query text is literal; there are no regex/index flags beyond those listed.
