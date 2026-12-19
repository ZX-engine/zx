# Protocol messages

## Common records

`TargetRef` carries `file_id` and one selector (`byte_range`, `block_id`, `symbol_id`, `anchor`, or exact-match selector), plus required `file_version` or `content_hash`. `PathRef` is a normalized relative-path byte/string representation; absolute paths are accepted only by the separately authorized workspace-open request.

`Preconditions` may include source existence, destination absence/exact hash, expected match count, adapter/version, index generation, and file hash/version. `Postconditions` describe expected result hash, counts, syntax/structure, and path state.

`Page` contains compact items, a stable snapshot/version, truncation indicators, and an opaque continuation cursor. Cursors are scoped, expiring, and authenticated by the daemon; clients may not construct them.

## Session and discovery

| Kind | Required request data | Result |
|---|---|---|
| `HELLO` | protocol range, client kind, nonce | selected version, nonce, minimal capabilities, limits |
| `CAPABILITIES` | optional capability name | compact list or detailed one-capability schema |
| `OPEN_WORKSPACE` | authorized root/token | workspace ID, project summary, index state |
| `CLOSE_WORKSPACE` | workspace ID | acknowledgement |
| `HEALTH` | scope | structured health summary |

## Project, index, search, and context

| Kind | Key fields | Result |
|---|---|---|
| `PROJECT` | workspace, requested facets | bounded project facts and versions |
| `LIST` | scope/path/filter/page budget | compact file/symbol page |
| `SCAN` | scope and policy | scan ID; streamed progress; terminal generation |
| `INDEX` | status/rebuild/refresh action | state or operation result |
| `SEARCH` | exact/substring/regex/name/path/symbol query, scope, budgets | matches with IDs, versions, ranges, small snippets |
| `READ` | target/path, range/context shape, byte budget | exact bytes/text metadata and version, streamed if needed |
| `CONTEXT` | subject IDs, relation depth, budgets, freshness requirement | ranked compact context graph and optional excerpts |

Regex requests declare the supported engine/dialect capability. Search/result budgets are mandatory or server-defaulted to announced safe limits.

## Mutation planning

All mutations can be submitted as one `PLAN` containing ordered operations. Each operation has an `OperationId`, explicit `OperationType`, target/path, preconditions, payload or payload stream reference, and postconditions.

Supported operation kinds are `CREATE`, `INSERT`, `REPLACE`, `REPLACE_ALL`, `DELETE`, `WRITE`, `MOVE`, `RENAME`, `COPY`, `PATCH`, `EDIT_SYMBOL`, `RENAME_SYMBOL`, `MOVE_SYMBOL`, `REPLACE_FUNCTION`, `ADD_IMPORT`, and `REMOVE_IMPORT`. Structural kinds are rejected unless a negotiated adapter advertises them.

`PLAN_RESULT` returns resolved match/modified counts, before/after hashes, changed paths, conflict/dependency edges, proposed transaction groups, verification cost, warnings, and a plan hash. It contains no unbounded diff. `DIFF` fetches a bounded diff page for that immutable plan.

## Transactions

| Kind | Key fields | Result |
|---|---|---|
| `BEGIN_TX` | plan hash, selected group(s), verification policy | transaction ID and resolved snapshot |
| `STAGE` | transaction ID | staged hashes/diff summary or typed failure |
| `VERIFY` | transaction/plan ID and allowed level | structured checks and state |
| `COMMIT` | transaction ID, expected staged hash | terminal committed/recovered outcome |
| `ROLLBACK` | active or retained transaction ID, reason | rollback result and resulting hashes |
| `TX_STATUS` | transaction ID | durable state, operation outcomes, recovery requirement |

An optional convenience `EXECUTE_PLAN` requests stage/verify/commit under one policy but produces the same durable states and events. A client disconnect does not imply rollback after durable commit intent.

## Control and terminal messages

`ACK`, `WINDOW_UPDATE`, `CANCEL`, `CHUNK`, `ERROR`, and `EVENT` provide flow control and outcomes. Every request receives exactly one terminal response. An operation error can be attached to its operation ID; transaction terminal state is always explicit.

## Coverage of required actions

The schema represents hello, capabilities, project, list, search, read, create/edit/delete/move/rename/copy, verify, diff, transaction, commit, rollback, error, and ack. File, block, symbol, anchor, hash/version, request, operation, and transaction identities are available without placing irrelevant internal structures on the wire.

