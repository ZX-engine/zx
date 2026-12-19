# Protocol error representation

`ERROR` contains numeric `code`, safe message, recoverability enum, optional request/operation/transaction IDs, optional target reference, and a typed detail record. The canonical machine meaning is the code; message text may change.

Code ranges are reserved:

- `0x0001–0x0fff`: framing, validation, compatibility;
- `0x1000–0x1fff`: authentication/authorization/path security;
- `0x2000–0x2fff`: target/version/conflict;
- `0x3000–0x3fff`: index/context/memory;
- `0x4000–0x4fff`: transaction/recovery/verification;
- `0x5000–0x5fff`: filesystem/platform;
- `0x8000–0xffff`: adapter-specific errors, accompanied by adapter identity.

Unknown codes remain displayable and must not be automatically retried. Retry hints include optional safe delay and required action (`refresh`, `replan`, `repair`, or `reauthorize`). Raw OS errors are mapped and retained only in local structured logs.

## Cooperative cancellation (`Canceled`)

Long-running requests (search, scan, verification, agent batches, transactions, recovery) run under one shared, per-request deadline derived from the runtime request timeout. The deadline is honored only at safe checkpoints (per file, per batch item, per transaction stage), so cancellation can never interrupt a filesystem mutation mid-flight:

- searches, scans, and verification are read-only at their checkpoints;
- a canceled transaction either published nothing, or its committed prefix was rolled back through the integrity-protected journal before `Canceled` surfaces;
- recovery checkpoints sit between journals, leaving every partially processed journal recoverable by a later recovery run.

Treat `Canceled` as terminal for the canceled request: do not retry the identical call unchanged. Decide between `replan` (narrow scope, fresh budget) and a measured retry. Adapter-facing label is `CANCELED` with `retryable: false` and `fs_changed: false`.

