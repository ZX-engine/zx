---
name: zx-verification
description: Use after ZX edits or before claiming work is complete: verify file states with ZX, run focused tests/builds, capture real exit codes, and report evidence honestly instead of claiming success.
license: MIT OR Apache-2.0
compatibility: zx
metadata:
  zx/version: "1.2.3"
---

# ZX Verification and Quality

## Purpose

Prove that changes actually happened and are correct. Combine ZX evidence (read-after-write,
identity/hash checks, `verify`) with the project's own tests and build, and report only
observed results. A successful call is not the same as a correct change; compilation is not
the same as runtime success.

## Activation conditions

- Immediately after any ZX mutation (`edit`, `create`, `rename`/`move`, `delete`,
  `transaction`).
- Before reporting a task complete or a bug fixed.
- Before/after a release or gate sequence where evidence must be trustworthy.

## When NOT to use

- You have not made a change and the user only asked a read-only question.
- The user explicitly asked for an exploratory answer without verification; still label it
  as unverified.

## Preconditions / required information

- The change set (files and operations) and the intended postconditions.
- Current refs for touched files (re-acquire: mutations expire refs).
- The project's real verification commands (e.g. language build/test commands discovered
  from manifests/README/CI, not invented).

## Workflow

1. **Re-acquire evidence**: after a mutation, search/read the touched files again; old refs
   are expired.
2. **Read after write**: inspect the actual new content (or at least the changed span).
3. **ZX `verify`**: `{"op":"verify","args":{"refs":["E1", ...]}}` for the expected edited
   states; interpret failures and re-read if needed.
4. **Focused project checks**: run the smallest meaningful build/test for the changed
   component (command discovered from the project itself). Capture command, exit code,
   and relevant output lines. Expand scope only if needed.
5. **Regression thinking**: confirm untouched areas were not changed (git diff/status if the
   project uses git; or ZX reads/verification for specific files).
6. **Report exactly**: commands, exit codes, PASS/FAIL/NOT RUN, files changed, hashes where
   appropriate, and remaining untested areas.

## Tool usage examples

```json
{"op":"search","args":{"q":"new_function_name","limit":5}}
{"op":"read","args":{"ref":"M1","full":true}}
{"op":"verify","args":{"refs":["E1"]}}
```

```text
cargo fmt --all -- --check
cargo check --workspace --locked --offline -j 2
cargo test -p <crate>
```

(Use the commands the project actually defines; for non-Rust projects discover the real
build/test commands first. Never invent a "standard" command.)

## Error handling

- `VERIFY_FAILED` or mismatched content → treat the change as unverified; inspect and fix,
  then re-run. Do not report success.
- Tests/build fail → report the real command and exit code; fix the code or report the
  blocker. Do not modify expected results to get green.
- Missing toolchain/offline dependency failure → report as environment limitation, not PASS.
- ZX `BAD_REF` during verification → re-acquire refs; never verify with expired handles.

## Verification criteria

- Changed files were read back after mutation.
- `verify` succeeded (or its failure was investigated and reported).
- Focused tests/build ran with captured exit codes; results labelled PASS/FAIL/NOT RUN.
- Untouched-scope check performed for risky changes.
- Final report contains no unexecuted claim.

## Safety constraints

- Never claim a test passed without executing it.
- Never weaken tests, delete assertions, or lower acceptance criteria to make results green.
- Do not hide failures, suppress output, or summarize a FAIL as success.
- Do not edit unrelated files to make verification pass.
- Do not install/replace toolchains or modify global environment as part of a fix without
  the user's explicit approval.

## Supporting references

- `zx-error-recovery` — interpreting verification/transaction failures.
- `zx-file-engineering` — re-acquiring refs and read-after-write patterns.
- `zx-expert/references/known-limitations.md` — do not present open limitations as verified.
