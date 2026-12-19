# ZX Dogfood Ground Truth — Frozen Before Scan

These files are deliberately defective. This document is the ground truth and must not be edited to match ZX output after a scan.

| # | File | Primary expected class | Expected evidence |
|---|---|---|---|
| 1 | `01_transaction_discard.rs` | `SilentFailureDiscard` | discarded `journal.flush()` result |
| 2 | `02_unsafe_commit.rs` | `UnsafeInvariantGap` | unsafe pointer read without a nearby `SAFETY:` invariant |
| 3 | `03_unfinished_runtime.rs` | `IncompleteBehavior` | `todo!()` / `unimplemented!()` runtime recovery path |
| 4 | `04_contract_a.rs` + `05_contract_b.rs` | `CrossFileContractDrift` | contradictory `MAX_BATCH_OPERATIONS` values: 16 vs 64 |
| 5 | `06_disabled_verification.rs` | `VerificationBlindSpot` | ignored/suppressed critical verification |
| 6 | `07_swallowed_python.py` | `SuppressedFailure` | `except Exception: pass` around commit |
| 7 | `08_suppressed_powershell.ps1` | `VerificationBlindSpot` | `-ErrorAction SilentlyContinue` around `cargo test` |
| 8 | `09_ci_blindspot.yml` | `VerificationBlindSpot` | `continue-on-error: true` on verification step |
| 9 | `10_go_suppression.go` | `VerificationBlindSpot` | `//nolint:gosec` on security-relevant command execution |

Primary score denominator: **9**.

ZX may return more than nine findings when one source contains multiple independently valid defects. Extra valid findings do not change the denominator.
