# Benchmark methodology

ZX benchmarks should measure current engine behavior from the Rust benchmark
examples that live beside the implementation. Generated fixture trees, copied
projects, HTML websites, raw historical result directories, and machine-local
`.zx` state are not source artifacts and should not be committed.

Use release builds and record the exact OS, CPU, filesystem, Rust version, and ZX
revision. For repeated measurements report at least median/P50 and P95 when the
sample count makes that meaningful. Do not claim an improvement without running
the same logical workload before and after the change.

Current benchmark entry points live under crate `examples/`, including workspace,
index, search, edit, transaction, protocol, and runtime measurements. Benchmarks
should own temporary fixtures and clean them after execution.

Agent-efficiency measurements should include more than elapsed time:

- logical tool calls;
- IPC requests;
- request/response bytes;
- returned source bytes;
- files opened/bytes read where instrumented;
- hash computations where instrumented;
- process spawns;
- P50/P95 latency.

The preferred comparison is an equivalent task, for example separate
search/read/read/read calls versus one `inspect` or native AgentBatch request.
Correctness and output coverage must remain equivalent.
