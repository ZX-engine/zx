# Runtime development and operations

The runtime is an internal MCP transport used by the single `zx` executable. It
is intentionally absent from the public CLI help, and direct terminal invocation
is refused. The commands below document the internal transport for development
and MCP integration only.

Starting the transport is reserved for internal callers: a child `zx` process
only accepts the internal provision when it is spawned by a trusted ZX parent
process (the MCP adapter's child layout) with the `ZX_INTERNAL_RUNTIME=1`
sentinel. Setting that environment variable in an interactive shell alone does
not unlock the transport; the parent image check is an operating-system fact
that a generic environment variable cannot forge.

Initialize and index a workspace before starting the runtime. Generate a random
32-byte token and store its 64-character lowercase hexadecimal form outside the
workspace. On Unix, set the file mode to `0600`.

```text
zx runtime stdio --workspace <workspace>
zx runtime ipc --workspace <workspace> --endpoint <endpoint> --token-file <token-file>
zx runtime status --endpoint <endpoint> --token-file <token-file>
zx runtime stop --endpoint <endpoint> --token-file <token-file>
```

Windows endpoints are short named-pipe identifiers such as `zx-project-1`.
Unix endpoints are absolute socket paths in a private runtime directory.
Secrets are never accepted as command-line token values and diagnostics never
print them.

The runtime is deliberately foreground infrastructure. A supervisor may restart
it after process termination; startup runs transaction recovery before serving
new work. There is no background installer, service registration, endpoint
discovery registry, or automatic token rotation in Phase 7.

Run runtime-focused checks with:

```text
cargo test -p zx-runtime --all-features -- --test-threads=1
cargo test -p zx-cli --test cli_smoke
cargo run -p zx-runtime --example runtime_baseline --release
```

The serial test setting makes named endpoint and shutdown diagnostics easier to
interpret; the tests themselves explicitly exercise concurrent connections and
requests.
