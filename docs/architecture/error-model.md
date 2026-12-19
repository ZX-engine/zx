# Error model

All public failures use a structured `ZxError`:

```text
code              stable machine-readable ErrorCode
message           concise safe human explanation
operation_id      optional correlation ID
transaction_id    optional correlation ID
target            optional redacted file/selector identity
reason            typed details permitted for this code
recoverability    retry | refresh | replan | repair | denied | fatal
source            internal causal chain, logged but not sent by default
```

Initial stable codes include `TARGET_NOT_FOUND`, `AMBIGUOUS_TARGET`, `STALE_VERSION`, `HASH_MISMATCH`, `CONFLICT`, `PATH_OUTSIDE_WORKSPACE`, `SYMLINK_ESCAPE`, `INVALID_OPERATION`, `TRANSACTION_FAILED`, `VERIFICATION_FAILED`, `INDEX_STALE`, `INDEX_CORRUPTED`, `PERMISSION_DENIED`, `BINARY_FILE`, `MALFORMED_PROTOCOL`, `PAYLOAD_TOO_LARGE`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_CAPABILITY`, `DESTINATION_EXISTS`, and `RECOVERY_REQUIRED`.

Error responses never expose absolute paths, authorization material, source contents, or internal stack traces unless an explicitly authorized local debug mode is active. Unknown error codes are handled as non-retryable generic failures by older clients; the numeric namespace remains forward-compatible.

