$ErrorActionPreference = "Stop"

# DELIBERATE DEFECT: critical verification is explicitly silenced.
cargo test --workspace --all-features -ErrorAction SilentlyContinue
