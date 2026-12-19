#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
ZX="$ROOT/target/release/zx"
REQUEST_FILE="$SCRIPT_DIR/bugs_request.json"

if [ ! -f "$REQUEST_FILE" ]; then
  echo "Dogfood request file is missing: $REQUEST_FILE" >&2
  exit 1
fi

if [ ! -x "$ZX" ]; then
  echo "Building integrated ZX executable..."
  (cd "$ROOT" && cargo build --release -p zx-cli)
fi

echo "Ensuring ZX workspace metadata is initialized..."
"$ZX" init "$ROOT"

echo "Running real ZX deep bug search against dogfood_cases..."
runtime_dir=$(mktemp -d "${TMPDIR:-/tmp}/zx-dogfood-runtime.XXXXXX")
trap 'rm -rf "$runtime_dir"' EXIT HUP INT TERM
runtime_zx="$runtime_dir/zx"
cp "$ZX" "$runtime_zx"
chmod 755 "$runtime_zx"
if ! cmp -s "$ZX" "$runtime_zx"; then echo "temporary runtime copy integrity check failed" >&2; exit 1; fi
if "$ZX" stdio \
  --workspace "$ROOT" \
  --zx-binary "$runtime_zx" \
  --request "$REQUEST_FILE" \
  --timeout-ms 120000 \
  --trace; then
  exit 0
else
  rc=$?
  exit "$rc"
fi
