#!/bin/sh
set -eu
archive=${1:?archive required}
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT HUP INT TERM
install="$temporary/bin"
profile="$temporary/profile"
workspace="$temporary/workspace"
mkdir -p "$workspace"
printf 'needle\n' > "$workspace/sample.txt"
printf "[package]\nname='zx-install-fixture'\nversion='0.1.0'\n" > "$workspace/Cargo.toml"
"$root/distribution/install.sh" --archive "$archive" --checksum "$archive.sha256" --install-dir "$install" --path-file "$profile"
"$install/zx" --version
[ ! -e "$install/zx-ai" ] || { echo "single-executable installer unexpectedly left zx-ai" >&2; exit 1; }
help_output=$("$install/zx" help)
for command_name in schema mcp mailbox bridge stdio ipc help; do
  printf '%s\n' "$help_output" | grep -F "$command_name" >/dev/null || { echo "zx help omits transport command: $command_name" >&2; exit 1; }
done
"$install/zx" mcp --help | grep -E 'Usage:.*zx.*mcp' >/dev/null || { echo "embedded MCP help is missing" >&2; exit 1; }
"$install/zx" schema | grep -E '\"name\"[[:space:]]*:[[:space:]]*\"zx\"' >/dev/null || { echo "embedded schema command is invalid" >&2; exit 1; }
"$install/zx" doctor "$workspace"
"$install/zx" init "$workspace"
"$install/zx" status "$workspace"
mcp_output=$(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"zx-install-test","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"zx","arguments":{"op":"project"}}}' |
  "$install/zx" mcp --workspace "$workspace")
printf '%s\n' "$mcp_output" | grep -F '"serverInfo":{"name":"zx"' >/dev/null || { echo "integrated MCP server identity check failed" >&2; exit 1; }
printf '%s\n' "$mcp_output" | grep -F '\"ok\":true' >/dev/null || { echo "integrated MCP project tool check failed" >&2; exit 1; }
"$install/zx" read sample.txt --workspace "$workspace"
"$install/zx" index --path "$workspace"
"$install/zx" search needle --workspace "$workspace"
"$root/distribution/install.sh" --archive "$archive" --checksum "$archive.sha256" --install-dir "$install" --path-file "$profile"
"$root/distribution/install.sh" --uninstall --install-dir "$install" --path-file "$profile"
[ ! -e "$install/zx" ]
[ ! -e "$install/zx-ai" ]
"$root/distribution/install.sh" --archive "$archive" --checksum "$archive.sha256" --install-dir "$install"
printf '%064d  artifact.tar.gz\n' 0 > "$temporary/bad.sha256"
if "$root/distribution/install.sh" --archive "$archive" --checksum "$temporary/bad.sha256" --install-dir "$temporary/bad"; then
  echo "checksum mismatch unexpectedly installed" >&2
  exit 1
fi
wrong_stage="$temporary/wrong-architecture-stage"
mkdir -p "$wrong_stage"
tar -xzf "$archive" -C "$wrong_stage"
case "$(uname -s):$(uname -m)" in
  Linux:x86_64|Linux:amd64) wrong_target=aarch64-unknown-linux-gnu ;;
  Linux:aarch64|Linux:arm64) wrong_target=x86_64-unknown-linux-gnu ;;
  Darwin:x86_64|Darwin:amd64) wrong_target=aarch64-apple-darwin ;;
  Darwin:aarch64|Darwin:arm64) wrong_target=x86_64-apple-darwin ;;
  *) echo "unsupported installer test host" >&2; exit 1 ;;
esac
sed "s/\"target\"[[:space:]]*:[[:space:]]*\"[^\"]*\"/\"target\":\"$wrong_target\"/" \
  "$wrong_stage/release.json" > "$wrong_stage/release.json.tmp"
mv "$wrong_stage/release.json.tmp" "$wrong_stage/release.json"
wrong_archive="$temporary/wrong-architecture.tar.gz"
tar -czf "$wrong_archive" -C "$wrong_stage" .
if command -v sha256sum >/dev/null 2>&1; then wrong_hash=$(sha256sum "$wrong_archive" | awk '{print $1}')
else wrong_hash=$(shasum -a 256 "$wrong_archive" | awk '{print $1}')
fi
printf '%s  %s\n' "$wrong_hash" "$(basename "$wrong_archive")" > "$wrong_archive.sha256"
if "$root/distribution/install.sh" --archive "$wrong_archive" --checksum "$wrong_archive.sha256" --install-dir "$temporary/wrong-architecture" 2>"$temporary/wrong-architecture.err"; then
  echo "wrong-architecture release unexpectedly installed" >&2
  exit 1
fi
grep -q 'does not match host architecture' "$temporary/wrong-architecture.err" || {
  cat "$temporary/wrong-architecture.err" >&2
  echo "wrong-architecture release failed for an unexpected reason" >&2
  exit 1
}
echo "Unix install/upgrade/uninstall/reinstall/adversarial test: passed"
