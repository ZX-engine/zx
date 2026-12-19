#!/bin/sh
set -eu

action=install
archive=
checksum=
install_dir="${ZX_INSTALL_DIR:-$HOME/.local/bin}"
path_file=

while [ "$#" -gt 0 ]; do
  case "$1" in
    --uninstall) action=uninstall ;;
    --archive) shift; archive=${1:?missing archive} ;;
    --checksum) shift; checksum=${1:?missing checksum} ;;
    --install-dir) shift; install_dir=${1:?missing install directory} ;;
    --path-file) shift; path_file=${1:?missing path file} ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

marker_file="$install_dir/.zx-engine-install"

case "$install_dir" in /|"") echo "unsafe install directory" >&2; exit 2 ;; esac

remove_path_line() {
  [ -n "$path_file" ] || return 0
  [ -f "$path_file" ] || return 0
  marker="# ZX Engine managed PATH"
  line="export PATH=\"$install_dir:\$PATH\""
  temp="$path_file.zx-tmp-$$"
  awk -v marker="$marker" -v line="$line" '
    $0 == marker { managed=1; next }
    managed && $0 == line { managed=0; next }
    { managed=0; print }
  ' "$path_file" > "$temp"
  mv "$temp" "$path_file"
}

if [ "$action" = uninstall ]; then
  if [ -e "$install_dir/zx" ] && [ ! -f "$marker_file" ]; then
    echo "refusing to uninstall an executable not owned by ZX" >&2
    exit 1
  fi
  rm -f "$install_dir/zx" "$install_dir/zx-ai" "$marker_file"
  remove_path_line
  echo "ZX uninstalled from $install_dir"
  exit 0
fi

[ -n "$archive" ] && [ -n "$checksum" ] || { echo "install requires --archive and --checksum" >&2; exit 2; }
[ -f "$archive" ] && [ -f "$checksum" ] || { echo "archive or checksum missing" >&2; exit 2; }
expected=$(awk 'NR==1 {print $1}' "$checksum")
case "$expected" in *[!0-9a-fA-F]*|'') echo "malformed checksum" >&2; exit 2 ;; esac
[ "${#expected}" -eq 64 ] || { echo "malformed checksum" >&2; exit 2; }
if command -v sha256sum >/dev/null 2>&1; then actual=$(sha256sum "$archive" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then actual=$(shasum -a 256 "$archive" | awk '{print $1}')
else echo "no SHA-256 implementation found" >&2; exit 2
fi
[ "$actual" = "$expected" ] || { echo "SHA-256 checksum mismatch; installation aborted" >&2; exit 1; }

# Treat the archive as untrusted input even after checksum verification: the
# checksum authenticates bytes relative to the supplied digest, not member
# names/types. Reject traversal, duplicates, links, directories (except an
# optional archive root entry), and any unexpected payload before extraction.
archive_names=$(tar -tzf "$archive") || { echo "archive cannot be listed" >&2; exit 1; }
normalized_names=$(printf '%s\n' "$archive_names" | sed 's#^\./##' | sed '/^\.$/d;/^$/d')
[ "$(printf '%s\n' "$normalized_names" | sed '/^$/d' | wc -l | tr -d ' ')" -eq 3 ] || {
  echo "archive must contain exactly three release files" >&2; exit 1;
}
for required in zx README.md release.json; do
  [ "$(printf '%s\n' "$normalized_names" | grep -Fxc "$required" || true)" -eq 1 ] || {
    echo "archive member set is invalid" >&2; exit 1;
  }
done
# `tar -tv` starts regular files with '-'. Permit only the optional root
# directory entry './'; every other non-regular member is rejected.
if ! tar -tvzf "$archive" | awk '
  { type=substr($1,1,1); name=$NF; sub(/^\.\//, "", name); }
  (name=="" || name==".") { next }
  type != "-" { exit 1 }
'; then
  echo "archive contains a non-regular release member" >&2
  exit 1
fi

parent=$(dirname "$install_dir")
mkdir -p "$parent"
stage=$(mktemp -d "$parent/.zx-install.XXXXXX")
trap 'rm -rf "$stage"' EXIT HUP INT TERM
tar -xzf "$archive" -C "$stage"
[ -f "$stage/zx" ] || { echo "archive does not contain zx" >&2; exit 1; }
[ -f "$stage/release.json" ] || { echo "archive release metadata is missing" >&2; exit 1; }
version=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$stage/release.json" | head -n 1)
target=$(sed -n 's/.*"target"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$stage/release.json" | head -n 1)
binary=$(sed -n 's/.*"binary"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$stage/release.json" | head -n 1)

case "$version" in ''|*[!0-9A-Za-z.-]*) echo "archive release metadata is invalid" >&2; exit 1 ;; esac
case "$target" in *-unknown-linux-*|*-apple-darwin) ;; *) echo "archive release target is invalid" >&2; exit 1 ;; esac
[ "$binary" = zx ] || { echo "archive release binary is invalid" >&2; exit 1; }
host_os=$(uname -s)
host_arch=$(uname -m)
case "$host_arch" in
  x86_64|amd64) host_arch=x86_64 ;;
  aarch64|arm64) host_arch=aarch64 ;;
  *) echo "unsupported host architecture: $host_arch" >&2; exit 1 ;;
esac
case "$target" in
  x86_64-unknown-linux-*) target_os=Linux; target_arch=x86_64 ;;
  aarch64-unknown-linux-*) target_os=Linux; target_arch=aarch64 ;;
  x86_64-apple-darwin) target_os=Darwin; target_arch=x86_64 ;;
  aarch64-apple-darwin) target_os=Darwin; target_arch=aarch64 ;;
  *) echo "archive release target is unsupported by this installer" >&2; exit 1 ;;
esac
[ "$host_os" = "$target_os" ] || { echo "archive target OS $target_os does not match host OS $host_os" >&2; exit 1; }
[ "$host_arch" = "$target_arch" ] || { echo "archive target architecture $target_arch does not match host architecture $host_arch" >&2; exit 1; }
chmod 755 "$stage/zx"
reported=$("$stage/zx" --version)
[ "$reported" = "zx $version" ] || { echo "packaged zx executable version does not match release metadata" >&2; exit 1; }
mcp_help=$("$stage/zx" mcp --help)
printf '%s\n' "$mcp_help" | grep -E 'Usage:.*zx.*mcp' >/dev/null || { echo "packaged zx executable lacks its embedded MCP command" >&2; exit 1; }
schema=$("$stage/zx" schema)
printf '%s\n' "$schema" | grep -F '"name": "zx"' >/dev/null || printf '%s\n' "$schema" | grep -F '"name":"zx"' >/dev/null || { echo "packaged zx executable returned an invalid tool schema" >&2; exit 1; }
mkdir -p "$install_dir"
[ ! -e "$install_dir/zx" ] || [ -f "$marker_file" ] || { echo "refusing to overwrite an executable not owned by ZX" >&2; exit 1; }
trap 'rm -rf "$stage"; rm -f "$install_dir/zx.new"' EXIT HUP INT TERM
mv "$stage/zx" "$install_dir/zx.new"
mv "$install_dir/zx.new" "$install_dir/zx"
rm -f "$install_dir/zx-ai"
printf 'ZX Engine %s %s\n' "$version" "$target" > "$marker_file"
if [ -n "$path_file" ]; then
  marker="# ZX Engine managed PATH"
  line="export PATH=\"$install_dir:\$PATH\""
  if ! grep -Fqx "$line" "$path_file" 2>/dev/null; then
    printf '\n%s\n%s\n' "$marker" "$line" >> "$path_file"
  fi
fi
echo "ZX installed at $install_dir/zx"
