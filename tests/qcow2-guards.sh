#!/usr/bin/env bash
# Guard tests for scripts/build-qcow2.sh and build-qcow2-arm64.sh
# with fake podman/df: no root, no conversion, no boot. The scripts
# run from a temp copy so a dry run writing output/ would be caught.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/tree/scripts" "$tmp/bin"
cp scripts/build-qcow2.sh scripts/build-qcow2-arm64.sh "$tmp/tree/scripts/"

cat > "$tmp/bin/podman" <<'FAKE'
#!/bin/bash
# Fake podman: FAKE_EXISTS=0/1, FAKE_ARCH, FAKE_CREATED drive guards.
if [ "$1 $2" = "image exists" ]; then exit "${FAKE_EXISTS:-0}"; fi
if [ "$1 $2" = "image inspect" ]; then
  case "$*" in
    *Architecture*) echo "${FAKE_ARCH:-amd64}" ;;
    *Created*) echo "${FAKE_CREATED:-}" ;;
    *Id*) echo "sha256:fakeid" ;;
  esac
  exit 0
fi
echo "fake podman: unexpected call: $*" >&2
exit 99
FAKE
cat > "$tmp/bin/df" <<'FAKE'
#!/bin/bash
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "/dev/fake 100000000 0 ${FAKE_FREE_KB:-100000000} 0% /"
FAKE
chmod +x "$tmp/bin/podman" "$tmp/bin/df"

fresh=$(date -u -d '1 hour ago' '+%Y-%m-%d %H:%M:%S +0000 UTC')
stale=$(date -u -d '3 days ago' '+%Y-%m-%d %H:%M:%S +0000 UTC')
pass=0 fail=0

# check <label> <want-rc> <script> [args...]  (FAKE_* set by caller)
check() {
  local label="$1" want="$2" script="$3"; shift 3
  local rc=0
  PATH="$tmp/bin:$PATH" "$tmp/tree/scripts/$script" "$@" \
    >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -eq "$want" ]; then
    pass=$((pass + 1))
  else
    echo "FAIL $label: rc=$rc want $want"; sed 's/^/  /' "$tmp/out"
    fail=$((fail + 1))
  fi
}

export FAKE_EXISTS=0 FAKE_FREE_KB=100000000
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "x86 dry-run fresh" 0 build-qcow2.sh --dry-run
FAKE_ARCH=arm64 FAKE_CREATED="$fresh" check "x86 wrong arch" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$stale" check "x86 stale refused" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$stale" check "x86 stale allowed" 0 build-qcow2.sh --dry-run --allow-stale
FAKE_ARCH=arm64 FAKE_CREATED="$fresh" check "arm64 dry-run fresh" 0 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "arm64 wrong arch" 2 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=arm64 FAKE_CREATED="$stale" check "arm64 stale refused" 2 build-qcow2-arm64.sh --dry-run
FAKE_EXISTS=1 FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "missing image" 2 build-qcow2.sh --dry-run
export FAKE_EXISTS=0
FAKE_FREE_KB=1048576 FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "low disk" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "unknown flag" 2 build-qcow2.sh --bogus
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "help" 0 build-qcow2.sh --help

if [ -e "$tmp/tree/output" ] || [ -e "$tmp/tree/output-arm64" ]; then
  echo "FAIL dry run wrote output directories"; fail=$((fail + 1))
else
  pass=$((pass + 1))
fi

echo "qcow2-guards: $pass pass, $fail fail (repo: $repo)"
[ "$fail" -eq 0 ]
