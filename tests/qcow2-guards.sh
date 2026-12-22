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
future=$(date -u -d '3 days' '+%Y-%m-%d %H:%M:%S +0000 UTC')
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

unset OX_QCOW2_SSH_PUBKEY_FILE
export FAKE_EXISTS=0 FAKE_FREE_KB=100000000
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "x86 dry-run fresh" 0 build-qcow2.sh --dry-run
FAKE_ARCH=arm64 FAKE_CREATED="$fresh" check "x86 wrong arch" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$stale" check "x86 stale refused" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$stale" check "x86 stale allowed" 0 build-qcow2.sh --dry-run --allow-stale
FAKE_ARCH=arm64 FAKE_CREATED="$fresh" check "arm64 dry-run fresh" 0 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "arm64 wrong arch" 2 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=arm64 FAKE_CREATED="$stale" check "arm64 stale refused" 2 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$future" check "x86 future-dated refused" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$future" check "x86 future-dated refused with --allow-stale" 2 build-qcow2.sh --dry-run --allow-stale
FAKE_ARCH=arm64 FAKE_CREATED="$future" check "arm64 future-dated refused" 2 build-qcow2-arm64.sh --dry-run
FAKE_ARCH=arm64 FAKE_CREATED="$future" check "arm64 future-dated refused with --allow-stale" 2 build-qcow2-arm64.sh --dry-run --allow-stale
FAKE_EXISTS=1 FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "missing image" 2 build-qcow2.sh --dry-run
export FAKE_EXISTS=0
FAKE_FREE_KB=1048576 FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "low disk" 2 build-qcow2.sh --dry-run
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "unknown flag" 2 build-qcow2.sh --bogus
FAKE_ARCH=amd64 FAKE_CREATED="$fresh" check "help" 0 build-qcow2.sh --help

ssh-keygen -q -t ed25519 -N '' -C 'throwaway "comment"' -f "$tmp/test-key"
fingerprint=$(ssh-keygen -l -E sha256 -f "$tmp/test-key.pub" | awk '{print $2}')
read -r key_type key_blob _ < "$tmp/test-key.pub"
export FAKE_ARCH=amd64 FAKE_CREATED="$fresh"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/test-key.pub" check "SSH public key accepted" 0 build-qcow2.sh --dry-run
if grep -qF "SSH key fingerprint: $fingerprint" "$tmp/out" &&
   grep -qF 'test artifact. Do not publish' "$tmp/out" &&
   ! grep -qF -e "$key_blob" -e 'throwaway "comment"' "$tmp/out"; then
  pass=$((pass + 1))
else
  echo "FAIL dry-run key output should show only the fingerprint and artifact warning"
  fail=$((fail + 1))
fi
printf '%s %s' "$key_type" "$key_blob" > "$tmp/no-newline.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/no-newline.pub" check "SSH key without final newline" 0 build-qcow2.sh --dry-run
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/missing.pub" check "missing public key" 2 build-qcow2.sh --dry-run
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/test-key" check "private key refused" 2 build-qcow2.sh --dry-run
if grep -qF 'OPENSSH PRIVATE KEY' "$tmp/out"; then
  echo "FAIL private key header appeared in output"
  fail=$((fail + 1))
fi
cat "$tmp/test-key.pub" "$tmp/test-key.pub" > "$tmp/multiline.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/multiline.pub" check "multiple public keys refused" 2 build-qcow2.sh --dry-run
printf '%s %s\n\n' "$key_type" "$key_blob" > "$tmp/blank-line.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/blank-line.pub" check "extra blank line refused" 2 build-qcow2.sh --dry-run
printf 'ssh-unknown %s\n' "$key_blob" > "$tmp/unknown.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/unknown.pub" check "unrecognized key type refused" 2 build-qcow2.sh --dry-run
printf '%s AAAA\n' "$key_type" > "$tmp/malformed.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/malformed.pub" check "malformed key blob refused" 2 build-qcow2.sh --dry-run
printf '%s %s\0\n' "$key_type" "$key_blob" > "$tmp/nul.pub"
OX_QCOW2_SSH_PUBKEY_FILE="$tmp/nul.pub" check "NUL byte refused" 2 build-qcow2.sh --dry-run

# --help: usage printed, no code leaked, exit 0, nothing written.
cp scripts/build-iso.sh "$tmp/tree/scripts/"
for s in build-qcow2.sh build-qcow2-arm64.sh build-iso.sh; do
  before=$(cd "$tmp/tree" && find . | sort)
  rc=0; PATH="$tmp/bin:$PATH" "$tmp/tree/scripts/$s" --help >"$tmp/out" 2>&1 || rc=$?
  after=$(cd "$tmp/tree" && find . | sort)
  if [ "$rc" -eq 0 ] && grep -qi 'usage' "$tmp/out" &&
     ! grep -qF 'set -euo pipefail' "$tmp/out" && [ "$before" = "$after" ]; then
    pass=$((pass + 1))
  else
    echo "FAIL $s --help: rc=$rc"; sed 's/^/  /' "$tmp/out"; fail=$((fail + 1))
  fi
done

if [ -e "$tmp/tree/output" ] || [ -e "$tmp/tree/output-arm64" ]; then
  echo "FAIL dry run wrote output directories"; fail=$((fail + 1))
else
  pass=$((pass + 1))
fi

echo "qcow2-guards: $pass pass, $fail fail (repo: $repo)"
[ "$fail" -eq 0 ]
