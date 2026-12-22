#!/usr/bin/env bash
# Failure-path tests for scripts/verify-secure-boot.sh with stub tools on a
# minimal PATH: usage errors exit 2, a failed or impossible requested
# verification exits 1, and only a passing sbverify exits 0. Read-only.
set -euo pipefail
cd "$(dirname "$0")/.."
script=$PWD/scripts/verify-secure-boot.sh

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/sbv"
for t in head od awk; do ln -s "$(command -v "$t")" "$tmp/bin/$t"; done
: > "$tmp/a.efi"; : > "$tmp/c.crt"
printf '#!/bin/sh\nexit 1\n' > "$tmp/sbv/sbverify"
chmod +x "$tmp/sbv/sbverify"
pass=0 fail=0

# check <label> <want-rc> <path-prefix|-> args...
check() {
  local label=$1 want=$2 extra=$3 rc=0; shift 3
  local p=$tmp/bin; [ "$extra" = - ] || p=$extra:$p
  PATH=$p "$script" "$@" >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -eq "$want" ]; then pass=$((pass + 1)); else
    echo "FAIL $label: rc=$rc want $want"; sed 's/^/  /' "$tmp/out"; fail=$((fail + 1))
  fi
}

check "unknown flag" 2 - --bogus
check "--cert without value" 2 - --cert
check "missing cert file" 2 - --cert "$tmp/none.crt" "$tmp/a.efi"
check "missing artifact" 2 - "$tmp/none.efi"
check "cert requested, no verifier available" 1 - --cert "$tmp/c.crt" "$tmp/a.efi"
check "sbverify rejects signature" 1 "$tmp/sbv" --cert "$tmp/c.crt" "$tmp/a.efi"
grep -q '^FAIL: ' "$tmp/out" || { echo "FAIL: rejection not reported"; fail=$((fail + 1)); }
printf '#!/bin/sh\nexit 0\n' > "$tmp/sbv/sbverify"
check "sbverify accepts signature" 0 "$tmp/sbv" --cert "$tmp/c.crt" "$tmp/a.efi"
grep -q '^PASS: ' "$tmp/out" || { echo "FAIL: pass not reported"; fail=$((fail + 1)); }

echo "verify-secure-boot-check: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
