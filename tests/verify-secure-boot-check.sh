#!/usr/bin/env bash
# Failure-path tests for scripts/verify-secure-boot.sh with stub tools on a
# minimal PATH: usage errors exit 2, a failed or impossible requested
# verification exits 1, and only a passing sbverify counts as verified.
# Strict mode fails closed. Dummy files only: no real keys, certs or
# signatures; nothing is signed or verified for real. Read-only.
set -euo pipefail
cd "$(dirname "$0")/.."
script=$PWD/scripts/verify-secure-boot.sh

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
for t in head od awk; do ln -s "$(command -v "$t")" "$tmp/bin/$t"; done
printf 'dummy-not-a-pe\n' > "$tmp/a.efi"; printf 'dummy-not-a-cert\n' > "$tmp/c.crt"
: > "$tmp/empty.efi"; mkdir "$tmp/dir.efi"
pass=0 fail=0

# stub <dir> <tool> <sh-body>: PATH-stub directory with one tool.
stub() { mkdir -p "$tmp/$1"; printf '#!/bin/sh\n%s\n' "$3" > "$tmp/$1/$2"; chmod +x "$tmp/$1/$2"; }
stub sbv_ok sbverify 'exit 0'
stub sbv_bad sbverify 'exit 1'
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
stub mok_en mokutil '[ "$1" = --sb-state ] && echo "SecureBoot enabled"; exit 0'
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
stub mok_dis mokutil '[ "$1" = --sb-state ] && echo "SecureBoot disabled"; exit 0'
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
stub mok_unk mokutil '[ "$1" = --sb-state ] && echo "something else"; exit 0'
stub mok_fail mokutil 'echo "EFI variables are not supported" >&2; exit 1'
stub pes_ok pesign 'echo "certificate address is 0x1"; exit 0'
stub pes_none pesign 'echo "No signatures found."; exit 0'
stub pes_fail pesign 'echo "pesign: cannot parse" >&2; exit 1'
sbv=$tmp/sbv_ok sbvb=$tmp/sbv_bad
men=$tmp/mok_en mdis=$tmp/mok_dis munk=$tmp/mok_unk mfail=$tmp/mok_fail
pok=$tmp/pes_ok pnone=$tmp/pes_none pfail=$tmp/pes_fail

# check <label> <want-rc> <path-prefix|-> args...
check() {
  local label=$1 want=$2 extra=$3 rc=0; shift 3
  local p=$tmp/bin; [ "$extra" = - ] || p=$extra:$p
  PATH=$p "$script" "$@" >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -eq "$want" ]; then pass=$((pass + 1)); else
    echo "FAIL $label: rc=$rc want $want"; sed 's/^/  /' "$tmp/out"; fail=$((fail + 1))
  fi
}
# expect/reject <label> <grep-pattern>: assert on the last check's output.
expect() { if grep -q -- "$2" "$tmp/out"; then pass=$((pass + 1)); else echo "FAIL $1: missing '$2'"; fail=$((fail + 1)); fi; }
reject() { if grep -q -- "$2" "$tmp/out"; then echo "FAIL $1: unexpected '$2'"; fail=$((fail + 1)); else pass=$((pass + 1)); fi; }

# --- usage errors
check "unknown flag" 2 - --bogus
check "--cert without value" 2 - --cert
check "--cert option-like value" 2 - --cert --strict "$tmp/a.efi"
check "duplicate --cert" 2 "$sbv" --cert "$tmp/c.crt" --cert "$tmp/c.crt" "$tmp/a.efi"
check "missing cert file" 2 - --cert "$tmp/none.crt" "$tmp/a.efi"
check "empty cert file" 2 - --cert "$tmp/empty.efi" "$tmp/a.efi"
check "missing artifact" 2 - "$tmp/none.efi"
check "empty artifact" 2 - "$tmp/empty.efi"
check "directory artifact" 2 - "$tmp/dir.efi"
check "strict needs cert" 2 "$sbv" --strict "$tmp/a.efi"
check "require-verified needs cert" 2 "$sbv" --require-verified "$tmp/a.efi"

# --- verification outcomes
check "cert requested, no verifier available" 1 - --cert "$tmp/c.crt" "$tmp/a.efi"
expect "no-verifier is FAIL" '^FAIL: sbverify not found'
check "sbverify rejects signature" 1 "$sbvb" --cert "$tmp/c.crt" "$tmp/a.efi"
expect "rejection reported" '^FAIL: '
check "sbverify accepts signature" 0 "$sbv" --cert "$tmp/c.crt" "$tmp/a.efi"
expect "pass reported" '^PASS: '
check "-- ends options" 0 "$sbv" --cert "$tmp/c.crt" -- "$tmp/a.efi"
rc=0
(cd "$tmp" && printf x > ./-dash.efi && PATH=$sbv:$tmp/bin "$script" --cert c.crt -- -dash.efi) >"$tmp/out" 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then pass=$((pass + 1)); else echo "FAIL dash file after --: rc=$rc"; fail=$((fail + 1)); fi

# --- pesign is a listing only
check "cert, pesign but no sbverify" 1 "$pok" --cert "$tmp/c.crt" "$tmp/a.efi"
expect "pesign did not mask missing sbverify" '^FAIL: sbverify not found'
reject "pesign listing not PASS" '^PASS: '
check "pesign failure with sbverify ok" 1 "$sbv:$pfail" --cert "$tmp/c.crt" "$tmp/a.efi"
expect "pesign failure reported" '^FAIL: pesign could not list'
check "pesign failure, no cert" 1 "$pfail" "$tmp/a.efi"
check "unsigned listing, no cert: report-only" 0 "$pnone" "$tmp/a.efi"
expect "unsigned file marked UNVERIFIED" '^UNVERIFIED: '
reject "unsigned file never PASS" '^PASS: '
check "no cert, no tools, file given" 1 - "$tmp/a.efi"

# --- host state: report-only by default, fail closed under strict
check "default: SB disabled is report-only" 0 "$mdis"
check "default: mokutil failing is report-only" 0 "$mfail"
check "require-secure-boot: enabled" 0 "$men" --require-secure-boot
check "require-secure-boot: disabled fails" 1 "$mdis" --require-secure-boot
expect "strict disabled message" 'strict mode requires enabled'
check "require-secure-boot: unknown fails" 1 "$munk" --require-secure-boot
check "require-secure-boot: mokutil failure fails" 1 "$mfail" --require-secure-boot
check "strict + SB disabled" 1 "$mdis:$sbv" --strict --cert "$tmp/c.crt" "$tmp/a.efi"
check "strict + SB unknown" 1 "$munk:$sbv" --strict --cert "$tmp/c.crt" "$tmp/a.efi"
check "strict + mokutil failure" 1 "$mfail:$sbv" --strict --cert "$tmp/c.crt" "$tmp/a.efi"
check "require-verified: no files" 1 "$sbv" --require-verified --cert "$tmp/c.crt"
check "strict: sbverify missing" 1 "$men" --strict --cert "$tmp/c.crt" "$tmp/a.efi"
check "strict: file unverified" 1 "$men:$sbvb" --strict --cert "$tmp/c.crt" "$tmp/a.efi" "$tmp/a.efi"
check "strict happy path" 0 "$men:$sbv:$pok" --strict --cert "$tmp/c.crt" "$tmp/a.efi"
expect "strict happy PASS" '^PASS: '
expect "strict happy count" 'Verified 1 of 1'

echo "verify-secure-boot-check: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
