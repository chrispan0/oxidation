#!/bin/bash
# Argument-handling checks for scripts/boot-test.sh. No VM is started:
# help, unknown flags, and a missing disk must all fail fast and clearly.
set -euo pipefail
cd "$(dirname "$0")/.."

grep -q -- "--check" <<<"$(scripts/boot-test.sh --help)"
echo "ok   boot-test --help"

set +e
scripts/boot-test.sh --bogus >/dev/null 2>&1
rc="$?"
set -e
[ "$rc" -eq 2 ] || { echo "FAIL unknown flag: expected exit 2, got $rc" >&2; exit 1; }
echo "ok   boot-test unknown flag exits 2"

set +e
out="$(OX_BOOT_DISK=/nonexistent/oxidation/disk.qcow2 scripts/boot-test.sh --check 2>&1)"
rc="$?"
set -e
[ "$rc" -eq 1 ] || { echo "FAIL missing disk: expected exit 1, got $rc" >&2; exit 1; }
case "$out" in
  *"build-qcow2"*) echo "ok   boot-test missing disk exits 1 with hint" ;;
  *) echo "FAIL missing disk: no build hint in: $out" >&2; exit 1 ;;
esac
echo "boot-test-check: all checks passed"
