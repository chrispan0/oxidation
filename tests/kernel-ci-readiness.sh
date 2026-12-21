#!/bin/bash
# Tests for scripts/kernel-ci-readiness.sh: the real workflow must be
# READY-WITH-WARNINGS (never silently READY while known gaps exist),
# and mutated fixtures that break a safety property must FAIL.
# Static only: no dispatch, download, build, or signing.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# 1. Real repo: passes, with warnings honestly reported.
out="$(scripts/kernel-ci-readiness.sh)" || fail "real workflow audit failed: $out"
case "$out" in *"READY-WITH-WARNINGS"*) echo "ok   real workflow ready-with-warnings" ;;
  *) fail "real workflow not ready-with-warnings: $out" ;; esac
case "$out" in *"0 fail"*) echo "ok   real workflow zero FAIL" ;;
  *) fail "real workflow has FAILs: $out" ;; esac
case "$out" in *"not GPG-signature-verified"*) echo "ok   tarball signature gap warned" ;;
  *) fail "tarball signature gap not warned" ;; esac
case "$out" in *"not pinned by commit SHA"*) echo "ok   unpinned actions warned" ;;
  *) fail "unpinned actions not warned" ;; esac

# 2. --strict fails while warnings exist.
if scripts/kernel-ci-readiness.sh --strict >"$tmp/out" 2>&1; then
  fail "--strict passed despite warnings"
fi
echo "ok   --strict fails on warnings"

# 3. Dispatch/build/sign flags are refused outright.
for flag in --dispatch --build --sign --publish; do
  if scripts/kernel-ci-readiness.sh "$flag" >"$tmp/out" 2>&1; then
    fail "$flag not refused"
  fi
done
echo "ok   dispatch/build/sign/publish refused"

# Mutated fixtures: each breaks exactly one safety property.
mutate() { # mutate <name> <sed-script> [file]
  local name="$1" script="$2" file="${3:-.github/workflows/kernel.yml}"
  cp "$file" "$tmp/fixture"
  sed -i "$script" "$tmp/fixture"
  if [ "$file" = "kernel/pin.env" ]; then
    if scripts/kernel-ci-readiness.sh --pin "$tmp/fixture" >"$tmp/out" 2>&1; then
      fail "$name: mutated pin still passed"
    fi
  else
    if scripts/kernel-ci-readiness.sh --workflow "$tmp/fixture" >"$tmp/out" 2>&1; then
      fail "$name: mutated workflow still passed"
    fi
  fi
  grep -q '^FAIL ' "$tmp/out" || fail "$name: failed without a FAIL line: $(cat "$tmp/out")"
  echo "ok   $name"
}

# shellcheck disable=SC2016 # literal GitHub expression in fixture
mutate "secret reference fails" \
  's|INPUT_KERNEL_VERSION:.*|INPUT_KERNEL_VERSION: ${{ secrets.KERNEL_TOKEN }}|'
mutate "write permission fails" \
  's|^  contents: read$|  contents: write|'
mutate "prototype without guard fails" \
  '/^    needs: guard$/d'
mutate "prototype ungated from dispatch fails" \
  "s|if: github.event_name == 'workflow_dispatch' && inputs.prototype|if: inputs.prototype|"
mutate "persist-credentials removal fails" \
  '0,/persist-credentials: false/s/persist-credentials: false/persist-credentials: true/'
mutate "signing claim in pin fails" \
  's|^OXIDATION_KERNEL_SIGNING=disabled$|OXIDATION_KERNEL_SIGNING=enabled|' \
  kernel/pin.env
mutate "unpinned rustc in pin fails" \
  's|^OXIDATION_KERNEL_RUSTC_VERSION=.*$|OXIDATION_KERNEL_RUSTC_VERSION=stable|' \
  kernel/pin.env
mutate "checksum verification removal fails" \
  's|sha256sum -c -|cat|'

echo "kernel-ci-readiness: all checks passed"
