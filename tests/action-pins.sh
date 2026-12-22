#!/usr/bin/env bash
# Every third-party Action must be pinned to a full commit SHA, with
# the human-readable tag/branch kept as a trailing comment. Local
# actions (./...) are exempt; docker:// must pin @sha256:<digest>.
# Scans every *.yml/*.yaml under the root (default .github, so composite
# actions count too); tests/action-pins-negative.sh passes a fixture root.
set -euo pipefail
cd "$(dirname "$0")/.."
root=${1:-.github}
fail=0 count=0
while IFS= read -r line; do
  ref=$(printf '%s\n' "$line" | sed -E 's/.*uses:[[:space:]]*//; s/[[:space:]]+#.*//')
  case "$ref" in
    ./*) continue ;;
  esac
  count=$((count + 1))
  case "$ref" in
    docker://*) pin='^docker://[^@[:space:]]+@sha256:[0-9a-f]{64}$' ;;
    *) pin='^[^@[:space:]]+@[0-9a-f]{40}$' ;;
  esac
  if ! printf '%s' "$ref" | grep -Eq "$pin"; then
    echo "FAIL unpinned action: $line"
    fail=$((fail + 1))
  fi
done < <(grep -RhoE --include='*.yml' --include='*.yaml' 'uses:[[:space:]]*[^[:space:]#]+([[:space:]]+#.*)?' "$root")
echo "action-pins: $count actions, $fail unpinned"
[ "$count" -gt 0 ] && [ "$fail" -eq 0 ]
