#!/usr/bin/env bash
# Every third-party Action must be pinned to a full commit SHA, with
# the human-readable tag/branch kept as a trailing comment. Local
# actions (./...) and docker:// references are exempt.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0 count=0
while IFS= read -r line; do
  ref=$(printf '%s\n' "$line" | sed -E 's/.*uses:[[:space:]]*//; s/[[:space:]]+#.*//')
  case "$ref" in
    ./*|docker://*) continue ;;
  esac
  count=$((count + 1))
  if ! printf '%s' "$ref" | grep -Eq '^[^@[:space:]]+@[0-9a-f]{40}$'; then
    echo "FAIL unpinned action: $line"
    fail=$((fail + 1))
  fi
done < <(grep -RhoE 'uses:[[:space:]]*[^[:space:]#]+([[:space:]]+#.*)?' .github/workflows/*.yml)
echo "action-pins: $count actions, $fail unpinned"
[ "$count" -gt 0 ] && [ "$fail" -eq 0 ]
