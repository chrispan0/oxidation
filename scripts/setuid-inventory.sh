#!/bin/bash
# Inventory setuid/setgid files under a root (default: /).
# Usage:
#   scripts/setuid-inventory.sh [root]
#   scripts/setuid-inventory.sh --baseline FILE [root]   # fail on new/changed
#   scripts/setuid-inventory.sh --write-baseline FILE [root]
# In the image: podman run --rm -v "$PWD/scripts:/scripts:ro" --security-opt label=disable IMAGE \
#   bash /scripts/setuid-inventory.sh /
# Output lines: MODE OWNER GROUP PATH (sorted by path). See
# docs/security.md "Setuid inventory" for the expected entries.
set -euo pipefail

baseline=""
write_baseline=""
root="/"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --baseline) baseline="${2:?--baseline needs a file}"; shift 2 ;;
    --write-baseline) write_baseline="${2:?--write-baseline needs a file}"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) root="$1"; shift ;;
  esac
done
[ -d "$root" ] || { echo "not a directory: $root" >&2; exit 2; }

inventory() {
  # Prune pseudo-filesystems when scanning a live root; harmless in an
  # image rootfs where those paths are empty directories. Prefix is
  # empty for root=/ so prune paths are /proc, not //proc. /sysroot is
  # pruned too: OSTree object files duplicate the deployed setuid set
  # under hash paths that change every build.
  prefix="${root%/}"
  local tmp rc
  tmp=$(mktemp)
  if find "$root" \
      \( -path "$prefix/proc" -o -path "$prefix/sys" -o -path "$prefix/dev" \
         -o -path "$prefix/run" -o -path "$prefix/sysroot" \) -prune -o \
      -type f \( -perm -4000 -o -perm -2000 \) \
      -printf '%m %u %g %p\n' > "$tmp"; then rc=0; else rc=$?; fi
  if [ "$rc" -ne 0 ]; then
    echo "ERROR: setuid inventory traversal failed (find exit $rc); refusing an incomplete inventory" >&2
    rm -f "$tmp"; return "$rc"
  fi
  sort -k4 "$tmp"; rm -f "$tmp"
}

if [ -n "$write_baseline" ]; then
  inv_tmp=$(mktemp "$(dirname "$write_baseline")/.setuid-baseline.XXXXXX")
  trap 'rm -f "$inv_tmp"' EXIT
  inventory > "$inv_tmp"
  mv -fT -- "$inv_tmp" "$write_baseline"
  trap - EXIT
  echo "wrote $(wc -l < "$write_baseline") entries to $write_baseline"
  exit 0
fi

current="$(inventory)"
printf '%s\n' "$current"
if [ -n "$baseline" ]; then
  [ -f "$baseline" ] || { echo "missing baseline: $baseline" >&2; exit 2; }
  # Any current line not in the baseline is a new or changed setuid file.
  new="$(printf '%s\n' "$current" | grep -Fxv -f "$baseline" || true)"
  if [ -n "$new" ]; then
    echo "FAIL: setuid/setgid entries not in baseline $baseline:" >&2
    printf '%s\n' "$new" >&2
    exit 1
  fi
  echo "setuid-inventory: no new entries vs $baseline"
fi
