#!/bin/bash
# SELinux AVC sweep for a booted Oxidation system (roadmap P1-4).
# Read-only: reports getenforce mode and AVC denials from the journal
# (or ausearch when available), grouped by comm and permission set.
# Exit 0: no denials in window. Exit 1: denials found. Exit 2: usage
# or no readable audit source. Permissive mode still reports denials
# (they are logged, not enforced) and says so; a clean permissive
# sweep is evidence toward enforcing, not proof of it.
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: tests/avc-sweep.sh [--since WHEN] [--boot]
  --since WHEN   journalctl --since value (default: -1h)
  --boot         current boot only (journalctl -b)
Reads AVC denials via journalctl (kernel audit) or ausearch if present.
Exit 0 clean, 1 denials found, 2 usage/no source.
HELP
}

since="-1h"
boot=false
while (( $# )); do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --boot) boot=true; shift ;;
    --since)
      [[ -n "${2:-}" ]] || { echo "ERROR: --since needs a value" >&2; exit 2; }
      since=$2; shift 2 ;;
    *) echo "ERROR: unknown flag $1" >&2; usage >&2; exit 2 ;;
  esac
done

mode=$(getenforce 2>/dev/null || echo "unknown")
echo "SELinux mode: $mode"
if [[ "$mode" == "Permissive" ]]; then
  echo "NOTE: permissive logs denials without enforcing; clean here is"
  echo "evidence toward enforcing, not an enforcing-mode pass."
fi

raw="" query_ok=0 query_err=""
if command -v journalctl >/dev/null 2>&1; then
  errf=$(mktemp)
  rc=0
  if "$boot"; then
    raw=$(journalctl -b --no-pager -g "avc: +denied" 2>"$errf") || rc=$?
  else
    raw=$(journalctl --since "$since" --no-pager -g "avc: +denied" 2>"$errf") || rc=$?
  fi
  query_err=$(cat "$errf"); rm -f "$errf"
  if [[ $rc -eq 0 || ( $rc -eq 1 && -z "$query_err" ) ]]; then query_ok=1; fi
fi
if [[ $query_ok -eq 0 ]] && command -v ausearch >/dev/null 2>&1; then
  if "$boot"; then
    echo "ERROR: journalctl query failed and ausearch cannot express --boot window" >&2; exit 2
  fi
  case "$since" in
    -1h|"-1 hour"|"1 hour ago") ts="today" ;;
    now) ts="now" ;;
    today|yesterday|recent) ts="$since" ;;
    *) echo "ERROR: journalctl query failed and ausearch cannot express --since '$since'" >&2; exit 2 ;;
  esac
  rc=0; raw=$(ausearch -m avc -ts "$ts" 2>/dev/null) || rc=$?
  if [[ $rc -eq 0 || -n "$raw" ]]; then query_ok=1; fi
fi
if [[ $query_ok -eq 0 ]]; then
  echo "ERROR: AVC query failed (${query_err:-no readable audit source}); not a clean verdict" >&2
  exit 2
fi
if [[ -z "$raw" ]]; then
  echo "AVC denials: 0 (window: $([[ $boot == true ]] && echo "this boot" || echo "since $since"))"
  exit 0
fi

count=$(printf '%s\n' "$raw" | grep -c "avc:.*denied" || true)
echo "AVC denials: $count"
echo "--- by comm ---"
printf '%s\n' "$raw" | grep -o 'comm="[^"]*"' | sort | uniq -c | sort -rn || true
echo "--- by denied permission ---"
printf '%s\n' "$raw" | grep -oE 'denied +\{ [^}]*\}' | sort | uniq -c | sort -rn || true
echo "--- by target class ---"
printf '%s\n' "$raw" | grep -o 'tclass=[a-z_]*' | sort | uniq -c | sort -rn || true
echo "--- first 20 raw ---"
printf '%s\n' "$raw" | grep "avc:.*denied" | head -20 || true
[[ "$count" -eq 0 ]]
