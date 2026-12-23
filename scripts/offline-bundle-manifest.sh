#!/usr/bin/env bash
# Offline bundle manifest: create|verify <dir>. Fails closed on mismatch.
set -euo pipefail
cmd="${1:?usage: offline-bundle-manifest.sh create|verify <dir>}"
dir="${2:?usage: offline-bundle-manifest.sh create|verify <dir>}"
[ -d "$dir" ] || { echo "FAIL: no such dir: $dir" >&2; exit 1; }
case "$cmd" in
  create)
    (cd "$dir" && find . -type f ! -name MANIFEST.sha256 -print0 \
       | sort -z | xargs -0 sha256sum > MANIFEST.sha256)
    echo "OK: wrote $dir/MANIFEST.sha256"
    ;;
  verify)
    [ -f "$dir/MANIFEST.sha256" ] || { echo "FAIL: no MANIFEST.sha256" >&2; exit 1; }
    (cd "$dir" && sha256sum --check --strict MANIFEST.sha256)
    echo "OK: bundle verified"
    ;;
  *) echo "FAIL: unknown command: $cmd" >&2; exit 1 ;;
esac
