#!/bin/bash
# Dry-run guard for the rootless qcow2 proof route (no sudo, no writes).
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(scripts/build-qcow2-rootless.sh --dry-run)
grep -q "mode=rootless-iso-install-not-bib" <<<"$out"
grep -q "Nothing written or run" <<<"$out"
grep -q "must be run in rootful" scripts/build-qcow2-rootless.sh
echo "qcow2-rootless-check OK"
