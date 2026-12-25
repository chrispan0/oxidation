#!/usr/bin/env bash
# Check the qcow2 workflow's narrow trigger and artifact surface.
set -euo pipefail
cd "$(dirname "$0")/.."
workflow=.github/workflows/qcow2-proof.yml

fail() { printf 'FAIL qcow2-proof workflow: %s\n' "$*" >&2; exit 1; }

trigger=$(awk '
  /^("on"|on):$/ { seen++; in_block=1; next }
  /^[^ ]/ { in_block=0 }
  in_block && /^  [^ #]/ { print }
  END { if (seen != 1) exit 1 }
' "$workflow") || fail 'expected one on block'
[[ "$trigger" == '  workflow_dispatch:' ]] || fail 'expected workflow_dispatch only'

permissions=$(awk '
  /^permissions:$/ { seen++; in_block=1; next }
  /^[^ ]/ { in_block=0 }
  in_block && NF { print }
  END { if (seen != 1) exit 1 }
' "$workflow") || fail 'expected one permissions block'
[[ "$permissions" == '  contents: read' ]] || fail 'expected contents: read only'
[[ $(grep -Ec '^[[:space:]]*permissions[[:space:]]*:' "$workflow") == 1 ]] ||
  fail 'unexpected permissions override'
if grep -Eiq 'secrets[[:space:]]*[.[]|ghcr[.]io|docker[.]io|(^|[[:space:]])(publish|push|login|attest)([[:space:]:]|$)|gh[[:space:]]+release' \
  <(sed -E '/^[[:space:]]*(#|echo |printf )/d' "$workflow"); then
  fail 'found secrets or publishing configuration'
fi

checkout=actions/checkout@11d5960a326750d5838078e36cf38b85af677262
upload=actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9
actions=$(sed -En 's/^[[:space:]]*(- )?uses:[[:space:]]*([^[:space:]#]+).*/\2/p' "$workflow")
[[ "$actions" == "$checkout"$'\n'"$upload" ]] ||
  fail 'expected the existing checkout and upload-artifact pins'

# Rootful build leg, like iso-proof; no rootless save/load.
grep -Fq "sudo podman build -t localhost/oxidation:dev" "$workflow" || fail "missing rootful build leg"
grep -Fq -- "--rootful-image" "$workflow" || fail "missing --rootful-image"

# The proof itself must stay in scripts/boot-proof.sh, not be reimplemented.
grep -Eq '^[[:space:]]+scripts/boot-proof[.]sh[[:space:]]' "$workflow" ||
  fail 'missing boot-proof.sh invocation'

# Exact paths exclude the qcow2 disk (throwaway SSH key embedded) and keys.
paths=$(awk '
  /^[[:space:]]+path:/ {
    multi = ($0 ~ /^          path: [|]$/)
    if (!multi) { sub(/^[[:space:]]+path:[[:space:]]+/, ""); print }
    next
  }
  multi && /^            [^ ]/ { sub(/^[[:space:]]+/, ""); print; next }
  { multi=0 }
' "$workflow")
expected_paths=$(cat <<'PATHS'
${{ runner.temp }}/qcow2-proof-logs/
output/qcow2/manifest.txt
output/qcow2/disk.qcow2.sha256
output/qcow2/boot-proof.txt
PATHS
)
[[ "$paths" == "$expected_paths" ]] || fail 'unexpected artifact upload paths'

echo 'qcow2-proof-workflow-check: PASS'
