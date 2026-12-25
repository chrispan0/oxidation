#!/usr/bin/env bash
# Check the ISO workflow's deliberately narrow trigger and artifact surface.
set -euo pipefail
cd "$(dirname "$0")/.."
workflow=.github/workflows/iso-proof.yml

fail() { printf 'FAIL iso-proof workflow: %s\n' "$*" >&2; exit 1; }

# Follow the repo's block YAML style and fail closed if these blocks change.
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
if grep -Eiq 'secrets[[:space:]]*[.[]|ghcr[.]io|(^|[[:space:]])(publish|push|login|attest)([[:space:]:]|$)|gh[[:space:]]+release' \
  <(sed -E '/^[[:space:]]*(#|echo |printf )/d' "$workflow"); then
  fail 'found secrets or publishing configuration'
fi

checkout=actions/checkout@11d5960a326750d5838078e36cf38b85af677262
upload=actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9
actions=$(sed -En 's/^[[:space:]]*(- )?uses:[[:space:]]*([^[:space:]#]+).*/\2/p' "$workflow")
[[ "$actions" == "$checkout"$'\n'"$upload"$'\n'"$upload" ]] ||
  fail 'expected the existing checkout and upload-artifact pins'

kickstart=$(sed -n '/<<KICKSTART$/,/^[[:space:]]*KICKSTART$/{ /KICKSTART$/d; s/^[[:space:]]*//; p; }' "$workflow")
[[ $(grep -E '^(rootpw|user)([[:space:]]|$)' <<< "$kickstart") == \
  $'rootpw --lock\nuser --name=oxidation --groups=wheel --lock' ]] ||
  fail 'Kickstart accounts must be password-locked'
if grep -Eiq '(^ostreecontainer([[:space:]]|$)|--password|^%(include|ksappend|pre|post))' <<< "$kickstart"; then
  fail 'Kickstart contains a source override, password or script/include'
fi
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
grep -Fxq 'sshkey --username=oxidation "$ssh_public_key"' <<< "$kickstart" ||
  fail 'Kickstart must use the throwaway public key'

# Exact paths exclude the private key, Kickstart/config and target disk.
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
${{ runner.temp }}/iso-proof-logs/
${{ runner.temp }}/iso-proof-build/bootiso/manifest.txt
${{ runner.temp }}/iso-proof-build/bootiso/install.iso.sha256
${{ runner.temp }}/iso-proof-build/bootiso/install.iso
PATHS
)
[[ "$paths" == "$expected_paths" ]] || fail 'unexpected artifact upload paths'
grep -Eq '^[[:space:]]+scripts/iso-install-test[.]sh[[:space:]]' "$workflow" ||
  fail 'missing install test invocation'

# iso-boot-test.sh resolves relative ISO paths from the repo root, not the
# step cwd, so the structural check must pass an absolute ISO path.
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
grep -Fq '"$RUNNER_TEMP/iso-proof-build/bootiso/install.iso"' "$workflow" ||
  fail 'structural check must pass an absolute ISO path'

echo 'iso-proof-workflow-check: PASS'
