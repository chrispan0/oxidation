#!/usr/bin/env bash
# Check the beta ISO workflow's deliberately narrow surface: dispatch
# only, read-only token, artifact upload only. The public ISO must
# never be built with an embedded account/key or unattended erasure,
# and this workflow must never turn into a release/publish path.
set -euo pipefail
cd "$(dirname "$0")/.."
workflow=.github/workflows/beta-iso.yml

fail() { printf 'FAIL beta-iso workflow: %s\n' "$*" >&2; exit 1; }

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
upload=actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
actions=$(sed -En 's/^[[:space:]]*(- )?uses:[[:space:]]*([^[:space:]#]+).*/\2/p' "$workflow")
[[ "$actions" == "$checkout"$'\n'"$upload"$'\n'"$upload" ]] ||
  fail 'expected the existing checkout and upload-artifact pins'

# The build must go through the reviewed interactive mode, and the
# workflow itself must not render a Kickstart or embed credentials.
grep -Fq 'scripts/build-iso.sh --public-beta' "$workflow" ||
  fail 'missing --public-beta build invocation'
if grep -Eq '^[[:space:]]*(clearpart|autopart|ignoredisk|zerombr|sshkey|user --|rootpw --(iscrypted|plaintext))' \
  "$workflow"; then
  fail 'workflow embeds a destructive or credential Kickstart directive'
fi
grep -Fq 'Audit embedded Kickstart' "$workflow" ||
  fail 'missing embedded-Kickstart audit step'
grep -Fq 'Boot to interactive installer hub' "$workflow" ||
  fail 'missing interactive-hub boot step'

echo 'beta-iso-workflow-check: PASS'
