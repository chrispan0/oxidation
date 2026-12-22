#!/bin/bash
# Rechunk -> publish pipeline integration check (wave 10, dry-run only).
#
# Measured local rechunk (wave 9): -119.5 MB uncompressed, -114.7 MB
# compressed, layers 71 -> 129 (docs/image-size.md). Publishing a
# rechunked image is NOT wired yet and this script does not wire it:
# it statically audits .github/workflows/publish.yml so the eventual
# wiring cannot silently break the publish safety model, and prints
# the exact integration plan.
#
# Invariants checked (FAIL exits 1):
# - dry_run input defaults true; publish only on v* tag or explicit
#   dry_run=false; forks/PRs forced dry (enforced by the gate script
#   scripts/publish-gate-check.sh, which publish.yml must call).
# - Step order: build -> bootc lint/smoke -> SBOM -> GHCR login ->
#   push -> cosign sign (by digest) -> SBOM attest -> provenance ->
#   verify. SBOM/sign/attest must bind to the pushed digest.
# - If a rechunk step exists, it must sit after build+lint and BEFORE
#   SBOM generation (so attestations bind to the rechunked digest),
#   and any --apply rechunk must be gated so a dry run never rechunks
#   the image that gets SBOM'd/pushed under plain-build assumptions.
# - scripts/rechunk-image.sh itself contains no push/sign/login path.
#
# State reported honestly: NOT-WIRED (no rechunk step), WIRED-DRY-RUN
# (dry-run audit step only; published image unchanged), or
# WIRED-APPLY. --require-wired fails unless WIRED-APPLY.
# This script never pushes, signs, attests, logs in, or rechunks.
#
# Usage: scripts/rechunk-publish-check.sh [--require-wired]
#          [--workflow FILE] [--rechunk-script FILE] [--gate FILE]
# --gate (default scripts/publish-gate-check.sh) exists so
# tests/rechunk-publish-check.sh can run mutated copies of the gate.
set -euo pipefail
cd "$(dirname "$0")/.."

workflow=.github/workflows/publish.yml
rechunk=scripts/rechunk-image.sh
gate=scripts/publish-gate-check.sh
require_wired=0

usage() { sed -n '2,/^set -euo pipefail/{ /^set -euo pipefail/d; s/^# \{0,1\}//; p; }' "$0"; }
die() { echo "error: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --require-wired) require_wired=1; shift ;;
    --workflow) [ $# -ge 2 ] || die "--workflow needs a value"; workflow="$2"; shift 2 ;;
    --workflow=*) workflow="${1#--workflow=}"; shift ;;
    --rechunk-script) [ $# -ge 2 ] || die "--rechunk-script needs a value"; rechunk="$2"; shift 2 ;;
    --rechunk-script=*) rechunk="${1#--rechunk-script=}"; shift ;;
    --gate) [ $# -ge 2 ] || die "--gate needs a value"; gate="$2"; shift 2 ;;
    --gate=*) gate="${1#--gate=}"; shift ;;
    --apply|--push|--publish|--sign|--attest|--login|--dispatch)
      die "$1 refused: integration check only; publishing stays a deliberate publish.yml dispatch/tag by Chris" ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

for f in "$workflow" "$rechunk" "$gate"; do
  [ -f "$f" ] || die "missing file: $f"
done

pass=0 warn=0 fail=0
ok()  { pass=$((pass + 1)); printf 'PASS %s\n' "$*"; }
wrn() { warn=$((warn + 1)); printf 'WARN %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$*"; }
has() { if grep -Eq "$2" "$1"; then ok "$3"; else bad "$3 (pattern not found: $2)"; fi; }
# First line number matching regex, or empty.
line_of() { grep -nE "$2" "$1" | head -n 1 | cut -d: -f1 || true; }
# order <label> <earlier-line> <later-line>
order() {
  if [ -n "$2" ] && [ -n "$3" ] && [ "$2" -lt "$3" ]; then
    ok "order: $1 (line $2 < $3)"
  else
    bad "order: $1 (lines '$2' !< '$3')"
  fi
}

echo "Rechunk publish integration check (static; nothing pushed/signed/rechunked)"
echo "  workflow: $workflow"
echo "  rechunk:  $rechunk"
echo

# --- Publish gating must stay exactly as wave 8 hardened it ----------
has "$workflow" 'dry_run:' "dry_run input declared"
# The default: true directly under the dry_run input (within 4 lines).
dry_block=$(grep -A4 -E '^[[:space:]]+dry_run:' "$workflow" || true)
if grep -Eq 'default: true' <<<"$dry_block"; then
  ok "dry_run defaults to true"
else
  bad "dry_run does not default to true"
fi
# The publish/dry decision lives in the tested gate script
# (tests/publish-gate-check.sh), not inline YAML: the workflow must call
# it with the dry_run input, and the gate must keep its fail-closed rules.
has "$workflow" 'scripts/publish-gate-check\.sh' "publish mode resolved by the tested gate script"
has "$workflow" 'OX_DRY_INPUT: \$\{\{ inputs\.dry_run \}\}' "gate receives the dry_run input"
has "$gate" '"\$dry_input" = "false"' "gate publishes on dispatch only for exact dry_run=false"
has "$gate" 'forced dry: not chrispan0/oxidation' "forks forced dry (gate)"
has "$gate" 'forced dry: pull request event' "PRs forced dry (gate)"
has "$workflow" 'tags: \["v\*"\]' "tag publish trigger is v* only"
# Every registry/signing step must carry the publish gate, not just
# one of them: login, push, sign, attest, provenance, verify = 6.
n_gated=$(grep -cE "if: steps\.mode\.outputs\.publish == 'true'" "$workflow" || true)
if [ "$n_gated" -ge 6 ]; then
  ok "all publish steps gated on resolved mode ($n_gated gated steps)"
else
  bad "only $n_gated steps gated on publish mode, want >= 6 (login/push/sign/attest/provenance/verify)"
fi
# Tag-pinned actions run in this privileged job (id-token/packages/
# attestations write); SHA pinning is a pre-release blocker.
unpinned=$(grep -E '^[[:space:]]+(- )?uses:' "$workflow" \
  | grep -Ev '@[0-9a-f]{40}([[:space:]]|$)' || true)
if [ -n "$unpinned" ]; then
  wrn "publish actions not pinned by commit SHA (privileged job):"
  printf '%s\n' "$unpinned" | sed 's/^/       /'
else
  ok "publish actions pinned by commit SHA"
fi

# --- Step order --------------------------------------------------------
l_build=$(line_of "$workflow" 'podman build .*Containerfile')
l_lint=$(line_of "$workflow" 'bootc container lint')
l_sbom=$(line_of "$workflow" 'scripts/sbom\.sh')
l_login=$(line_of "$workflow" 'podman login ghcr\.io')
l_push=$(line_of "$workflow" 'podman push --digestfile')
l_sign=$(line_of "$workflow" 'cosign sign --yes')
l_attest=$(line_of "$workflow" 'cosign attest --yes')
l_prov=$(line_of "$workflow" 'attest-build-provenance')
l_verify=$(line_of "$workflow" 'cosign verify')
order "build before lint/smoke" "$l_build" "$l_lint"
order "lint/smoke before SBOM" "$l_lint" "$l_sbom"
order "SBOM before GHCR login" "$l_sbom" "$l_login"
order "login before push" "$l_login" "$l_push"
order "push before cosign sign" "$l_push" "$l_sign"
order "sign before SBOM attest" "$l_sign" "$l_attest"
order "attest before provenance" "$l_attest" "$l_prov"
order "provenance before verify" "$l_prov" "$l_verify"
# shellcheck disable=SC2016 # literal $IMAGE@$DIGEST in the workflow
has "$workflow" 'cosign sign --yes "\$IMAGE@\$DIGEST"' "signing binds to pushed digest, not a tag"

# --- Rechunk script stays publish-free --------------------------------
if grep -Eq 'podman[[:space:]]+push|podman[[:space:]]+login|skopeo[[:space:]]+copy|cosign[[:space:]]+(sign|attest)' "$rechunk"; then
  bad "rechunk script contains a push/login/sign command"
else
  ok "rechunk script contains no push/login/sign command"
fi
has "$rechunk" 'localhost/\*' "rechunk refs restricted to localhost/..."

# --- Integration state --------------------------------------------------
# First non-comment rechunk reference (comments may name the scripts).
l_rechunk=$(grep -nE 'rechunk-image\.sh|rechunk-publish-check\.sh' "$workflow" \
  | grep -vE '^[0-9]+:[[:space:]]*#' | head -n 1 | cut -d: -f1 || true)
state=NOT-WIRED
if [ -n "$l_rechunk" ]; then
  order "rechunk step after build" "$l_build" "$l_rechunk"
  order "rechunk step before SBOM (attestations bind to rechunked digest)" \
    "$l_rechunk" "$l_sbom"
  # Join backslash continuations so --apply on a continuation line
  # (the shape publish.yml already uses) is still detected.
  joined=$(awk '{ if (sub(/\\[[:space:]]*$/, "")) { printf "%s ", $0 } else { print } }' "$workflow")
  apply_lines=$(grep -E 'rechunk-image\.sh[^#]*--apply' <<<"$joined" || true)
  if [ -n "$apply_lines" ] && grep -qvE '^[[:space:]]*#' <<<"$apply_lines"; then
    state=WIRED-APPLY
    # The if: gate must be in the same step as the --apply command,
    # not a previous step's: extract the step block containing it.
    apply_step=$(awk '
      /^      - name:/ {
        if (keep) { printf "%s", block; exit }
        block = $0 ORS; next
      }
      { block = block $0 ORS }
      /rechunk-image\.sh/ && /--apply/ { keep = 1 }
      END { if (keep) printf "%s", block }' <<<"$joined")
    if grep -Eq '^[[:space:]]+if:' <<<"$apply_step"; then
      ok "rechunk --apply step is gated by an if: in the same step"
    else
      bad "rechunk --apply step has no if: gate in its own step"
    fi
  else
    state=WIRED-DRY-RUN
    ok "rechunk step is dry-run/audit only (published image unchanged)"
  fi
fi

echo
echo "integration state: $state"
echo "checks: $pass pass, $warn warn, $fail fail"
cat <<'PLAN'

Integration plan (not executed here; each step a separate change):
  1. Dry-run audit in publish.yml after build+lint, before SBOM:
     scripts/rechunk-image.sh --dry-run --source "$LOCAL_IMAGE"
     (wave 10: opt-in via rechunk_dry_run dispatch input, default off;
     changes nothing about the published digest.)
  2. Re-measure on the current main image (wave 9 numbers are the
     w5-size image): size/layers, rpm -qa diff, bootc lint, oxctl.
  3. Apply wiring: rechunk --apply --in-image into a local ref, then
     point LOCAL_IMAGE at the rechunked ref BEFORE SBOM so SBOM,
     cosign signature, and provenance bind to the rechunked digest.
     Keep dry-run/publish gating byte-identical; gate --apply so a
     plain dry run still SBOMs the plain build it claims to.
  4. bootc upgrade test from a non-rechunked deployment to the
     rechunked image + rollback, amd64 and arm64; record the first
     real update-delta number. Only then a v* tag.
PLAN

if [ "$fail" -gt 0 ]; then
  echo "NOT READY: fix FAIL items; do not wire rechunk into publish yet."
  exit 1
fi
if [ "$require_wired" -eq 1 ] && [ "$state" != "WIRED-APPLY" ]; then
  echo "--require-wired: state is $state, not WIRED-APPLY."
  exit 1
fi
echo "Publish gating/order intact; rechunk state $state (honest, unpublished)."
