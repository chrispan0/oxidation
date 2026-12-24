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
# - Job split: write scopes and every registry/signing command live
#   only in the `publish` job, which has a job-level publish=='true'
#   if: and re-asserts the gate; `dry-run` runs on publish=='false';
#   the build phase is byte-identical in both. Unpinned actions FAIL.
# - Publish job order: gate -> Docker Hub mirror config validation ->
#   build -> bootc lint/smoke -> SBOM -> GHCR + Docker Hub login ->
#   stage once and mirror by digest -> lock to any public version ->
#   sign, SBOM attest and create provenance (fresh only) -> verify in
#   both registries -> promote by verified digest. Staging uses the
#   SBOM'd image ID; GHCR provenance subject-name equals env.IMAGE and
#   the Docker Hub subject is the validated mirror image; logins and
#   pushes use the Docker-format auth file provenance can read.
# - Docker Hub mirror config comes only from the ghcr-release
#   environment (DOCKERHUB_NAMESPACE variable, DOCKERHUB_USERNAME /
#   DOCKERHUB_TOKEN secrets), is validated fail-closed before the
#   build, and no Docker Hub namespace is hardcoded in the workflow,
#   so a publish can never silently go out GHCR-only or to a guessed
#   account.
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
# shellcheck disable=SC2016 # literal $dry_input in the gate source
has "$gate" '"\$dry_input" = "false"' "gate publishes on dispatch only for exact dry_run=false"
has "$gate" 'forced dry: not chrispan0/oxidation' "forks forced dry (gate)"
has "$gate" 'forced dry: pull request event' "PRs forced dry (gate)"
has "$gate" 'merge-base --is-ancestor' "gate refuses a publish commit that is not on main"
has "$workflow" 'tags: \["v\*"\]' "tag publish trigger is v* only"

# --- Job split: only the publish job may hold write scopes -------------
# Comment-only lines never count (comments may name commands).
nc() { grep -vE '^[[:space:]]*#' || true; }
# One job's lines under jobs: (two-space job keys, as publish.yml is written).
job_block() {
  awk -v job="  $1:" '
    /^jobs:/ { injobs = 1; next }
    injobs && /^[^[:space:]#]/ { injobs = 0 }
    injobs && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { f = ($0 == job) }
    injobs && f' "$workflow"
}
# count <regex> <text>
count() { grep -cE "$1" <<<"$2" || true; }
all_nc=$(nc <"$workflow")
pub=$(job_block publish | nc)
dry=$(job_block dry-run | nc)

if [ -n "$pub" ]; then ok "publish job present"; else bad "publish job missing"; fi
if grep -Eq "^    if: needs\.gate\.outputs\.publish == 'true'$" <<<"$pub"; then
  ok "publish job runs only when gate resolved publish=true"
else
  bad "publish job lacks job-level if: needs.gate.outputs.publish == 'true'"
fi
if grep -Eq "^    if: needs\.gate\.outputs\.publish == 'false'$" <<<"$dry"; then
  ok "dry-run job runs only when gate resolved publish=false"
else
  bad "dry-run job lacks job-level if: needs.gate.outputs.publish == 'false'"
fi
# Human gate: the publish job (only) sits behind the ghcr-release
# GitHub Environment, so required reviewers configured in repo
# Settings can hold a tag publish for approval. A dry run never
# starts the publish job, so it never creates the environment.
env_all=$(count '^[[:space:]]+environment:' "$all_nc")
if grep -Eq '^    environment: ghcr-release$' <<<"$pub" && [ "$env_all" -eq 1 ]; then
  ok "publish job behind ghcr-release environment (only job with one)"
else
  bad "ghcr-release environment missing from publish job or present elsewhere ($env_all)"
fi
# Only publish jobs queue. The default single pending slot replaces a
# waiting publish when a third arrives, even with cancellation off.
if [ "$(count '^[[:space:]]*concurrency:' "$all_nc")" -eq 1 ] \
   && grep -Fxq '    concurrency:' <<<"$pub" \
   && grep -Fxq '      group: publish-release' <<<"$pub" \
   && grep -Fxq '      cancel-in-progress: false' <<<"$pub" \
   && grep -Fxq '      queue: max' <<<"$pub"; then
  ok "publish jobs share the max queue; dry runs do not participate"
else
  bad "expected a single non-cancelling max queue on publish only"
fi
# OS identity smoke asserts ID, not just prints os-release (both jobs).
id_asserts=$(count "grep -qx 'ID=\"oxidation\"' /usr/lib/os-release" "$all_nc")
if [ "$id_asserts" -eq 2 ]; then
  ok "os-release ID asserted in dry-run and publish smoke"
else
  bad "os-release ID assert count is $id_asserts, want 2"
fi
# Defense in depth: the publish job re-runs the gate and fails unless it
# again says publish=true, so a broken job-level if: still cannot publish.
if grep -q 'scripts/publish-gate-check\.sh' <<<"$pub" \
   && grep -qF "if ! grep -qx 'publish=true'" <<<"$pub"; then
  ok "publish job re-asserts the gate (fails unless publish=true)"
else
  bad "publish job does not re-assert the gate"
fi
write_re=':[[:space:]]*write([[:space:]]|$)|write-all'
w_all=$(count "$write_re" "$all_nc")
w_pub=$(count "$write_re" "$pub")
if [ "$w_all" -eq 3 ] && [ "$w_all" -eq "$w_pub" ]; then
  ok "only the three required write scopes appear, in publish only"
else
  bad "expected exactly three publish-only write scopes ($w_all in file, $w_pub in publish)"
fi
for scope in packages id-token attestations; do
  if grep -Eq "^      $scope: write([[:space:]]|$)" <<<"$pub"; then
    ok "publish job grants $scope: write"
  else
    bad "publish job lacks $scope: write"
  fi
done
# Every registry/signing command lives in the publish job only.
reg_re='scripts/publish-registry\.sh|gh attestation verify|podman[[:space:]]+(login|push)|docker[[:space:]]+(login|push)|login-action|skopeo[[:space:]]+copy|cosign[[:space:]]+(sign|attest|verify)|attest-build-provenance|crane[[:space:]]|oras[[:space:]]+push'
r_all=$(count "$reg_re" "$all_nc")
r_pub=$(count "$reg_re" "$pub")
if [ "$r_pub" -gt 0 ] && [ "$r_all" -eq "$r_pub" ]; then
  ok "registry/signing commands only in the publish job ($r_pub)"
else
  bad "registry/signing commands outside the publish job ($r_all in file, $r_pub in publish)"
fi
# The dry run proves the publish build only if both build the same way.
phase() { awk '/# BEGIN build phase/ {f=1} f; /# END build phase/ {f=0}' <<<"$(job_block "$1")"; }
ph_dry=$(phase dry-run)
ph_pub=$(phase publish)
if [ -n "$ph_pub" ] && [ "$ph_dry" = "$ph_pub" ] \
   && grep -q 'podman build' <<<"$ph_pub" && grep -q 'scripts/sbom\.sh' <<<"$ph_pub"; then
  ok "build phase byte-identical in dry-run and publish jobs"
else
  bad "build phase differs between dry-run and publish jobs (or markers missing)"
fi

# --- Publish binding: same image, same digest, same identity ------------
# Join backslash continuations so multi-line commands match as one.
join() { awk '{ if (sub(/\\[[:space:]]*$/, "")) { printf "%s ", $0 } else { print } }'; }
pub_j=$(join <<<"$pub")
# shellcheck disable=SC2016 # literal $IMAGE/$DIGEST/$HOME in the workflow
{
has "$workflow" 'cosign sign --yes "\$IMAGE@\$DIGEST"' "GHCR signing binds to pushed digest, not a tag"
has "$workflow" 'cosign sign --yes "\$DOCKERHUB_IMAGE@\$DIGEST"' "Docker Hub signing binds to the same pushed digest, not a tag"
if grep -Eq 'cosign attest .*\$IMAGE@\$DIGEST' <<<"$pub_j" \
   && grep -Eq 'cosign attest .*\$DOCKERHUB_IMAGE@\$DIGEST' <<<"$pub_j"; then
  ok "SBOM attestation binds to pushed digest in both registries"
else
  bad "SBOM attestation not bound to the pushed digest in both registries"
fi
# Verify loops over both registries with the same identity.
if grep -qF 'for image in "$IMAGE" "$DOCKERHUB_IMAGE"; do' <<<"$pub" \
   && grep -Eq 'cosign verify .*\$image@\$DIGEST' <<<"$pub_j" \
   && grep -Eq 'cosign verify-attestation .*\$image@\$DIGEST' <<<"$pub_j"; then
  ok "verify checks signature and SBOM attestation in both registries"
else
  bad "verify does not cover both registries by digest"
fi
n_dig=$(count '^[[:space:]]+DIGEST:' "$pub")
n_dig_ok=$(count '^[[:space:]]+DIGEST: \$\{\{ steps\.push\.outputs\.digest \}\}$' "$pub")
if [ "$n_dig" -ge 4 ] && [ "$n_dig" -eq "$n_dig_ok" ]; then
  ok "sign/attest/verify/promote all take DIGEST from the push step ($n_dig)"
else
  bad "DIGEST not uniformly from steps.push.outputs.digest ($n_dig_ok of $n_dig)"
fi
img=$(grep -E '^  IMAGE: ' "$workflow" | awk '{print $2}' || true)
n_subj=$(count '^[[:space:]]+subject-name:' "$pub")
n_subj_digest=$(count 'subject-digest: \$\{\{ steps\.push\.outputs\.digest \}\}' "$pub")
if [ -n "$img" ] && [ "$n_subj" -eq 2 ] \
   && grep -Eq "^[[:space:]]+subject-name: $img$" <<<"$pub" \
   && grep -qF 'subject-name: ${{ steps.mirror-config.outputs.dockerhub_image }}' <<<"$pub"; then
  ok "provenance subjects are env.IMAGE ($img) and the Docker Hub mirror image"
else
  bad "provenance subjects are not GHCR env.IMAGE + Docker Hub mirror image ($n_subj subjects)"
fi
if [ "$n_subj_digest" -eq 2 ]; then
  ok "both provenance subject-digests are the pushed digest"
else
  bad "provenance subject-digest count is $n_subj_digest, want 2 (GHCR + Docker Hub)"
fi
# One local retag is allowed: the rechunk apply step points
# LOCAL_IMAGE at the rechunked localhost ref before SBOM. Any other
# inline tag, and any inline push, still fails.
n_tag=$(count 'podman tag ' "$pub")
n_local_retag=$(count 'podman tag localhost/oxidation:rechunked "\$LOCAL_IMAGE"' "$pub")
if [ "$(count 'podman push ' "$pub")" -eq 0 ] \
   && [ "$n_tag" -eq "$n_local_retag" ] && [ "$n_tag" -le 1 ] \
   && grep -Fq 'STAGE_TAG: stage-${{ github.run_id }}-${{ github.run_attempt }}' <<<"$pub" \
   && grep -q 'IMAGE_ID: \${{ steps\.sbom\.outputs\.image_id }}' <<<"$pub" \
   && grep -qF 'OX_IMAGE_ID="$IMAGE_ID"' <<<"$pub"; then
  ok "the only push is the tested script's, of the SBOM'd image ID"
else
  bad "inline podman tag (other than the local rechunk retag)/push in publish job, or prepare not fed the SBOM image ID"
fi
# @sigstore/oci (provenance push-to-registry) reads only this file.
auth='--authfile "\$HOME/\.docker/config\.json"'
n_reg=$(count 'scripts/publish-registry\.sh (prepare|promote)' "$pub_j")
n_reg_ok=$(count 'OX_AUTHFILE="\$HOME/\.docker/config\.json" .*scripts/publish-registry\.sh (prepare|promote)' "$pub_j")
if grep -Eq "podman login ghcr\.io $auth" <<<"$pub_j" \
   && grep -Eq "podman login docker\.io $auth" <<<"$pub_j" \
   && grep -q 'scripts/publish-registry\.sh auth-alias' <<<"$pub" \
   && [ "$n_reg" -eq 2 ] && [ "$n_reg" -eq "$n_reg_ok" ]; then
  ok "GHCR + Docker Hub login/push use the Docker-format auth file"
else
  bad "GHCR/Docker Hub login/push not on \$HOME/.docker/config.json (provenance push would lack credentials)"
fi
# Mirror is a digest copy of GHCR, checked by the tested script.
if grep -q 'skopeo copy --all --preserve-digests' scripts/publish-registry.sh \
   && grep -q 'Docker Hub \$stage is \$got, GHCR is \$digest' scripts/publish-registry.sh; then
  ok "Docker Hub stage is a digest-preserving copy checked against GHCR"
else
  bad "publish-registry.sh no longer copies/checks the mirror digest"
fi
# Locked runs (version already public) sign and attest nothing new.
n_fresh=$(count "^        if: steps\.push\.outputs\.mode == 'fresh'$" "$pub")
if [ "$n_fresh" -eq 4 ] && awk -v guard="        if: steps.push.outputs.mode == 'fresh'" '
    /^      - / { fresh = 0 }
    $0 == guard { fresh = 1 }
    /cosign (sign|attest) --yes|uses: actions\/attest-build-provenance@/ && !fresh { exit 1 }
  ' <<<"$pub"; then
  ok "sign, SBOM attest and both provenance steps run only in fresh mode"
else
  bad "fresh-mode guards missing or misplaced on sign/attest/provenance"
fi
if grep -Fxq "        if: steps.verify.outcome == 'success'" <<<"$(grep -A1 -Fx '        id: promote' <<<"$pub")"; then
  ok "promotion requires successful verification, never skipped verification"
else
  bad "promotion does not explicitly require successful verification"
fi
if grep -Eq 'gh attestation verify "oci://\$image@\$DIGEST" --bundle-from-oci .*--cert-identity "\$identity" .*--source-ref "\$REF" --source-digest "\$COMMIT"' <<<"$pub_j"; then
  ok "verify checks provenance in both registries, pinned to identity, ref and commit"
else
  bad "verify does not check provenance attestations per registry"
fi
}
# Tag-pinned actions run in this privileged job (id-token/packages/
# attestations write); an unpinned one fails closed.
unpinned=$(grep -E '^[[:space:]]+(- )?uses:' "$workflow" \
  | grep -Ev '@[0-9a-f]{40}([[:space:]]|$)' || true)
if [ -n "$unpinned" ]; then
  bad "publish actions not pinned by commit SHA:"
  printf '%s\n' "$unpinned" | sed 's/^/       /'
else
  ok "publish actions pinned by commit SHA"
fi

# --- Docker Hub mirror config: environment-only, fail-closed ---------
# Namespace is a ghcr-release environment variable, username/token are
# environment secrets; all three are read only in the publish job, the
# validation step fails before building when any is missing, and no
# namespace is hardcoded (a guessed account must never receive a push).
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
for needle in 'DOCKERHUB_NAMESPACE: ${{ vars.DOCKERHUB_NAMESPACE }}' \
              'DOCKERHUB_USERNAME: ${{ secrets.DOCKERHUB_USERNAME }}' \
              'DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}'; do
  esc=$(printf '%s' "$needle" | sed 's/[.[$^]/\\&/g')
  n_all=$(count "$esc" "$all_nc")
  n_pub=$(count "$esc" "$pub")
  if [ "$n_pub" -ge 1 ] && [ "$n_all" -eq "$n_pub" ]; then
    ok "mirror config $needle read only in the publish job ($n_pub)"
  else
    bad "mirror config $needle missing or outside publish job ($n_all in file, $n_pub in publish)"
  fi
done
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
if grep -qF 'Docker Hub mirror not configured; missing:' <<<"$pub" \
   && grep -qF 'Refusing to publish GHCR-only' <<<"$pub" \
   && grep -qF 'id: mirror-config' <<<"$pub" \
   && grep -qF 'dockerhub_image=$image' <<<"$pub"; then
  ok "mirror config validation fails closed before a GHCR-only publish"
else
  bad "mirror config validation missing or not fail-closed"
fi
if grep -Eq 'docker\.io/[a-z0-9][a-z0-9_-]*/oxidation' <<<"$all_nc"; then
  bad "a Docker Hub namespace is hardcoded in the workflow"
else
  ok "no Docker Hub namespace hardcoded in the workflow"
fi
n_mirror_img=$(count 'DOCKERHUB_IMAGE: \$\{\{ steps\.mirror-config\.outputs\.dockerhub_image \}\}' "$pub")
if [ "$n_mirror_img" -ge 5 ]; then
  ok "push/sign/attest/verify/promote/summary use the validated mirror image ($n_mirror_img)"
else
  bad "validated mirror image used in only $n_mirror_img steps, want >= 5"
fi

# --- Step order (publish job, comment lines excluded) -------------------
line_of() { grep -nE "$1" <<<"$pub" | head -n 1 | cut -d: -f1 || true; }
l_gate=$(line_of 'scripts/publish-gate-check\.sh')
l_mirror_cfg=$(line_of 'name: Validate Docker Hub mirror configuration')
l_build=$(line_of 'podman build .*Containerfile')
l_lint=$(line_of 'bootc container lint')
l_sbom=$(line_of 'scripts/sbom\.sh')
l_login=$(line_of 'podman login ghcr\.io')
l_login_dh=$(line_of 'podman login docker\.io')
l_push=$(line_of 'scripts/publish-registry\.sh prepare')
l_sign=$(line_of 'cosign sign --yes')
l_attest=$(line_of 'cosign attest --yes')
l_prov=$(line_of 'attest-build-provenance')
l_verify=$(line_of 'cosign verify')
l_promote=$(line_of 'name: Promote release tags')
order "gate re-assert before mirror config validation" "$l_gate" "$l_mirror_cfg"
order "mirror config validation before build" "$l_mirror_cfg" "$l_build"
order "build before lint/smoke" "$l_build" "$l_lint"
order "lint/smoke before SBOM" "$l_lint" "$l_sbom"
order "SBOM before GHCR login" "$l_sbom" "$l_login"
order "GHCR login before Docker Hub login" "$l_login" "$l_login_dh"
order "Docker Hub login before push" "$l_login_dh" "$l_push"
order "push before cosign sign" "$l_push" "$l_sign"
order "sign before SBOM attest" "$l_sign" "$l_attest"
order "attest before provenance" "$l_attest" "$l_prov"
order "provenance before verify" "$l_prov" "$l_verify"
order "verify before mutable tags move" "$l_verify" "$l_promote"
l_promote_cmd=$(line_of 'scripts/publish-registry\.sh promote')
order "promote step runs the tested promote" "$l_promote" "$l_promote_cmd"

# --- Rechunk script stays publish-free --------------------------------
if grep -Eq 'podman[[:space:]]+push|podman[[:space:]]+login|skopeo[[:space:]]+copy|cosign[[:space:]]+(sign|attest)' "$rechunk"; then
  bad "rechunk script contains a push/login/sign command"
else
  ok "rechunk script contains no push/login/sign command"
fi
has "$rechunk" 'localhost/\*' "rechunk refs restricted to localhost/..."

# --- Integration state --------------------------------------------------
# First rechunk reference in the publish job (the build phase is
# identical in dry-run, enforced above).
# Every actual rechunk-image.sh invocation (checker calls excluded)
# must sit after build and before SBOM.
rechunk_lines=$(grep -nE 'rechunk-image\.sh' <<<"$pub" | cut -d: -f1 || true)
l_rechunk=$(printf '%s\n' "$rechunk_lines" | head -n 1)
state=NOT-WIRED
if [ -n "$l_rechunk" ]; then
  for _rl in $rechunk_lines; do
    order "rechunk step after build" "$l_build" "$_rl"
    order "rechunk step before SBOM (attestations bind to rechunked digest)" \
      "$_rl" "$l_sbom"
  done
  # Join backslash continuations so --apply on a continuation line
  # (the shape publish.yml already uses) is still detected.
  joined=$(join <<<"$pub")
  # Effective mode: last of --apply/--dry-run on the invocation wins.
  apply_lines=$(grep -E 'rechunk-image\.sh' <<<"$joined" | grep -vE '^[[:space:]]*#' | while IFS= read -r _l; do
    _mode=dry
    for _tok in $_l; do case "$_tok" in --apply) _mode=apply ;; --dry-run) _mode=dry ;; esac; done
    [ "$_mode" = apply ] && printf '%s\n' "$_l"
  done || true)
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
      /rechunk-image\.sh/ && /--apply/ && !/--apply.*--dry-run/ { keep = 1 }
      END { if (keep) printf "%s", block }' <<<"$joined")
    if grep -Eq "^[[:space:]]+if:.*needs\.gate\.outputs\.publish == 'true'" <<<"$apply_step" &&
       ! grep -Eq "publish == 'false'" <<<"$apply_step"; then
      ok "rechunk --apply step is gated to publish=true in the same step"
    else
      bad "rechunk --apply step is not gated to publish=true in its own step (a publish=='false' condition can never run in the publish job)"
    fi
  else
    state=WIRED-DRY-RUN
  fi
  # Audit steps share the build phase, so require the resolved dry-run
  # mode as well as the manual opt-in on the step that runs the audit.
  # Checked in every state: WIRED-APPLY must not let the audit step
  # become runnable on a manual publish.
  if grep -Eq '^[[:space:]]+scripts/rechunk-image\.sh --dry-run' <<<"$pub"; then
    if awk -v guard="        if: needs.gate.outputs.publish == 'false' && github.event_name == 'workflow_dispatch' && inputs.rechunk_dry_run" '
      /^      - / { gated = 0 }
      $0 == guard { gated = 1 }
      /^          scripts\/rechunk-image\.sh --dry-run/ { found = 1; if (!gated) exit 1 }
      END { if (!found) exit 1 }
    ' <<<"$pub"; then
      ok "rechunk audit requires dry-run mode and manual opt-in"
    else
      bad "rechunk audit lacks the dry-run mode and manual opt-in guard"
    fi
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
  3. Apply wiring: WIRED opt-in (rechunk_apply dispatch input,
     default off, publish=true gate; tag pushes stay plain).
     Rechunk --apply --in-image into a local ref, retag LOCAL_IMAGE
     BEFORE SBOM so SBOM, cosign signature, and provenance bind to
     the rechunked digest; a plain dry run still SBOMs the plain
     build it claims to.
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
