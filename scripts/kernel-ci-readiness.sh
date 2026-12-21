#!/bin/bash
# Kernel prototype CI readiness audit (wave 10).
#
# Static, offline audit of .github/workflows/kernel.yml + kernel/pin.env
# before Chris manually dispatches the prototype. It answers "is the
# workflow safe and shaped as documented if dispatched?" -- it does NOT
# dispatch, download, build, sign, or prove the prototype passes. The
# shipped AlmaLinux kernel is untouched by all of this (no CONFIG_RUST;
# see docs/kernel.md).
#
# PASS = required safety/shape property holds (failure exits 1).
# WARN = known gap that does not block a manual prototype dispatch but
#        must be closed before any release claim (action SHA pinning,
#        tarball signature verification, unpinned apt packages, ...).
# --strict makes WARN fail too (use before a release-kernel claim).
#
# Usage: scripts/kernel-ci-readiness.sh [--strict]
#          [--workflow FILE] [--pin FILE] [--validator FILE]
set -euo pipefail
cd "$(dirname "$0")/.."

workflow=.github/workflows/kernel.yml
pin=kernel/pin.env
validator=scripts/kernel-dispatch-check.sh
strict=0

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "error: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --strict) strict=1; shift ;;
    --workflow) [ $# -ge 2 ] || die "--workflow needs a value"; workflow="$2"; shift 2 ;;
    --workflow=*) workflow="${1#--workflow=}"; shift ;;
    --pin) [ $# -ge 2 ] || die "--pin needs a value"; pin="$2"; shift 2 ;;
    --pin=*) pin="${1#--pin=}"; shift ;;
    --validator) [ $# -ge 2 ] || die "--validator needs a value"; validator="$2"; shift 2 ;;
    --validator=*) validator="${1#--validator=}"; shift ;;
    --dispatch|--run|--build|--sign|--publish)
      die "$1 refused: this audit never dispatches, builds, or signs; dispatch is Chris's manual call (docs/kernel.md)" ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

for f in "$workflow" "$pin" "$validator"; do
  [ -f "$f" ] || die "missing file: $f"
done

pass=0 warn=0 fail=0
ok()   { pass=$((pass + 1)); printf 'PASS %s\n' "$*"; }
wrn()  { warn=$((warn + 1)); printf 'WARN %s\n' "$*"; }
bad()  { fail=$((fail + 1)); printf 'FAIL %s\n' "$*"; }
# has <file> <extended-regex> <label>
has()  { if grep -Eq "$2" "$1"; then ok "$3"; else bad "$3 (pattern not found: $2)"; fi; }
# hasnt <file> <extended-regex> <label>
hasnt() { if grep -Eq "$2" "$1"; then bad "$3 (forbidden pattern found: $2)"; else ok "$3"; fi; }
count() { grep -Ec "$2" "$1" || true; }

echo "Kernel prototype CI readiness audit (static; no dispatch/build/sign)"
echo "  workflow:  $workflow"
echo "  pin:       $pin"
echo "  validator: $validator"
echo

# --- Permissions / secrets -------------------------------------------
has "$workflow" '^permissions:' "top-level permissions block present"
has "$workflow" '^[[:space:]]+contents: read$' "contents: read granted"
hasnt "$workflow" ':[[:space:]]*write([[:space:]]|$)|write-all|\{[^}]*:[[:space:]]*write' "no write permission anywhere (incl. write-all/flow style)"
hasnt "$workflow" 'id-token|packages:|attestations:' "no OIDC/packages/attestation permission"
hasnt "$workflow" 'secrets\.' "no secrets referenced"

# --- Trigger / gating shape ------------------------------------------
has "$workflow" 'workflow_dispatch:' "manual dispatch trigger present"
has "$workflow" "if: github.event_name == 'workflow_dispatch' && inputs\.prototype" \
  "prototype job gated on dispatch + prototype=true"
has "$workflow" '^[[:space:]]+needs: guard$' "prototype job needs the guard job"
has "$workflow" '^[[:space:]]+prototype:' "prototype input declared"
# The validator must run in the guard job AND be re-run by the
# prototype job itself (a raw reference count also matches paths:
# filters and the syntax smoke, so check each job block).
job_block() { # job_block <job-name> : print that job's YAML block
  awk -v job="  $1:" '
    $0 == job { in_job = 1; print; next }
    in_job && /^  [a-z][a-z-]*:$/ { exit }
    in_job { print }' "$workflow"
}
for job in guard prototype syntax; do
  block=$(job_block "$job")
  if grep -q 'kernel-dispatch-check\.sh' <<<"$block"; then
    ok "dispatch validator runs in $job job"
  else
    bad "dispatch validator missing from $job job"
  fi
done
# Inputs must reach run: blocks only via env:, never interpolated.
# Every inputs.* reference must be an if:/env:/continue-on-error
# line; one inside a run: | script body would be shell interpolation
# of untrusted dispatch input.
input_lines=$(grep -nE 'inputs\.' "$workflow" || true)
bad_input_lines=$(grep -vE '^[0-9]+:[[:space:]]+(if:|continue-on-error:|[A-Z_]+: \$\{\{ inputs\.)' <<<"$input_lines" || true)
if [ -n "$bad_input_lines" ]; then
  bad "inputs.* outside if:/env: lines: $bad_input_lines"
else
  ok "inputs.* only in if:/env: lines (no run-body interpolation)"
fi
has "$validator" 'full-build|full_build' "validator knows full_build"
if grep -Eq 'requires.*prototype|prototype.*required|--full-build.*--prototype' "$validator"; then
  ok "validator enforces full_build requires prototype"
else
  bad "validator does not visibly enforce full_build requires prototype"
fi

# --- Checkout / job hygiene ------------------------------------------
n_checkout=$(count "$workflow" 'uses: actions/checkout@')
n_persist=$(count "$workflow" 'persist-credentials: false')
if [ "$n_checkout" -gt 0 ] && [ "$n_checkout" -eq "$n_persist" ]; then
  ok "every checkout sets persist-credentials: false ($n_checkout)"
else
  bad "checkouts=$n_checkout persist-credentials:false=$n_persist (must match, >0)"
fi
n_timeout=$(count "$workflow" 'timeout-minutes:')
if [ "$n_timeout" -ge 3 ]; then
  ok "job timeouts set ($n_timeout timeout-minutes)"
else
  bad "timeout-minutes count = $n_timeout, want >= 3 (guard/syntax/prototype)"
fi
if grep -Eq "cancel-in-progress:.*github.event_name != 'workflow_dispatch'" "$workflow"; then
  ok "concurrency never cancels a manual dispatch run"
elif grep -Eq 'cancel-in-progress: true' "$workflow"; then
  wrn "concurrency cancel-in-progress: true can cancel a running manual prototype on re-dispatch"
else
  ok "concurrency does not cancel in-progress runs"
fi

# --- Pin / toolchain --------------------------------------------------
has "$pin" '^OXIDATION_KERNEL_SIGNING=disabled$' "pin signing=disabled (no key exists)"
has "$pin" '^OXIDATION_KERNEL_RUSTC_VERSION=[0-9]+\.[0-9]+\.[0-9]+$' "rustc pinned to exact version"
has "$pin" '^OXIDATION_KERNEL_BINDGEN_VERSION=[0-9]+\.[0-9]+\.[0-9]+$' "bindgen pinned to exact version"
has "$pin" '^OXIDATION_KERNEL_TARBALL_BASE=https://' "tarball base is https"
has "$workflow" 'cargo install --locked --version' "bindgen-cli installed --locked at pinned version"
has "$workflow" 'rustup toolchain install' "pinned rustc installed via rustup"
hasnt "$workflow" 'cosign|sbsign|pesign|mokutil' "no signing tooling in kernel workflow"

# --- Tarball integrity ------------------------------------------------
has "$workflow" 'set -o pipefail' "pipefail set so config audit | tee cannot mask audit failure"
has "$workflow" 'sha256sum -c' "tarball verified against sha256sums.asc checksums"
gpg_lines=$(grep -E 'gpg.*--verify|sqv|gpgv' "$workflow" | grep -vE '^[[:space:]]*#' || true)
if [ -n "$gpg_lines" ]; then
  ok "sha256sums.asc signature verified"
else
  wrn "sha256sums.asc itself is not GPG-signature-verified (checksum only; known gap, docs/kernel.md)"
fi

# --- Action pinning ---------------------------------------------------
unpinned=$(grep -E '^[[:space:]]+(- )?uses:' "$workflow" \
  | grep -Ev '@[0-9a-f]{40}([[:space:]]|$)' || true)
if [ -n "$unpinned" ]; then
  wrn "actions not pinned by commit SHA (tag/branch refs move):"
  printf '%s\n' "$unpinned" | sed 's/^/       /'
else
  ok "all actions pinned by commit SHA"
fi
if grep -Eq 'apt-get install -y [a-z]' "$workflow"; then
  wrn "apt build dependencies unpinned (runner image decides versions; LLVM version can drift)"
fi

# --- Artifacts --------------------------------------------------------
has "$workflow" 'retention-days: 14' "prototype artifacts retained 14 days (experiment output)"
has "$workflow" 'if-no-files-found: error' "missing artifacts fail loudly"
has "$workflow" 'unsigned manifest|disabled-unsigned' "artifact manifest records unsigned state"

echo
echo "readiness: $pass pass, $warn warn, $fail fail"
if [ "$fail" -gt 0 ]; then
  echo "NOT READY: fix FAIL items before dispatching the prototype."
  exit 1
fi
if [ "$warn" -gt 0 ]; then
  echo "READY-WITH-WARNINGS for a manual prototype dispatch (Chris's call;"
  echo "not dispatched by this audit). WARN items block any release/"
  echo "signed/Secure-Boot claim, not the prototype experiment."
  [ "$strict" -eq 1 ] && { echo "--strict: warnings treated as failures."; exit 1; }
  exit 0
fi
echo "READY for a manual prototype dispatch (Chris's call; not dispatched)."
