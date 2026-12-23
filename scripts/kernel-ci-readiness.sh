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
# WARN = gap that does not block a manual prototype dispatch, such as
#        action SHA pinning or concurrency regressions.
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
# Track YAML block context: an env-style line inside a run: | body is
# shell text, not an env mapping, and must not whitelist inputs.*.
bad_input_lines=$(python3 - "$workflow" <<'PYEOF'
import re, sys
lines = open(sys.argv[1]).read().splitlines()
stack = []  # (indent, key)
for n, line in enumerate(lines, 1):
    if not line.strip() or line.lstrip().startswith('#'):
        continue
    indent = len(line) - len(line.lstrip())
    # Pop blocks at >= indent (list items keep parent keys)
    while stack and stack[-1][0] >= indent and not line.lstrip().startswith('- '):
        stack.pop()
    m = re.match(r'\s*(?:-\s+)?([A-Za-z0-9_-]+):\s*(.*)$', line)
    in_run = any(k == 'run' for _, k in stack)
    if 'inputs.' in line:
        ok = (not in_run) and bool(re.match(
            r'\s+(if:|continue-on-error:|[A-Z_]+: \$\{\{ inputs\.)', line))
        if not ok:
            print(f"{n}:{line}")
    if m and (m.group(2) in ('|', '>', '|-', '>-', '') or m.group(1) in ('run', 'env')):
        stack.append((indent, m.group(1)))
PYEOF
)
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
has "$workflow" 'component add rust-src rustfmt' "prototype toolchain includes rustfmt (minimal profile omits it; module check needs it)"
has "$workflow" 'OXIDATION_REQUIRE_RUSTFMT' "syntax gate hard-fails without usable rustfmt"
hasnt "$workflow" 'cosign|sbsign|pesign|mokutil' "no signing tooling in kernel workflow"

has "$workflow" 'set -o pipefail' "pipefail set so config audit | tee cannot mask audit failure"

# --- Action pinning ---------------------------------------------------
unpinned=$(grep -E '^[[:space:]]+(- )?uses:' "$workflow" \
  | grep -Ev '@[0-9a-f]{40}([[:space:]]|$)' || true)
if [ -n "$unpinned" ]; then
  wrn "actions not pinned by commit SHA (tag/branch refs move):"
  printf '%s\n' "$unpinned" | sed 's/^/       /'
else
  ok "all actions pinned by commit SHA"
fi

# --- Artifacts --------------------------------------------------------
has "$workflow" 'retention-days: 14' "prototype artifacts retained 14 days (experiment output)"
has "$workflow" 'if-no-files-found: error' "missing artifacts fail loudly"
has "$workflow" 'unsigned manifest|disabled-unsigned' "artifact manifest records unsigned state"

# --- full_build gating (job/step scoped, comments stripped) -----------
# Full-line YAML comments are dropped first so a comment cannot satisfy an
# assertion; '#' inside strings or after content is left alone. Blocks are
# cut by indent, so a matching line elsewhere in the file does not count.
wf_code=$(mktemp)
trap 'rm -f "$wf_code"' EXIT
grep -Ev '^[[:space:]]*#' "$workflow" > "$wf_code"
# yaml_block <indent> <key> [suffix] < file : block until indent <= N
yaml_block() {
  awk -v head="$(printf '%*s%s:%s' "$1" '' "$2" "${3:-}")" -v n="$1" '
    $0 == head { on = 1; print; next }
    on && $0 != "" && match($0, /^ */) && RLENGTH <= n { exit }
    on { print }'
}
# step_block <name> < job-block : one step (list item at indent 6)
step_block() {
  awk -v head="      - name: $1" '
    $0 == head { on = 1; print; next }
    on && /^      - / { exit }
    on { print }'
}
# need/forbid <label> <block> <ERE>: an empty/renamed block fails closed.
need()   { if grep -Eq -- "$3" <<<"$2"; then ok "$1"; else bad "$1 (not found in scoped block: $3)"; fi; }
forbid() { if grep -Eq -- "$3" <<<"$2"; then bad "$1 (forbidden in scoped block: $3)"; else ok "$1"; fi; }
# Match consecutive executable lines in a run block. Checking the sequence
# keeps a command or failure branch elsewhere from satisfying the audit.
need_run() { # need_run <label> <step> < expected shell lines
  local body expected
  body=$(yaml_block 8 run ' |' <<<"$2" | sed -n 's/^          //p')
  expected=$(cat)
  if [[ $'\n'"$body"$'\n' == *$'\n'"$expected"$'\n'* ]]; then
    ok "$1"
  else
    bad "$1 (required shell sequence missing from scoped run block)"
  fi
}

for inp in prototype full_build; do
  blk=$(yaml_block 6 "$inp" < "$wf_code")
  need "dispatch input $inp is boolean" "$blk" '^        type: boolean$'
  need "dispatch input $inp defaults to false" "$blk" '^        default: false$'
  forbid "dispatch input $inp has no second default" "$(grep -E '^        default:' <<<"$blk" | sed 1d)" 'default:'
done
proto=$(yaml_block 2 prototype < "$wf_code")
need "prototype job gated on dispatch and either prototype or full_build" "$proto" \
  "^    if: github\.event_name == 'workflow_dispatch' && \(inputs\.prototype \|\| inputs\.full_build\)$"
for jobname in guard syntax prototype; do
  need "$jobname runner is ubuntu-24.04" "$(yaml_block 2 "$jobname" < "$wf_code")" \
    '^    runs-on: ubuntu-24\.04$'
done
pin_step=$(step_block 'Resolve and validate pin + inputs' <<<"$proto")
# shellcheck disable=SC2016 # match the literal shell variable
need "pin resolver publishes step outputs" "$pin_step" \
  '^          \} >> "\$GITHUB_OUTPUT"$'
need "pin resolver sources kernel/pin.env" "$pin_step" '^          \. kernel/pin\.env$'
need "pin resolver has id pin" "$pin_step" '^        id: pin$'
signer_key=OXIDATION_KERNEL_SHA256SUMS_SIGNER_FPR
signer_pin=$(sed -n "s/^$signer_key=//p" "$pin")
approved_signer=$(sed -n "s/^$signer_key=//p" kernel/pin.env)
# The repository pin is the trust source even when auditing a fixture.
if [[ $signer_pin =~ ^[0-9A-F]{40}$ ]] && [ "$signer_pin" = "$approved_signer" ]; then
  ok "checksum signer fingerprint is valid and matches kernel/pin.env"
else
  bad "checksum signer fingerprint is malformed or differs from kernel/pin.env"
fi
fetch_step=$(step_block 'Fetch upstream kernel tarball and verify signed checksums' <<<"$proto")
# shellcheck disable=SC2016 # match the literal shell variable
need "pin step exports the kernel.org checksum signer fingerprint" "$pin_step" \
  '^            echo "checksum_signer=\$OXIDATION_KERNEL_SHA256SUMS_SIGNER_FPR"$'
need "fetch step receives the checksum signer pin output" "$fetch_step" \
  '^          CHECKSUM_SIGNER: \$\{\{ steps\.pin\.outputs\.checksum_signer \}\}$'
forbid "signed checksum verification runs on every prototype" "$fetch_step" '^        if:'
need_run "isolated WKD lookup and pinned VALIDSIG check precede decrypt, SHA256, and extraction" "$fetch_step" <<'SHELL'
set -euo pipefail
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'rm -rf -- "$GNUPGHOME"' EXIT
chmod 700 "$GNUPGHOME"
curl -fsSL "$TARBALL_BASE/sha256sums.asc" -o "$GNUPGHOME/sha256sums.asc"
gpg --batch --auto-key-locate clear,wkd --locate-keys autosigner@kernel.org
if ! gpg --batch --status-fd 1 --verify "$GNUPGHOME/sha256sums.asc" \
  | awk -v expected="$CHECKSUM_SIGNER" '
      $1 == "[GNUPG:]" && $2 == "VALIDSIG" { count++; fingerprint = $3 }
      END { exit !(count == 1 && fingerprint == expected) }
    '; then
  echo "::error::Kernel checksum signature failed verification against the pinned autosigner"
  exit 1
fi
gpg --batch --output "$GNUPGHOME/sha256sums" --decrypt "$GNUPGHOME/sha256sums.asc"
curl -fsSLO "$TARBALL_BASE/linux-$KERNEL_VERSION.tar.xz"
awk -v tarball="linux-$KERNEL_VERSION.tar.xz" '$2 == tarball' "$GNUPGHOME/sha256sums" | sha256sum -c -
tar -xf "linux-$KERNEL_VERSION.tar.xz"
SHELL
llvm_step=$(step_block 'Install LLVM/Clang and kernel build dependencies' <<<"$proto")
has "$pin" '^OXIDATION_KERNEL_LLVM_VERSION=18$' "LLVM pin selects Ubuntu 24.04 LLVM 18"
# shellcheck disable=SC2016 # match the literal shell variable
need "pin step exports the LLVM major from kernel/pin.env" "$pin_step" \
  '^            echo "llvm=\$OXIDATION_KERNEL_LLVM_VERSION"$'
need "LLVM install receives the pin output" "$llvm_step" \
  '^          LLVM_VERSION: \$\{\{ steps\.pin\.outputs\.llvm \}\}$'
need_run "apt installs versioned LLVM packages from the pin" "$llvm_step" <<'SHELL'
set -euo pipefail
sudo apt-get update
sudo apt-get install -y "clang-$LLVM_VERSION" "llvm-$LLVM_VERSION" \
  "lld-$LLVM_VERSION" "libclang-$LLVM_VERSION-dev" \
SHELL
llvm_packages=$(awk '
  /^[[:space:]]*sudo apt-get install / { installing = 1 }
  installing { print; if ($NF != "\\") installing = 0 }
' <<<"$llvm_step")
forbid "prototype dependency install has no unversioned LLVM packages" "$llvm_packages" \
  "(^|[[:space:]])[\"']?(clang|llvm|lld|libclang-dev)[\"']?([[:space:]]|$)"
need_run "LLVM version assertions fail closed for clang and ld.lld and publish the pinned PATH" "$llvm_step" <<'SHELL'
llvm_bin="/usr/lib/llvm-$LLVM_VERSION/bin"
export PATH="$llvm_bin:$PATH"
clang_major=$(clang --version | sed -n '1s/.*clang version \([0-9][0-9]*\)\..*/\1/p')
lld_major=$(ld.lld --version | sed -n '1s/.*LLD \([0-9][0-9]*\)\..*/\1/p')
if [ "$clang_major" != "$LLVM_VERSION" ] || [ "$lld_major" != "$LLVM_VERSION" ]; then
  echo "::error::Expected LLVM $LLVM_VERSION, found clang ${clang_major:-unknown} and ld.lld ${lld_major:-unknown}"
  exit 1
fi
echo "$llvm_bin" >> "$GITHUB_PATH"
SHELL

disk_step=$(step_block 'Check workspace space for full kernel build' <<<"$proto")
full_step=$(step_block 'Full kernel build (only when requested)' <<<"$proto")
need "disk check gated exactly on inputs.full_build" "$disk_step" '^        if: inputs\.full_build$'
need_run "workspace disk check prints free space and fails below 24 GiB" "$disk_step" <<'SHELL'
set -euo pipefail
df -h -- "$GITHUB_WORKSPACE"
available=$(df -B1 --output=avail -- "$GITHUB_WORKSPACE" | awk 'NR == 2 { print $1 }')
minimum=$((24 * 1024 * 1024 * 1024))
if ! [[ $available =~ ^[0-9]+$ ]] || (( available < minimum )); then
  echo "::error::Full kernel build needs 24 GiB free on the workspace filesystem (${available:-unknown} bytes available)"
  exit 1
fi
SHELL
if [ -n "$disk_step" ] && [ -n "$full_step" ] &&
    [[ $proto == *"$disk_step"*"$full_step"* ]]; then
  ok "workspace disk check precedes the full kernel build"
else
  bad "workspace disk check must precede the full kernel build"
fi
need "full-kernel-build step gated exactly on inputs.full_build" \
  "$full_step" \
  '^        if: inputs\.full_build$'
need "full-kernel-build step runs the real make (not modules_prepare)" \
  "$full_step" 'LLVM=1 -j'
mp=$(step_block 'modules_prepare (prototype without full build)' <<<"$proto")
need "modules_prepare gated on not full_build" "$mp" '^        if: \$\{\{ !inputs\.full_build \}\}$'
need "modules_prepare step runs modules_prepare" "$mp" 'modules_prepare$'
mod=$(step_block 'Build oxidation-hello out-of-tree module' <<<"$proto")
need "module step continue-on-error only when not full_build" "$mod" \
  '^        continue-on-error: \$\{\{ !inputs\.full_build \}\}$'
forbid "module step is never skipped by an if:" "$mod" '^        if:'
n_coe=$(grep -Ec 'continue-on-error:' "$wf_code" || true)
if [ "$n_coe" -eq 1 ]; then
  ok "exactly one continue-on-error in the workflow (the module step)"
else
  bad "continue-on-error appears $n_coe times (want exactly 1, on the module step)"
fi
forbid "no unconditional continue-on-error" "$(cat "$wf_code")" "continue-on-error:[[:space:]]*['\"]?(true|yes|on)"
timeout_min=$(sed -n 's/^    timeout-minutes: \([0-9][0-9]*\)$/\1/p' <<<"$proto")
if [ -z "$timeout_min" ]; then
  bad "prototype job has no timeout-minutes"
elif [ "$timeout_min" -ge 60 ] && [ "$timeout_min" -le 360 ]; then
  ok "prototype timeout ${timeout_min}m is sane for a full kernel build (60..360)"
else
  bad "prototype timeout ${timeout_min}m outside 60..360 (full build needs room; hosted runners cap at 360)"
fi
for jobname in guard prototype; do
  case "$jobname" in
    guard) validator_step='Validate dispatch inputs against kernel/pin.env (dry-run)' ;;
    prototype) validator_step='Re-validate dispatch inputs (same validator as guard)' ;;
  esac
  jb=$(yaml_block 2 "$jobname" < "$wf_code")
  validation=$(step_block "$validator_step" <<<"$jb" | yaml_block 8 run ' |')
  # shellcheck disable=SC2016 # literal input variables in regex
  need "$jobname job appends --prototype when either input is true" "$validation" \
    '^          \[\[ "\$INPUT_PROTOTYPE" = "true" \|\| "\$INPUT_FULL_BUILD" = "true" \]\] && args\+=\(--prototype\)$'
  # shellcheck disable=SC2016 # literal $INPUT_FULL_BUILD/${args[@]} in regex
  need "$jobname job appends --full-build when INPUT_FULL_BUILD is true" "$validation" \
    '^          \[ "\$INPUT_FULL_BUILD" = "true" \] && args\+=\(--full-build\)$'
  # shellcheck disable=SC2016 # literal $INPUT_FULL_BUILD/${args[@]} in regex
  need "$jobname job passes the assembled arguments to the validator" "$validation" \
    '^          scripts/kernel-dispatch-check\.sh "\$\{args\[@\]\}"$'
done
need "collect step runs via always()" \
  "$(step_block 'Collect artifacts (unsigned manifest)' <<<"$proto")" '^        if: always\(\)$'
need "collect step calls kernel-artifacts.sh manifest" \
  "$(step_block 'Collect artifacts (unsigned manifest)' <<<"$proto")" 'scripts/kernel-artifacts\.sh manifest'
need "upload step runs via always()" \
  "$(step_block 'Upload kernel prototype artifacts' <<<"$proto")" '^        if: always\(\)$'
sm=$(step_block 'Summary (honest outcome)' <<<"$proto")
need "summary step runs via always()" "$sm" '^        if: always\(\)$'
need "summary states signing disabled" "$sm" 'Signing: disabled'
need "summary states Secure Boot not enrolled" "$sm" 'Secure Boot: not enrolled'
need "summary states module load not tested" "$sm" 'module load: not tested'
need "summary states unsigned manifest" "$sm" 'unsigned manifest'
need "summary reports module step outcome" "$sm" 'steps\.module\.outcome'
need "summary reports whether full build was requested" "$sm" 'INPUT_FULL_BUILD'
forbid "summary makes no signed/enforced claim" "$sm" '[Ss]igned (kernel|artifact|image|module)|signature verified|Secure Boot: (enabled|enforced|verified)'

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
