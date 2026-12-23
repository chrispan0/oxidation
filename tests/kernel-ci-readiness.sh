#!/bin/bash
# Tests for scripts/kernel-ci-readiness.sh: the real workflow must be
# READY with zero warnings,
# and mutated fixtures that break a safety property must FAIL.
# Static only: no dispatch, download, build, or signing.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# 1. Real repo: READY with zero warnings or failures.
out="$(scripts/kernel-ci-readiness.sh)" || fail "real workflow audit failed: $out"
grep -q '^READY for a manual prototype dispatch' <<<"$out" || fail "real workflow not READY: $out"
grep -Eq '^readiness: [0-9]+ pass, 0 warn, 0 fail$' <<<"$out" || fail "real workflow not clean: $out"
grep -q '^PASS all actions pinned by commit SHA$' <<<"$out" || fail "actions not SHA-pinned"
# Regression oracle for the approved signer. A reviewed signer rotation must
# update this expectation as well as the runtime pin.
grep -qx 'OXIDATION_KERNEL_SHA256SUMS_SIGNER_FPR=B8868C80BA62A1FFFAF5FDA9632D3A06589DA6B1' \
  kernel/pin.env || fail "real pin does not contain the approved checksum signer"
echo "ok   real workflow READY with zero warnings or failures"

# A push must not share a concurrency group with a manual run: the incoming
# run decides cancel-in-progress, so it would cancel the manual prototype.
grep -Eq "^  group: .*github\.event_name == 'workflow_dispatch' && 'manual' \|\| 'auto'" \
  .github/workflows/kernel.yml || fail "manual and automatic runs share a concurrency group"
echo "ok   manual runs have their own concurrency group"

# 2. Strict readiness also passes.
scripts/kernel-ci-readiness.sh --strict >"$tmp/out" 2>&1 || fail "--strict failed: $(cat "$tmp/out")"
echo "ok   --strict passes"

# 3. Dispatch/build/sign flags are refused outright.
for flag in --dispatch --build --sign --publish; do
  if scripts/kernel-ci-readiness.sh "$flag" >"$tmp/out" 2>&1; then
    fail "$flag not refused"
  fi
done
echo "ok   dispatch/build/sign/publish refused"

# Mutated fixtures: each breaks exactly one safety property.
mutate() { # mutate <name> <sed-script> [file]
  local name="$1" script="$2" file="${3:-.github/workflows/kernel.yml}"
  cp "$file" "$tmp/fixture"
  sed -i "$script" "$tmp/fixture"
  if [ "$file" = "kernel/pin.env" ]; then
    if scripts/kernel-ci-readiness.sh --pin "$tmp/fixture" >"$tmp/out" 2>&1; then
      fail "$name: mutated pin still passed"
    fi
  else
    if scripts/kernel-ci-readiness.sh --workflow "$tmp/fixture" >"$tmp/out" 2>&1; then
      fail "$name: mutated workflow still passed"
    fi
  fi
  grep -q '^FAIL ' "$tmp/out" || fail "$name: failed without a FAIL line: $(cat "$tmp/out")"
  echo "ok   $name"
}

# shellcheck disable=SC2016 # literal GitHub expression in fixture
mutate "secret reference fails" \
  's|INPUT_KERNEL_VERSION:.*|INPUT_KERNEL_VERSION: ${{ secrets.KERNEL_TOKEN }}|'
mutate "write permission fails" \
  's|^  contents: read$|  contents: write|'
mutate "prototype without guard fails" \
  '/^    needs: guard$/d'
mutate "prototype ungated from dispatch fails" \
  "s/if: github.event_name == 'workflow_dispatch' && (/if: (/"
mutate "persist-credentials removal fails" \
  '0,/persist-credentials: false/s/persist-credentials: false/persist-credentials: true/'
mutate "signing claim in pin fails" \
  's|^OXIDATION_KERNEL_SIGNING=disabled$|OXIDATION_KERNEL_SIGNING=enabled|' \
  kernel/pin.env
mutate "unpinned rustc in pin fails" \
  's|^OXIDATION_KERNEL_RUSTC_VERSION=.*$|OXIDATION_KERNEL_RUSTC_VERSION=stable|' \
  kernel/pin.env
mutate "missing LLVM pin fails" '/^OXIDATION_KERNEL_LLVM_VERSION=/d' kernel/pin.env
mutate "checksum verification removal fails" \
  's|sha256sum -c -|cat|'

mutate "GPG verification removed fails" \
  '/^          if ! gpg --batch --status-fd/,/^          fi$/d'
mutate "commented WKD lookup does not satisfy verification check" \
  's/^          gpg --batch --auto-key-locate/          # gpg --batch --auto-key-locate/'
mutate "GPG signer comparison removed fails" \
  's/count == 1 \&\& fingerprint == expected/count == 1/'
mutate "raw clearsigned checksum list fails" \
  '/sha256sum -c -/s|/sha256sums"|/sha256sums.asc"|'
mutate "malformed GPG fingerprint pin fails" \
  's/^OXIDATION_KERNEL_SHA256SUMS_SIGNER_FPR=.*/OXIDATION_KERNEL_SHA256SUMS_SIGNER_FPR=ABCD/' kernel/pin.env
mutate "different well-formed GPG fingerprint pin fails" \
  's/^OXIDATION_KERNEL_SHA256SUMS_SIGNER_FPR=B/OXIDATION_KERNEL_SHA256SUMS_SIGNER_FPR=A/' kernel/pin.env

mutate "write-all permission fails" \
  's|^permissions:$|permissions: write-all|'
# shellcheck disable=SC2016 # literal GitHub expression in fixture
mutate "inputs interpolation in run body fails" \
  's|scripts/kernel-dispatch-check.sh --prototype$|echo ${{ inputs.kernel_version }}|'
# Removing the validator from the guard job only must fail even though
# syntax/prototype references remain (raw count would still pass).
cp .github/workflows/kernel.yml "$tmp/fixture"
python3 - "$tmp/fixture" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); lines = p.read_text().splitlines(True)
in_guard = False; out = []
for line in lines:
    if line == "  guard:\n": in_guard = True
    elif in_guard and line.startswith("  syntax:"): in_guard = False
    if in_guard and "kernel-dispatch-check.sh" in line and "paths" not in line:
        line = line.replace("kernel-dispatch-check.sh", "true")
    out.append(line)
p.write_text("".join(out))
PYEOF
if scripts/kernel-ci-readiness.sh --workflow "$tmp/fixture" >"$tmp/out" 2>&1; then
  fail "validator removed from guard job still passed"
fi
grep -q 'FAIL dispatch validator missing from guard job' "$tmp/out" \
  || fail "guard validator failure not reported: $(cat "$tmp/out")"
echo "ok   validator removed from guard job fails"

# full_build gating: each mutation must fail with the scoped FAIL line.
mutate_expect() { # mutate_expect <name> <sed-script> <FAIL substring>
  mutate "$1" "$2"
  grep -q "FAIL .*$3" "$tmp/out" || fail "$1: expected FAIL matching '$3': $(grep '^FAIL' "$tmp/out")"
}
mutate_expect "full_build default true fails" \
  '/^      full_build:$/,/^      kernel_version:$/s/default: false/default: true/' \
  'full_build defaults to false'
mutate_expect "prototype default true fails" \
  '/^      prototype:$/,/^      full_build:$/s/default: false/default: true/' \
  'prototype defaults to false'
mutate_expect "guard must append the full-build flag" \
  '/^  guard:$/,/^  syntax:$/s/args+=(--full-build)/echo --full-build/' \
  'guard job appends --full-build'
mutate_expect "prototype job must run for full_build alone" \
  's/(inputs\.prototype || inputs\.full_build)/inputs.prototype/' \
  'prototype job gated on dispatch and either prototype or full_build'
# shellcheck disable=SC2016 # literal input variables in fixture
mutate_expect "guard must append the prototype flag for full_build alone" \
  '/^  guard:$/,/^  syntax:$/s/ || "$INPUT_FULL_BUILD" = "true" \]\]/ ]]/' \
  'guard job appends --prototype when either input is true'
# shellcheck disable=SC2016 # literal input variables in fixture
mutate_expect "prototype re-validation must append the prototype flag for full_build alone" \
  '/^  prototype:$/,$s/ || "$INPUT_FULL_BUILD" = "true" \]\]/ ]]/' \
  'prototype job appends --prototype when either input is true'
# shellcheck disable=SC2016 # literal shell array expansion in fixture
mutate_expect "prototype validator must receive the assembled flags" \
  '/^  prototype:$/,$s|scripts/kernel-dispatch-check.sh "${args\[@\]}"|scripts/kernel-dispatch-check.sh --prototype|' \
  'prototype job passes the assembled arguments'
# shellcheck disable=SC2016 # literal GitHub expression in fixture
mutate_expect "unconditional continue-on-error fails" \
  's|continue-on-error: ${{ !inputs.full_build }}|continue-on-error: true|' \
  'continue-on-error'
mutate_expect "full-build step gated on the wrong input fails" \
  's|^        if: inputs.full_build$|        if: inputs.prototype|' \
  'gated exactly on inputs.full_build'
# shellcheck disable=SC2016 # literal GitHub expression in fixture
mutate_expect "modules_prepare ungated fails" \
  '/^        if: ${{ !inputs.full_build }}$/d' \
  'modules_prepare gated'
mutate_expect "prototype timeout too small for a full build fails" \
  's|^    timeout-minutes: 120$|    timeout-minutes: 20|' \
  'timeout'
# shellcheck disable=SC2016 # literal shell variable in fixture
mutate_expect "unversioned clang package fails" \
  's/"clang-\$LLVM_VERSION"/clang/' \
  'versioned LLVM packages'
mutate_expect "additional unversioned LLVM package fails" \
  's/flex bison bc libelf-dev/flex clang bison bc libelf-dev/' \
  'no unversioned LLVM packages'
# shellcheck disable=SC2016 # literal shell variable in fixture
mutate_expect "LLVM assertion removed fails" \
  '/^          if \[ "\$clang_major"/,/^          fi$/d' \
  'LLVM version assertions'
# shellcheck disable=SC2016 # literal shell variable in fixture
mutate_expect "LLVM PATH publication removed fails" \
  '/>> "\$GITHUB_PATH"$/d' \
  'publish the pinned PATH'
mutate_expect "disk guard removed fails" \
  '/^      - name: Check workspace space/,/^      - name: Full kernel build/{ /^      - name: Full kernel build/!d; }' \
  'workspace disk check prints free space'
mutate_expect "disk guard ungated fails" \
  '/^      - name: Check workspace space/,/^      - name: Full kernel build/{ /^        if: inputs.full_build$/d; }' \
  'disk check gated exactly'
# shellcheck disable=SC2016 # literal shell variable in fixture
mutate_expect "lower disk threshold fails" \
  's/minimum=\$((24 \*/minimum=$((1 */' \
  'workspace disk check prints free space'
mutate_expect "summary drops module-not-tested claim fails" \
  's|module load: not tested|module load: ok|' \
  'module load not tested'
mutate_expect "summary claims signing enabled fails" \
  's|Signing: disabled|Signing: enabled|' \
  'signing disabled'

# Comment-only spoofs: the real gate is broken and a comment restates it.
# shellcheck disable=SC2016 # literal GitHub expression in fixture
mutate_expect "comment-only continue-on-error spoof fails" \
  's|^\( *\)continue-on-error: ${{ !inputs.full_build }}$|\1continue-on-error: true\n\1# continue-on-error: ${{ !inputs.full_build }}|' \
  'continue-on-error'
mutate_expect "commented-out full-build gate spoof fails" \
  's|^        if: inputs.full_build$|        # if: inputs.full_build|' \
  'gated exactly on inputs.full_build'
mutate_expect "comment-only default spoof fails" \
  '/^      full_build:$/,/^      kernel_version:$/s/^\( *\)default: false$/\1default: true\n\1# default: false/' \
  'full_build defaults to false'
# A '#' inside a quoted value is content, not a comment.
mutate_expect "hash inside a string does not hide a defect" \
  '/^      full_build:$/,/^      kernel_version:$/s/^\( *\)default: false$/\1default: "true # false"/' \
  'full_build defaults to false'

case "$out" in *"full-kernel-build step gated exactly on inputs.full_build"*) echo "ok   real workflow passes full_build gating" ;;
  *) fail "full_build gating assertions missing from real run" ;; esac

echo "kernel-ci-readiness: all checks passed"
