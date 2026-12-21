#!/usr/bin/env bash
# Dry readiness check for the GUI installer ISO path.
# No sudo, no network, no Podman, no writes outside a temp file:
# verifies the assets the ISO build and live GUI need are present
# and wired together.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
failures=0
pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*"; failures=$((failures + 1)); }

for file in installer/gui/index.html installer/oxidation.ks.in \
            installer/README.md scripts/build-iso.sh \
            scripts/live-gui-check.sh Containerfile; do
    if [[ -f "$file" && -r "$file" ]]; then
        pass "$file present"
    else
        fail "$file missing or unreadable"
    fi
done

# The GHCR dry-run once failed because the builder stage did not copy
# the GUI page. The Rust build embeds it via a relative include, so
# the destination must mirror the source path, not just any COPY.
for asset in installer/gui/index.html installer/oxidation.ks.in; do
    if grep -Eq "^COPY[[:space:]]+$asset[[:space:]]+\./$asset[[:space:]]*$" Containerfile; then
        pass "Containerfile copies $asset to ./$asset"
    else
        fail "Containerfile does not copy $asset to ./$asset"
    fi
done

if scripts/live-gui-check.sh >/dev/null 2>&1; then
    pass "live GUI unit/preset/listener wiring (scripts/live-gui-check.sh)"
else
    fail "scripts/live-gui-check.sh failed; run it for details"
fi

dry_run=$(scripts/build-iso.sh --dry-run 2>/dev/null) || dry_run=""
if [[ "$dry_run" == *"--type anaconda-iso"* ]]; then
    pass "build-iso.sh --dry-run renders a --type anaconda-iso command"
else
    fail "build-iso.sh --dry-run did not render --type anaconda-iso"
fi

# Exercise the documented Kickstart path too: a minimal rendered
# Kickstart (no placeholders, no ostreecontainer; the ISO builder
# supplies that) must survive the dry-run encoder.
ks_tmp=$(mktemp) || ks_tmp=""
if [[ -n "$ks_tmp" ]]; then
    trap 'rm -f "$ks_tmp"' EXIT
    printf '%s\n' 'text' 'rootpw --lock' > "$ks_tmp"
    ks_dry=$(scripts/build-iso.sh --dry-run --kickstart "$ks_tmp" 2>/dev/null) || ks_dry=""
    if [[ "$ks_dry" == *"--type anaconda-iso"* && "$ks_dry" == *"customizations.installer.kickstart"* ]]; then
        pass "build-iso.sh --dry-run accepts a rendered Kickstart"
    else
        fail "build-iso.sh --dry-run rejected a minimal rendered Kickstart"
    fi
else
    fail "could not create a temp Kickstart for the dry-run check"
fi

if (( failures )); then
    printf 'iso-readiness: %d check(s) failed\n' "$failures"
    exit 1
fi
printf 'iso-readiness: all checks passed (ISO boot itself is not proven by this script)\n'
