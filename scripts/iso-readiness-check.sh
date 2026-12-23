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
    if grep -Eq "^COPY[[:space:]]+${asset}[[:space:]]+\./${asset}[[:space:]]*$" Containerfile; then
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

# The default ISO must never enable the live GUI: no kernel append, no
# oxidation.live gate, no systemd.wants for the GUI unit.
if [[ "$dry_run" != *"oxidation.live"* && "$dry_run" != *"systemd.wants=oxidation-installer-gui"* ]]; then
    pass "default build-iso.sh --dry-run does not enable the live GUI"
else
    fail "default build-iso.sh --dry-run unexpectedly enables the live GUI"
fi

# --live-gui dry-run: kernel append wires the GUI unit, and the guard
# Kickstart stays non-destructive. Parse the rendered config as TOML
# (not substring matching) so a malformed config fails here, not in
# the builder.
live_tmp=$(mktemp) || live_tmp=""
if [[ -n "$live_tmp" ]]; then
    trap 'rm -f "$ks_tmp" "$live_tmp"' EXIT
    if scripts/build-iso.sh --dry-run --live-gui > "$live_tmp" 2>/dev/null &&
       python3 - "$live_tmp" <<'PY'
import re
import sys
import tomllib
from pathlib import Path

text = Path(sys.argv[1]).read_text()
start = text.find("[customizations.")
assert start >= 0, "no config rendered"
config = tomllib.loads(text[start:])
custom = config["customizations"]
assert custom["kernel"]["append"] == (
    "oxidation.live=1 systemd.wants=oxidation-installer-gui.service"
), custom["kernel"]
assert "user" not in custom, "user + kickstart is unsupported"
contents = custom["installer"]["kickstart"]["contents"]
directives = [
    line.split()[0]
    for line in contents.splitlines()
    if line.strip() and not line.lstrip().startswith("#")
]
for banned in ("clearpart", "autopart", "part", "ostreecontainer", "user"):
    assert banned not in directives, f"destructive/unsupported directive: {banned}"
assert "rootpw --lock" in contents, "root password must stay locked"
assert not re.search(r"rootpw\s+--(iscrypted|plaintext)", contents)
assert "@@" not in contents, "unresolved placeholder"
PY
    then
        pass "build-iso.sh --dry-run --live-gui renders kernel append + non-destructive Kickstart (TOML-parsed)"
    else
        fail "build-iso.sh --dry-run --live-gui config did not validate"
    fi
else
    fail "could not create a temp file for the live-gui dry-run check"
fi

# Real --live-gui builds are refused (exit 2, before any Podman/root
# step) until an ISO boot test proves the append scope; combining it
# with a reviewed Kickstart or repeating it is a usage error too.
live_real=$(scripts/build-iso.sh --live-gui 2>&1); live_real_rc=$?
if [[ $live_real_rc -eq 2 && "$live_real" == *"--live-gui is dry-run only"* && "$live_real" != *"Command:"* ]]; then
    pass "build-iso.sh --live-gui without --dry-run is refused before Podman"
else
    fail "build-iso.sh --live-gui without --dry-run was not refused (rc=$live_real_rc)"
fi

if scripts/build-iso.sh --dry-run --live-gui --kickstart "$ks_tmp" >/dev/null 2>&1; then
    fail "build-iso.sh accepted --live-gui together with --kickstart"
else
    pass "build-iso.sh rejects --live-gui together with --kickstart"
fi

if scripts/build-iso.sh --dry-run --live-gui --live-gui >/dev/null 2>&1; then
    fail "build-iso.sh accepted a repeated --live-gui"
else
    pass "build-iso.sh rejects a repeated --live-gui"
fi

# --public-beta dry-run: the public installer config must stay
# interactive and credential-free. Parse the rendered config as TOML
# and the Kickstart as directives, so a destructive or credential
# line cannot slip in as a substring.
beta_tmp=$(mktemp) || beta_tmp=""
if [[ -n "$beta_tmp" ]]; then
    trap 'rm -f "$ks_tmp" "$live_tmp" "$beta_tmp"' EXIT
    if scripts/build-iso.sh --dry-run --public-beta > "$beta_tmp" 2>/dev/null &&
       python3 - "$beta_tmp" <<'PY'
import re
import sys
import tomllib
from pathlib import Path

text = Path(sys.argv[1]).read_text()
start = text.find("[customizations.")
assert start >= 0, "no config rendered"
config = tomllib.loads(text[start:])
custom = config["customizations"]
assert "user" not in custom, "public ISO must not embed a user"
modules = custom["installer"]["modules"]["enable"]
for module in ("Localization", "Network", "Payloads", "Storage",
               "Timezone", "Users"):
    assert f"org.fedoraproject.Anaconda.Modules.{module}" in modules, module
contents = custom["installer"]["kickstart"]["contents"]
directives = [
    line.split()[0]
    for line in contents.splitlines()
    if line.strip() and not line.lstrip().startswith("#")
]
for banned in ("clearpart", "autopart", "part", "ignoredisk", "zerombr",
               "bootloader", "user", "sshkey", "ostreecontainer",
               "lang", "keyboard", "timezone", "network"):
    assert banned not in directives, f"answered/destructive directive: {banned}"
assert "graphical" in directives, "installer must be graphical/interactive"
assert "--non-interactive" not in contents
assert "rootpw --lock" in contents, "root password must stay locked"
assert not re.search(r"--(iscrypted|plaintext|password)", contents)
assert not re.search(r"ssh-(ed25519|rsa|ecdsa)", contents), "embedded SSH key"
assert "@@" not in contents, "unresolved placeholder"
PY
    then
        pass "build-iso.sh --dry-run --public-beta renders interactive, credential-free config (TOML-parsed)"
    else
        fail "build-iso.sh --dry-run --public-beta config did not validate"
    fi
else
    fail "could not create a temp file for the public-beta dry-run check"
fi

if scripts/build-iso.sh --dry-run --public-beta --kickstart "$ks_tmp" >/dev/null 2>&1; then
    fail "build-iso.sh accepted --public-beta together with --kickstart"
else
    pass "build-iso.sh rejects --public-beta together with --kickstart"
fi

if scripts/build-iso.sh --dry-run --public-beta --live-gui >/dev/null 2>&1; then
    fail "build-iso.sh accepted --public-beta together with --live-gui"
else
    pass "build-iso.sh rejects --public-beta together with --live-gui"
fi

if scripts/build-iso.sh --dry-run --public-beta --public-beta >/dev/null 2>&1; then
    fail "build-iso.sh accepted a repeated --public-beta"
else
    pass "build-iso.sh rejects a repeated --public-beta"
fi

if (( failures )); then
    printf 'iso-readiness: %d check(s) failed\n' "$failures"
    exit 1
fi
printf 'iso-readiness: all checks passed (ISO boot itself is not proven by this script)\n'
