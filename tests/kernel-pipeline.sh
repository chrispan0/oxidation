#!/usr/bin/env bash
# Fake-fixture tests for the kernel pipeline scripts. No kernel tree, no
# download, no build: synthetic .config files in a temp dir only.
# Run: tests/kernel-pipeline.sh   (exit 0 = all passed)
set -euo pipefail

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0

ok() { pass=$((pass + 1)); echo "ok $pass - $1"; }
expect_fail() { # description command...
    local desc="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        echo "FAIL - $desc (expected failure, got success)" >&2
        exit 1
    fi
    ok "$desc"
}

# --- pin.env parses and carries the expected shape ---
# shellcheck disable=SC1091
. kernel/pin.env
[ "$OXIDATION_KERNEL_SERIES" = "6.12" ]
[ "$OXIDATION_KERNEL_SIGNING" = "disabled" ]
case "$OXIDATION_KERNEL_RUSTC_VERSION" in [0-9]*.[0-9]*.[0-9]*) ;; *) exit 1 ;; esac
ok "pin.env parses, series/signing/toolchain pinned"

# --- fragment audit: shipped fragment passes core, warns on hardening ---
scripts/kernel-config-audit.sh --fragment >/dev/null
ok "shipped config.fragment passes fragment audit"

# --- synthetic full config: core + hardening ---
cat > "$tmp/good.config" <<'EOF'
CONFIG_RUST=y
CONFIG_MODULES=y
CONFIG_SAMPLES=y
CONFIG_SAMPLES_RUST=y
CONFIG_SAMPLE_RUST_MINIMAL=m
CONFIG_GENDWARFKSYMS=y
CONFIG_MODVERSIONS=y
CONFIG_SECURITY_SELINUX=y
# CONFIG_SECURITY_SELINUX_DEVELOP is not set
CONFIG_LSM="lockdown,yama,integrity,selinux,bpf,landlock"
CONFIG_MODULE_SIG=y
CONFIG_SECURITY_LOCKDOWN_LSM=y
CONFIG_SECURITY_YAMA=y
CONFIG_SECURITY_LANDLOCK=y
CONFIG_BPF_LSM=y
CONFIG_STACKPROTECTOR_STRONG=y
CONFIG_STRICT_KERNEL_RWX=y
CONFIG_RANDOMIZE_BASE=y
CONFIG_PAGE_TABLE_ISOLATION=y
CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y
CONFIG_SLAB_FREELIST_HARDENED=y
CONFIG_FORTIFY_SOURCE=y
CONFIG_MITIGATION_CALL_DEPTH_TRACKING=y
CONFIG_RUSTC_VERSION=107800
EOF
scripts/kernel-config-audit.sh "$tmp/good.config" >/dev/null
scripts/kernel-config-audit.sh --strict "$tmp/good.config" >/dev/null
ok "full core+hardening config passes, including --strict"

# --- missing Rust (the stock AlmaLinux situation) must fail ---
grep -v '^CONFIG_RUST=y' "$tmp/good.config" > "$tmp/stock.config"
expect_fail "config without CONFIG_RUST fails audit" \
    scripts/kernel-config-audit.sh "$tmp/stock.config"

# --- SELinux develop mode / wrong LSM order must fail ---
sed 's/# CONFIG_SECURITY_SELINUX_DEVELOP is not set/CONFIG_SECURITY_SELINUX_DEVELOP=y/' \
    "$tmp/good.config" > "$tmp/develop.config"
expect_fail "SELINUX_DEVELOP=y fails audit" \
    scripts/kernel-config-audit.sh "$tmp/develop.config"
sed 's/lockdown,yama,integrity,selinux/selinux,lockdown/' \
    "$tmp/good.config" > "$tmp/lsm.config"
expect_fail "selinux before lockdown in CONFIG_LSM fails audit" \
    scripts/kernel-config-audit.sh "$tmp/lsm.config"

# --- MODVERSIONS without GENDWARFKSYMS must fail (Rust conflict) ---
grep -v '^CONFIG_GENDWARFKSYMS=y' "$tmp/good.config" > "$tmp/modver.config"
expect_fail "MODVERSIONS=y without GENDWARFKSYMS fails audit" \
    scripts/kernel-config-audit.sh "$tmp/modver.config"

# --- CALL_PADDING + old rustc: the run 51201836690 root cause ---
cp "$tmp/good.config" "$tmp/padding.config"
echo 'CONFIG_CALL_PADDING=y' >> "$tmp/padding.config"
expect_fail "CALL_PADDING=y with rustc 1.78 fails audit" \
    scripts/kernel-config-audit.sh "$tmp/padding.config"
sed 's/CONFIG_RUSTC_VERSION=107800/CONFIG_RUSTC_VERSION=108100/' \
    "$tmp/padding.config" > "$tmp/padding-newrustc.config"
scripts/kernel-config-audit.sh "$tmp/padding-newrustc.config" >/dev/null
ok "CALL_PADDING=y with rustc 1.81 passes audit"
# Call-depth tracking off (prototype workaround): warn, strict-fail.
sed 's/CONFIG_MITIGATION_CALL_DEPTH_TRACKING=y/# CONFIG_MITIGATION_CALL_DEPTH_TRACKING is not set/' \
    "$tmp/good.config" > "$tmp/nocalldepth.config"
scripts/kernel-config-audit.sh "$tmp/nocalldepth.config" >/dev/null 2>&1
ok "call-depth tracking off passes non-strict audit (prototype)"
expect_fail "call-depth tracking off fails --strict audit (release gate)" \
    scripts/kernel-config-audit.sh --strict "$tmp/nocalldepth.config"

# --- hardening gap: warn-only normally, fail under --strict ---
grep -v '^CONFIG_MODULE_SIG=y' "$tmp/good.config" > "$tmp/weak.config"
scripts/kernel-config-audit.sh "$tmp/weak.config" >/dev/null 2>&1
ok "hardening gap passes non-strict audit (defconfig prototype)"
expect_fail "hardening gap fails --strict audit (EL10 release gate)" \
    scripts/kernel-config-audit.sh --strict "$tmp/weak.config"

# --- duplicate / weakening fragment must fail ---
cp kernel/config.fragment "$tmp/dup.fragment"
echo 'CONFIG_RUST=y' >> "$tmp/dup.fragment"
expect_fail "duplicate fragment key fails" \
    scripts/kernel-config-audit.sh --fragment "$tmp/dup.fragment"
cp kernel/config.fragment "$tmp/weak.fragment"
echo 'CONFIG_SECURITY_SELINUX=n' >> "$tmp/weak.fragment"
expect_fail "fragment disabling SELinux fails" \
    scripts/kernel-config-audit.sh --fragment "$tmp/weak.fragment"

# --- fragment merge simulation: delta applied to a base config ---
# Mirrors merge_config.sh semantics for the keys we care about (later
# line wins) without needing a kernel tree.
cat > "$tmp/base.config" <<'EOF'
CONFIG_MODULES=y
CONFIG_MODVERSIONS=y
CONFIG_SECURITY_SELINUX=y
# CONFIG_SECURITY_SELINUX_DEVELOP is not set
EOF
cat "$tmp/base.config" kernel/config.fragment > "$tmp/merged.config"
scripts/kernel-config-audit.sh "$tmp/merged.config" >/dev/null 2>&1
ok "fragment merged onto synthetic base passes core audit"

# --- artifact naming: deterministic, hash-sensitive, sanitized ---
n1=$(scripts/kernel-artifacts.sh name 6.12 x86_64 "$tmp/good.config" abc1234)
n2=$(scripts/kernel-artifacts.sh name 6.12 x86_64 "$tmp/good.config" abc1234)
[ "$n1" = "$n2" ]
case "$n1" in oxidation-kernel-6.12-x86_64-????????-abc1234) ;; *) exit 1 ;; esac
n3=$(scripts/kernel-artifacts.sh name 6.12 x86_64 "$tmp/weak.config" abc1234)
[ "$n1" != "$n3" ]
ok "artifact name deterministic and config-hash sensitive: $n1"
expect_fail "artifact name rejects path traversal in version" \
    scripts/kernel-artifacts.sh name '../6.12' x86_64 "$tmp/good.config"
expect_fail "artifact name rejects missing config" \
    scripts/kernel-artifacts.sh name 6.12 x86_64 "$tmp/nope.config"

# --- manifest: hashes verify, signing honestly unsigned ---
mkdir "$tmp/out"
cp "$tmp/good.config" "$tmp/out/kernel.config"
echo fake-module-bytes > "$tmp/out/oxidation_hello.ko"
scripts/kernel-artifacts.sh manifest "$tmp/out" "$n1" >/dev/null
grep -qx 'signing=disabled-unsigned' "$tmp/out/$n1.manifest.txt"
grep -qx 'module_loaded=not-tested' "$tmp/out/$n1.manifest.txt"
(cd "$tmp/out" && sha256sum -c SHA256SUMS >/dev/null)
ok "manifest + SHA256SUMS verify, marked unsigned/not-tested"
expect_fail "manifest refuses non-disabled signing placeholder" \
    env OXIDATION_KERNEL_SIGNING=enabled \
    scripts/kernel-artifacts.sh manifest "$tmp/out" "$n1"

# --- dispatch dry-run: inputs resolve against the pin, no network ---
scripts/kernel-dispatch-check.sh >/dev/null
scripts/kernel-dispatch-check.sh --prototype >/dev/null
scripts/kernel-dispatch-check.sh --prototype --full-build \
    --kernel-version "$OXIDATION_KERNEL_SERIES.4" >/dev/null
ok "dispatch dry-run accepts defaults, prototype, in-series override"
expect_fail "dispatch dry-run rejects full_build without prototype" \
    scripts/kernel-dispatch-check.sh --full-build
expect_fail "dispatch dry-run rejects out-of-series kernel_version" \
    scripts/kernel-dispatch-check.sh --prototype --kernel-version 9.99
expect_fail "dispatch dry-run rejects path injection in kernel_version" \
    scripts/kernel-dispatch-check.sh --prototype \
    --kernel-version '../6.12'
# Tampered pins must fail: signing claim, toolchain/series mismatch.
sed 's/^OXIDATION_KERNEL_SIGNING=.*/OXIDATION_KERNEL_SIGNING=enabled/' \
    kernel/pin.env > "$tmp/signing.pin"
expect_fail "dispatch dry-run rejects non-disabled signing pin" \
    scripts/kernel-dispatch-check.sh --pin "$tmp/signing.pin"
sed 's/^OXIDATION_KERNEL_VERSION=.*/OXIDATION_KERNEL_VERSION=6.15/' \
    kernel/pin.env > "$tmp/series.pin"
expect_fail "dispatch dry-run rejects version outside pinned series" \
    scripts/kernel-dispatch-check.sh --pin "$tmp/series.pin"
sed 's/^OXIDATION_KERNEL_RUSTC_VERSION=.*/OXIDATION_KERNEL_RUSTC_VERSION=latest/' \
    kernel/pin.env > "$tmp/rustc.pin"
expect_fail "dispatch dry-run rejects unpinned rustc" \
    scripts/kernel-dispatch-check.sh --pin "$tmp/rustc.pin"

expect_fail "dispatch dry-run rejects 4-segment kernel_version" \
    scripts/kernel-dispatch-check.sh --prototype --kernel-version 6.12.3.4
expect_fail "dispatch dry-run rejects trailing-dot kernel_version" \
    scripts/kernel-dispatch-check.sh --prototype --kernel-version 6.12.
sed 's/^OXIDATION_KERNEL_RUSTC_VERSION=.*/OXIDATION_KERNEL_RUSTC_VERSION=1.78.0.1/' \
    kernel/pin.env > "$tmp/rustc4.pin"
expect_fail "dispatch dry-run rejects 4-segment rustc pin" \
    scripts/kernel-dispatch-check.sh --pin "$tmp/rustc4.pin"
sed 's/^OXIDATION_KERNEL_SERIES=.*/OXIDATION_KERNEL_SERIES=6.12.1/' \
    kernel/pin.env > "$tmp/series3.pin"
expect_fail "dispatch dry-run rejects 3-segment series pin" \
    scripts/kernel-dispatch-check.sh --pin "$tmp/series3.pin"
{ cat kernel/pin.env; echo 'OXIDATION_KERNEL_SIGNING=disabled'; } > "$tmp/dup.pin"
expect_fail "dispatch dry-run rejects duplicate pin key" \
    scripts/kernel-dispatch-check.sh --pin "$tmp/dup.pin"
sed 's/^OXIDATION_KERNEL_ARTIFACT_PREFIX=.*/OXIDATION_KERNEL_ARTIFACT_PREFIX=..\/evil/' \
    kernel/pin.env > "$tmp/prefix.pin"
expect_fail "dispatch dry-run rejects unsafe artifact prefix" \
    scripts/kernel-dispatch-check.sh --pin "$tmp/prefix.pin"

# --- dispatch dry-run: duplicate flags and empty values are refused ---
# Word-splitting of the fixed literals below is intended.
for dup in "--prototype --prototype" "--prototype --full-build --full-build" \
           "--kernel-version 6.12.4 --kernel-version 6.12.5" \
           "--kernel-version 6.12.4 --kernel-version=6.12.5" \
           "--pin kernel/pin.env --pin kernel/pin.env"; do
    # shellcheck disable=SC2086
    expect_fail "dispatch dry-run refuses duplicate: $dup" scripts/kernel-dispatch-check.sh $dup
done
expect_fail "dispatch dry-run refuses empty --kernel-version=" \
    scripts/kernel-dispatch-check.sh --prototype --kernel-version=
expect_fail "dispatch dry-run refuses empty --kernel-version value" \
    scripts/kernel-dispatch-check.sh --prototype --kernel-version ""
expect_fail "dispatch dry-run refuses empty --pin=" scripts/kernel-dispatch-check.sh --pin=
expect_fail "dispatch dry-run refuses empty --pin value" scripts/kernel-dispatch-check.sh --pin ""
# Refusals are usage errors (2); full_build-requires-prototype stays a validation failure (1).
rc=0; scripts/kernel-dispatch-check.sh --prototype --prototype >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || { echo "FAIL - duplicate flag exit $rc, want 2" >&2; exit 1; }
rc=0; scripts/kernel-dispatch-check.sh --full-build >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] || { echo "FAIL - full_build without prototype exit $rc, want 1" >&2; exit 1; }
ok "duplicate/empty inputs exit 2; full_build without prototype still exits 1"

echo "kernel pipeline fake tests passed ($pass checks)"
