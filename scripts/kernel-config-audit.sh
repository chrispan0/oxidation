#!/usr/bin/env bash
# Audit a kernel .config (or the fragment) for the Oxidation custom kernel.
#
#   scripts/kernel-config-audit.sh [--strict] [path/to/.config]
#   scripts/kernel-config-audit.sh --fragment [path/to/config.fragment]
#
# Default path: kernel/config.fragment with --fragment, else ./.config.
# Core requirements always fail the audit. Hardening items warn by
# default (upstream defconfig legitimately lacks some) and fail with
# --strict, which is the gate an EL10-based release config must pass.
# Exit codes: 0 pass, 1 audit failed, 2 usage / unreadable input.
set -euo pipefail

# Resolve a caller-supplied config path against the caller's cwd before
# cd-ing to the repo root: kernel.yml runs this from inside the kernel
# tree as `kernel-config-audit.sh .config`, and resolving .config after
# the cd looked in the repo root and exited 2 (run 51190541893).
caller_pwd=$PWD
cd "$(dirname "$0")/.."

strict=0
fragment=0
config=""
for arg in "$@"; do
    case "$arg" in
        --strict) strict=1 ;;
        --fragment) fragment=1 ;;
        -h|--help)
            sed -n '2,12p' "$0"
            exit 0
            ;;
        --*) echo "unknown option: $arg" >&2; exit 2 ;;
        *)
            [ -z "$config" ] || { echo "multiple config paths given" >&2; exit 2; }
            config="$arg"
            ;;
    esac
done
if [ -z "$config" ]; then
    if [ "$fragment" -eq 1 ]; then config=kernel/config.fragment; else config=.config; fi
elif [ "${config#/}" = "$config" ]; then
    config="$caller_pwd/$config"
fi
[ -f "$config" ] || { echo "no such config: $config" >&2; exit 2; }

fail=0
warn=0

# value_of CONFIG_X -> y, m, "string", n (explicitly not set), or absent.
value_of() {
    local line
    line=$(grep -E "^($1=|# $1 is not set$)" "$config" | tail -n 1 || true)
    case "$line" in
        "# "*" is not set") printf 'n' ;;
        ?*) printf '%s' "${line#*=}" ;;
        *) printf 'absent' ;;
    esac
}

require() { # key expected...
    local key="$1" got want
    shift
    got=$(value_of "$key")
    for want in "$@"; do
        [ "$got" = "$want" ] && return 0
    done
    echo "FAIL $key=$got (need $*)" >&2
    fail=1
}

harden() { # key expected...
    local key="$1" got want
    shift
    got=$(value_of "$key")
    for want in "$@"; do
        [ "$got" = "$want" ] && return 0
    done
    if [ "$strict" -eq 1 ]; then
        echo "FAIL(strict) $key=$got (need $*)" >&2
        fail=1
    else
        echo "warn $key=$got (hardening target $*)" >&2
        warn=1
    fi
}

if [ "$fragment" -eq 1 ]; then
    # A fragment is a delta, not a full config: check the lines it must
    # carry, reject duplicates, and reject anything that would weaken
    # the base config when merged.
    dupes=$(grep -oE '^(CONFIG_[A-Z0-9_]+|# CONFIG_[A-Z0-9_]+ is not set)' "$config" | sed -E 's/^# //; s/ is not set$//' | sort | uniq -d || true)
    if [ -n "$dupes" ]; then
        echo "FAIL duplicate fragment keys: $dupes" >&2
        fail=1
    fi
    for bad in CONFIG_SECURITY_SELINUX=n CONFIG_MODULE_SIG=n \
               CONFIG_RUST=n CONFIG_LSM=; do
        if grep -q "^$bad" "$config"; then
            # CONFIG_LSM= is allowed only as the exact stock-order line.
            if [ "$bad" = "CONFIG_LSM=" ] && \
               grep -qx 'CONFIG_LSM="lockdown,yama,integrity,selinux,bpf,landlock"' "$config"; then
                continue
            fi
            echo "FAIL fragment weakens base config: $bad..." >&2
            fail=1
        fi
    done
fi

# --- Core: Rust modules + SELinux must survive merge + olddefconfig. ---
# olddefconfig silently drops options with unmet dependencies, so a
# missing line here usually means a dependency (pahole, DEBUG_INFO,
# SAMPLES chain) was absent, not that the fragment was not applied.
require CONFIG_RUST y
require CONFIG_MODULES y
require CONFIG_SAMPLES y
require CONFIG_SAMPLES_RUST y
require CONFIG_SAMPLE_RUST_MINIMAL m y
require CONFIG_SECURITY_SELINUX y
require CONFIG_SECURITY_SELINUX_DEVELOP n absent

# linux-6.12: CONFIG_RUST depends on !CALL_PADDING ||
# RUSTC_VERSION >= 108100. defconfig's
# MITIGATION_CALL_DEPTH_TRACKING selects CALL_THUNKS ->
# CALL_PADDING, so with the pinned rustc 1.78 olddefconfig drops
# RUST silently; name that cause instead of only reporting the drop.
if [ "$(value_of CONFIG_CALL_PADDING)" = "y" ]; then
    rustc_version=$(value_of CONFIG_RUSTC_VERSION)
    case "$rustc_version" in
        ''|*[!0-9]*) ;;
        *)
            if [ "$rustc_version" -lt 108100 ]; then
                echo "FAIL CONFIG_CALL_PADDING=y with CONFIG_RUSTC_VERSION=$rustc_version (<108100): CONFIG_RUST cannot be enabled; disable MITIGATION_CALL_DEPTH_TRACKING (prototype) or use rustc >= 1.81" >&2
                fail=1
            fi
            ;;
    esac
fi

# CONFIG_RUST cannot coexist with MODVERSIONS unless GENDWARFKSYMS is on.
# Upstream 6.12 has no GENDWARFKSYMS at all (RUST depends on
# !MODVERSIONS there); the fragment line is for the EL10 tree and
# must be verified against that source before release.
if [ "$(value_of CONFIG_MODVERSIONS)" = "y" ]; then
    require CONFIG_GENDWARFKSYMS y
elif [ "$fragment" -eq 1 ]; then
    # The fragment must still carry it: the EL10 base has MODVERSIONS=y.
    require CONFIG_GENDWARFKSYMS y
fi

# LSM order matters: lockdown before selinux, integrity present. The
# fragment pins the verified stock order; a full config must at least
# contain lockdown and selinux in that relative order.
lsm=$(value_of CONFIG_LSM)
case "$lsm" in
    *lockdown*selinux*) ;;
    *)
        echo "FAIL CONFIG_LSM=$lsm (need lockdown before selinux)" >&2
        fail=1
        ;;
esac
if [ "$fragment" -eq 1 ] && \
   [ "$lsm" != '"lockdown,yama,integrity,selinux,bpf,landlock"' ]; then
    echo "FAIL fragment CONFIG_LSM must keep the stock order, got $lsm" >&2
    fail=1
fi

# --- Hardening: warn on defconfig prototype, fail --strict for EL10. ---
harden CONFIG_MODULE_SIG y
harden CONFIG_SECURITY_LOCKDOWN_LSM y
harden CONFIG_SECURITY_YAMA y
harden CONFIG_SECURITY_LANDLOCK y
harden CONFIG_BPF_LSM y
harden CONFIG_STACKPROTECTOR_STRONG y
harden CONFIG_STRICT_KERNEL_RWX y
harden CONFIG_RANDOMIZE_BASE y
harden CONFIG_PAGE_TABLE_ISOLATION y
harden CONFIG_MITIGATION_CALL_DEPTH_TRACKING y
harden CONFIG_INIT_ON_ALLOC_DEFAULT_ON y
harden CONFIG_SLAB_FREELIST_HARDENED y
harden CONFIG_FORTIFY_SOURCE y

if [ "$fail" -ne 0 ]; then
    echo "kernel config audit FAILED: $config" >&2
    exit 1
fi
if [ "$warn" -ne 0 ]; then
    echo "kernel config audit passed with hardening warnings: $config"
else
    echo "kernel config audit passed: $config"
fi
