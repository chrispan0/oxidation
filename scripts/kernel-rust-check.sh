#!/usr/bin/env bash
# Kernel Rust prototype checks. See kernel/README.md for the full story.
#
# Default: cheap syntax/fragment gate (no kernel tree needed).
# With KDIR set to a kernel build tree: also verify that tree was built
# with CONFIG_RUST=y, run `make LLVM=1 rustavailable`, and build the
# oxidation-hello out-of-tree module against it.
# Exit codes: 0 ok, 1 check failed, 3 KDIR cannot build Rust modules.
set -euo pipefail

cd "$(dirname "$0")/.."
fragment=kernel/config.fragment
module_rs=kernel/oxidation-hello/oxidation_hello.rs
kbuild=kernel/oxidation-hello/Kbuild

for f in "$fragment" "$module_rs" "$kbuild"; do
    [ -f "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

# Fragment must carry the full dependency chain, not just CONFIG_RUST:
# SAMPLE_RUST_MINIMAL -> SAMPLES_RUST -> SAMPLES + RUST, and
# GENDWARFKSYMS so RUST can coexist with the stock MODVERSIONS=y.
for key in CONFIG_RUST=y CONFIG_SAMPLES=y CONFIG_SAMPLES_RUST=y \
           CONFIG_SAMPLE_RUST_MINIMAL=m CONFIG_GENDWARFKSYMS=y \
           CONFIG_SECURITY_SELINUX=y; do
    grep -qx "$key" "$fragment" || {
        echo "config.fragment missing required line: $key" >&2
        exit 1
    }
done

# No duplicate CONFIG keys in the fragment.
dupes=$(grep -oE '^CONFIG_[A-Z0-9_]+' "$fragment" | sort | uniq -d)
[ -z "$dupes" ] || { echo "duplicate fragment keys: $dupes" >&2; exit 1; }

grep -qx 'obj-m := oxidation_hello.o' "$kbuild" || {
    echo "Kbuild does not build oxidation_hello.o as a module" >&2
    exit 1
}

# command -v is not enough: the rustup proxy is on PATH even when the
# rustfmt component is not installed for the active toolchain (the
# prototype job installs rustc with --profile minimal), and invoking
# it then exits 1 before the module build is even attempted (kernel
# runs 51217576772 / 51221497994: full build passed, module step died
# in under a second). Probe usability, not just presence. The syntax
# gate sets OXIDATION_REQUIRE_RUSTFMT=1 so a missing rustfmt fails
# loudly there instead of silently skipping the format check.
if command -v rustfmt >/dev/null 2>&1 && rustfmt --version >/dev/null 2>&1; then
    rustfmt --edition 2021 --check "$module_rs"
elif [ "${OXIDATION_REQUIRE_RUSTFMT:-}" = "1" ]; then
    echo "rustfmt required but not usable for the active toolchain" >&2
    exit 1
else
    echo "rustfmt not usable; skipping module format check" >&2
fi
echo "kernel syntax/fragment checks passed"

if [ -z "${KDIR:-}" ]; then
    echo "KDIR unset; skipping rustavailable/module build (see kernel/README.md)"
    exit 0
fi

[ -f "$KDIR/.config" ] || { echo "no .config in KDIR=$KDIR" >&2; exit 3; }
if ! grep -qx 'CONFIG_RUST=y' "$KDIR/.config"; then
    echo "KDIR=$KDIR was not built with CONFIG_RUST=y;" >&2
    echo "out-of-tree Rust modules cannot build against it." >&2
    echo "This is the stock AlmaLinux 10 kernel situation; see kernel/README.md." >&2
    exit 3
fi

make -C "$KDIR" LLVM=1 rustavailable
make -C "$KDIR" LLVM=1 M="$PWD/kernel/oxidation-hello" modules
test -f kernel/oxidation-hello/oxidation_hello.ko
echo "oxidation_hello.ko built against $KDIR"
