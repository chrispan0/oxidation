#!/bin/sh
# Gate for Pure's named C exceptions. Pure is a fully Rust
# userspace with documented exceptions, never an unqualified claim:
#
#   - mke2fs (e2fsprogs): static binary in the live initramfs
#     and on build hosts only, fixed argv, stripped from the
#     installed root at staging time, never in the installed
#     rootfs (docs/pure-installer.md, docs/pure-boot-update.md).
#   - shim: Secure Boot first-stage, C exception approved by Chris
#     2026-12-24 (docs/pure.md decisions). Bootloader track owns it.
#   - musl + ring C/asm: the libc/crypto boundary (docs/pure-libc.md).
#   - oniguruma + zstd C, statically linked into the alpha tools
#     find/grep/tar (docs/pure-tools.md). Named, budgeted, and the
#     exit is a pure-Rust regex/zstd when upstream allows it.
#
# This gate fails if a C tool leaks onto the Pure path outside its
# named exception site: nft anywhere in the guard/rootfs build,
# mke2fs outside the installer + proof scripts, or a glibc/dynamic
# fallback in the Pure rootfs builders.
set -eu
cd "$(dirname "$0")/.."
fail=0
check_absent() { # description, grep-pattern, paths...
  desc=$1; pattern=$2; shift 2
  if grep -RInE "$pattern" "$@" 2>/dev/null | grep -v '^Binary'; then
    echo "FAIL: $desc" >&2
    fail=1
  else
    echo "ok: $desc"
  fi
}

# The guard must never shell out to nft again.
check_absent "oxidation-guard does not execute nft" \
  'Command::new\("nft"\)|OX_GUARD_NFT|/usr/sbin/nft|bin/nft' \
  crates/oxidation-guard/src scripts/pure-build-vm.sh \
  scripts/pure-build-rootfs.sh

# mke2fs only at its named sites: the install core, the live
# payload wiring in pure-build-vm.sh, the pinned static build
# in packaging/installer/, and host-side proof scripts. Never
# in the installed-rootfs builder (pure-build-rootfs.sh) or
# any runtime service crate.
check_absent "mke2fs confined to installer + live payload + proof scripts" \
  'mke2fs' \
  crates/oxidation-init/src crates/oxidation-net/src \
  crates/oxidation-guard/src crates/oxidation-web/src \
  crates/oxidation-agent/src crates/oxctl/src \
  scripts/pure-build-rootfs.sh

# No glibc build path or copied-libs fallback in Pure builders.
check_absent "no glibc fallback in Pure rootfs builders" \
  'unknown-linux-gnu|crt-static|dynamic glibc|ldd ' \
  scripts/pure-build-vm.sh scripts/pure-build-rootfs.sh

# The exception sites themselves must keep naming the exception.
grep -q "C exception" crates/oxidation-pure/src/install.rs \
  || { echo "FAIL: install core no longer names the mke2fs exception" >&2; fail=1; }
# The live-only boundary is code, not prose: staging strips
# mke2fs + payload + installer from the installed root, and
# the VM builder ships mke2fs only as live payload.
grep -q '"bin/mke2fs"' crates/oxidation-pure/src/install.rs \
  || { echo "FAIL: staging no longer strips mke2fs from installed root" >&2; fail=1; }
grep -q 'usr/lib/oxidation/installer' crates/oxidation-pure/src/install.rs \
  || { echo "FAIL: staging no longer strips installer payload" >&2; fail=1; }
grep -q "OX_PURE_MKE2FS_BIN" scripts/pure-build-vm.sh \
  || { echo "FAIL: pure-build-vm.sh lost the live mke2fs payload wiring" >&2; fail=1; }
grep -q "documented C" docs/pure-boot-update.md \
  || { echo "FAIL: pure-boot-update.md lost the exception record" >&2; fail=1; }
grep -q "oniguruma" docs/pure-tools.md \
  || { echo "FAIL: pure-tools.md lost the oniguruma exception record" >&2; fail=1; }
grep -q "zstd" docs/pure-tools.md \
  || { echo "FAIL: pure-tools.md lost the zstd exception record" >&2; fail=1; }
echo "ok: exception sites name themselves"

[ "$fail" = 0 ] || exit 1
echo "PASS: Pure C exceptions are confined to their named sites"
