#!/bin/bash
# Build youki 0.9.0 for Oxidation Pure alpha.
# Features: v2 (cgroup v2) + seccomp. No systemd, no eBPF devices:
# Pure has no systemd, and the eBPF device controller needs a
# libbpf C dependency that breaks the Rust-userspace rule.
# Seccomp profile: vendored containers/common default profile,
# containers-common 0.70.0-1.fc45, sha256
# 039d45b328c334bd5fc58f8cc5c5c6d291676982fd260307a103358d1bfc807a
# (packaging/youki/seccomp.json). A bundle spec MUST reference a
# seccomp profile; without one youki silently runs unfiltered
# (root-caused 2026-12-24, docs/pure-containers.md).
#
# Two modes:
# - default: host build for dev/donor proofs. Dynamic glibc +
#   libseccomp; never ship this in the Pure rootfs.
# - YOUKI_SYSTEMD=1: add the systemd cgroup feature. Host-proof
#   builds only, for rootless runs on systemd dev hosts (the shipped
#   no-systemd build cannot place containers there; measured
#   2026-12-26, docs/pure-boot-update.md). Never ship this variant:
#   Pure has no systemd. Default off; shipped features unchanged.
#   The systemd feature pulls libbpf-sys, so this variant also needs
#   libelf/zlib dev files at build time (Alpine container used for
#   the 2026-12-26 proof: apk add elfutils-dev zlib-dev zlib-static
#   argp-standalone make (libbpf-sys build script requires make;
#   measured 2026-12-26 run-1855); the musl+systemd static link fails without
#   zlib-static).
# - YOUKI_MUSL=1: static-musl build for the shipped rootfs.
#   libseccomp is the one C dependency; it is linked statically
#   from pinned Alpine libseccomp-static/-dev packages (version
#   + SHA256 below, verified before use, fail closed). Interim
#   pin: building libseccomp from pinned source is still owed,
#   and the Alpine repo rotating these files breaks this build
#   loudly rather than silently shipping something else.
#   Measured 2026-12-24 (laptop): static-pie, 8,740,376 bytes
#   stripped, `youki --version` runs (libseccomp: unknown).
set -euo pipefail
YOUKI_VERSION="0.9.0"
YOUKI_FEATURES="v2,seccomp"
if [ "${YOUKI_SYSTEMD:-0}" = "1" ]; then
  YOUKI_FEATURES="v2,seccomp,systemd"
  echo "youki: YOUKI_SYSTEMD=1 host-proof build (features $YOUKI_FEATURES); do not ship"
fi
OUT="${1:-$PWD/output/youki}"
mkdir -p "$OUT"
if [ "${YOUKI_MUSL:-0}" = "1" ]; then
  LIBSECCOMP_VERSION="2.6.2-r0"
  LIBSECCOMP_STATIC_SHA256="c62bf82a706fe10df7429ede7451f8b7a95d19b08c0faf309da2565011e4eea2"
  LIBSECCOMP_DEV_SHA256="f5a3680d0c3f51fe40186df9f5bd19538a6c2b8ffa33e839da130ab371d02714"
  LIBSECCOMP_BASE="https://dl-cdn.alpinelinux.org/alpine/v3.22/main/x86_64"
  LS_DIR="$OUT/libseccomp"
  mkdir -p "$LS_DIR/root"
  for pkg in libseccomp-static libseccomp-dev; do
    apk="$LS_DIR/$pkg-$LIBSECCOMP_VERSION.apk"
    if [ ! -f "$apk" ]; then
      curl -fsSL -o "$apk" "$LIBSECCOMP_BASE/$pkg-$LIBSECCOMP_VERSION.apk"
    fi
  done
  echo "$LIBSECCOMP_STATIC_SHA256  $LS_DIR/libseccomp-static-$LIBSECCOMP_VERSION.apk" | sha256sum -c -
  echo "$LIBSECCOMP_DEV_SHA256  $LS_DIR/libseccomp-dev-$LIBSECCOMP_VERSION.apk" | sha256sum -c -
  for pkg in libseccomp-static libseccomp-dev; do
    tar xzf "$LS_DIR/$pkg-$LIBSECCOMP_VERSION.apk" -C "$LS_DIR/root" 2>/dev/null || true
  done
  [ -f "$LS_DIR/root/usr/lib/libseccomp.a" ] || {
    echo "FAIL: libseccomp.a missing after apk extract" >&2; exit 1; }
  export LIBSECCOMP_LIB_PATH="$LS_DIR/root/usr/lib"
  export LIBSECCOMP_LINK_TYPE=static
  export C_INCLUDE_PATH="$LS_DIR/root/usr/include"
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
  cargo install youki --version "$YOUKI_VERSION" --locked \
    --no-default-features --features "$YOUKI_FEATURES" \
    --target x86_64-unknown-linux-musl \
    --root "$OUT"
  desc="$(file -b "$OUT/bin/youki")"
  case "$desc" in
    *"static-pie linked"*|*"statically linked"*) : ;;
    *) echo "FAIL: musl youki is not static: $desc" >&2; exit 1 ;;
  esac
  echo "youki musl static: $desc"
else
  cargo install youki --version "$YOUKI_VERSION" --locked \
    --no-default-features --features "$YOUKI_FEATURES" \
    --root "$OUT"
fi
install -m 0644 "$(dirname "$0")/seccomp.json" "$OUT/seccomp.json"
# Feature stamp: `youki --version` does not report compiled features,
# and the shipped (no-systemd) vs host-proof (systemd) variants must
# be distinguishable wherever the binary is copied
# (scripts/pure-youki-discovery.sh reads this).
printf 'youki %s features=%s\n' "$YOUKI_VERSION" "$YOUKI_FEATURES" \
  > "$OUT/youki-features.txt"
cat "$OUT/youki-features.txt"
"$OUT/bin/youki" --version
