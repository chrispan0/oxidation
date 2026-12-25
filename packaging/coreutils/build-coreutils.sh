#!/bin/sh
# Build uutils coreutils for Oxidation Pure. See docs/pure-libc.md
# (scope + caveats) and docs/pure-shell-brush.md (shell contract).
#
# Scope decision (2026-12-24): one static-musl multicall binary
# with the full feat_os_unix_musl applet set of the pinned uutils
# release, symlinked per applet by the rootfs builders. That is
# the minimal scope: coreutils only -- no findutils, grep, sed,
# awk or tar in the base image yet (documented gaps), and no GNU
# fallback for cp/mv/rm/df. A reduced-applet build was measured
# against this and rejected/recorded in docs/pure-libc.md.
set -eu

COREUTILS_VERSION=${COREUTILS_VERSION:-0.13.0}
OUT=${OUT:-output/coreutils}
TARGET=${TARGET:-x86_64-unknown-linux-musl}
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
mkdir -p "$OUT"

# --locked: the pinned release's lockfile is part of the pin.
# feat_os_unix_musl is the full Unix applet set that builds for
# musl (default features alone drop df and friends).
cargo install coreutils --version "$COREUTILS_VERSION" --locked \
    --target "$TARGET" \
    --features feat_os_unix_musl \
    --root "$OUT/root"

install -m 0755 "$OUT/root/bin/coreutils" "$OUT/coreutils"
sha256sum "$OUT/coreutils" > "$OUT/coreutils.sha256"
wc -c < "$OUT/coreutils" > "$OUT/coreutils.size"
"$OUT/coreutils" --list > "$OUT/coreutils.applets" || true
echo "coreutils $COREUTILS_VERSION built: $OUT/coreutils ($(cat "$OUT/coreutils.size") bytes)"
echo "applets: $(cat "$OUT/coreutils.applets")"
