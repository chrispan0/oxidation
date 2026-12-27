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
#
# Local patch (2026-12-26, patches/uu_id-0.13.0-procfs-context.patch):
# feat_os_unix_musl cannot link the C libselinux the upstream
# `selinux` feature needs, so shipped `id -Z` failed with
# "--context (-Z) works only on an SELinux/SMACK-enabled kernel"
# even on an enforcing Pure system and plain `id` never printed
# GNU's context= suffix. The patch gives uu_id a pure-Rust procfs
# fallback (getcon is a read of /proc/self/attr/current, gated on
# an selinuxfs/smackfs mount like libselinux's is_selinux_enabled)
# compiled only when neither upstream feature is present. Same
# pinned-.crate pattern as packaging/tools/build-tools.sh: fetch
# the exact coreutils + uu_id + uucore .crates, verify sha256,
# patch uu_id, point coreutils at it via [patch.crates-io],
# install from path. uucore carries a companion patch
# (patches/uucore-0.13.0-id-locales.patch): its build script
# embeds applet locales by scanning registry uu_*-<version>
# directories, which a path-patched uu_id is not in, so without
# it every id message would print as a raw message id; the
# script exports OX_PURE_ID_LOCALES_DIR for it instead. The
# lockfile change is exactly the uu_id/uucore source/checksum
# lines (cargo update -p uu_id -p uucore, then --locked). A
# COREUTILS_VERSION bump must update both sha256 pins and re-check
# the patch in the same reviewed change; anything else fails
# closed here. ls -Z / cp -Z / chcon / runcon still need a real
# libselinux (or rsguard); see docs/pure-libc.md SELinux gap.
set -eu

COREUTILS_VERSION=${COREUTILS_VERSION:-0.13.0}
OUT=${OUT:-output/coreutils}
TARGET=${TARGET:-x86_64-unknown-linux-musl}
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
mkdir -p "$OUT"

if [ "$COREUTILS_VERSION" != "0.13.0" ]; then
    echo "FAIL: COREUTILS_VERSION=$COREUTILS_VERSION has no reviewed" >&2
    echo "local uu_id patch/sha256 pins in" >&2
    echo "packaging/coreutils/build-coreutils.sh; update both (or" >&2
    echo "drop the patch if upstream fixed id -Z without" >&2
    echo "libselinux) in the same change as the pin bump." >&2
    exit 1
fi
COREUTILS_CRATE_SHA256=${COREUTILS_CRATE_SHA256:-0c36f1cd46a6a46d40ccfa4fdcabd0beb3097c5abc1c4357d4bbb5a92bb6224e}
UU_ID_CRATE_SHA256=${UU_ID_CRATE_SHA256:-4dc4aed890dfdcff87357074645de11b454f0cb616cfbab113324bbc03b8e2c5}
UUCORE_CRATE_SHA256=${UUCORE_CRATE_SHA256:-90cf14b33aa0368fd2842ef436d8890219dea9be20b2594836f0bba903533cca}

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
patch_file="$script_dir/patches/uu_id-$COREUTILS_VERSION-procfs-context.patch"
uucore_patch_file="$script_dir/patches/uucore-$COREUTILS_VERSION-id-locales.patch"
for check_patch in "$patch_file" "$uucore_patch_file"; do
    if [ ! -f "$check_patch" ]; then
        echo "FAIL: missing coreutils patch: $check_patch" >&2
        exit 1
    fi
done
if ! command -v patch >/dev/null 2>&1; then
    echo "FAIL: no patch(1) on PATH (needed to apply the local" >&2
    echo "uu_id patch; in a rust:alpine builder: apk add patch)." >&2
    exit 1
fi

fetch_crate() { # crate version sha256
    crate_file="$OUT/$1-$2.crate"
    crate_url="https://static.crates.io/crates/$1/$1-$2.crate"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$crate_file" "$crate_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$crate_file" "$crate_url"
    else
        echo "FAIL: need curl or wget to fetch the pinned $1" >&2
        echo ".crate from crates.io." >&2
        exit 1
    fi
    if ! echo "$3  $crate_file" | sha256sum -c - >/dev/null; then
        echo "FAIL: $1 $2 .crate sha256 mismatch (expected $3);" >&2
        echo "refusing to build an unverified coreutils." >&2
        exit 1
    fi
}
fetch_crate coreutils "$COREUTILS_VERSION" "$COREUTILS_CRATE_SHA256"
fetch_crate uu_id "$COREUTILS_VERSION" "$UU_ID_CRATE_SHA256"
fetch_crate uucore "$COREUTILS_VERSION" "$UUCORE_CRATE_SHA256"

rm -rf "$OUT/src-coreutils" "$OUT/src-uu_id" "$OUT/src-uucore" \
    "$OUT/coreutils-$COREUTILS_VERSION" "$OUT/uu_id-$COREUTILS_VERSION" \
    "$OUT/uucore-$COREUTILS_VERSION" "$OUT/root"
tar xzf "$OUT/coreutils-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_id-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uucore-$COREUTILS_VERSION.crate" -C "$OUT"
mv "$OUT/coreutils-$COREUTILS_VERSION" "$OUT/src-coreutils"
mv "$OUT/uu_id-$COREUTILS_VERSION" "$OUT/src-uu_id"
mv "$OUT/uucore-$COREUTILS_VERSION" "$OUT/src-uucore"
(cd "$OUT/src-uu_id" && patch -p1 < "$patch_file")
(cd "$OUT/src-uucore" && patch -p1 < "$uucore_patch_file")
# Absolute paths: cargo resolves [patch] paths relative to the
# manifest, and $OUT may be relative to the caller's cwd.
uu_id_abs=$(CDPATH= cd -- "$OUT/src-uu_id" && pwd)
uucore_abs=$(CDPATH= cd -- "$OUT/src-uucore" && pwd)
{
    echo ""
    echo "# Oxidation Pure local uu_id/uucore patches; see"
    echo "# build-coreutils.sh."
    echo "[patch.crates-io]"
    echo "uu_id = { path = \"$uu_id_abs\" }"
    echo "uucore = { path = \"$uucore_abs\" }"
} >> "$OUT/src-coreutils/Cargo.toml"
# Rewrite only the uu_id/uucore lock entries (source/checksum
# lines), then install --locked against the pinned lockfile.
(cd "$OUT/src-coreutils" && cargo update -p uu_id -p uucore)
# uucore's build script embeds id locales from here (see header).
OX_PURE_ID_LOCALES_DIR="$uu_id_abs/locales"
export OX_PURE_ID_LOCALES_DIR

# feat_os_unix_musl is the full Unix applet set that builds for
# musl (default features alone drop df and friends).
cargo install --path "$OUT/src-coreutils" --locked \
    --target "$TARGET" \
    --features feat_os_unix_musl \
    --root "$OUT/root"

install -m 0755 "$OUT/root/bin/coreutils" "$OUT/coreutils"
sha256sum "$OUT/coreutils" > "$OUT/coreutils.sha256"
wc -c < "$OUT/coreutils" > "$OUT/coreutils.size"
"$OUT/coreutils" --list > "$OUT/coreutils.applets" || true
echo "coreutils $COREUTILS_VERSION built: $OUT/coreutils ($(cat "$OUT/coreutils.size") bytes)"
echo "applets: $(cat "$OUT/coreutils.applets")"
