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
# Local patches (2026-12-26/27, patches/uu_id-*-procfs-context,
# uu_ls-*/uu_cp-*-selinux-xattr, uu_sort-*-gnu-legacy-parallel-
# random, uucore-*-pure):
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
# (patches/uucore-0.13.0-pure.patch): its build script embeds
# applet locales by scanning registry uu_*-<version> directories,
# which path-patched applets are not in, so without it their
# messages would print as raw message ids; the
# script exports OX_PURE_EXTRA_LOCALES for them instead. The
# lockfile change is exactly the patched crates' source/checksum
# lines (cargo update -p <each>, then --locked). A
# COREUTILS_VERSION bump must update every sha256 pin and re-check
# the patches in the same reviewed change; anything else fails
# closed here.
#
# ls/cp (2026-12-27): same no-libselinux problem, worse symptoms.
# Shipped `ls -Z` printed "?" for every file on an enforcing
# system (exit 0), `cp -Z` exited 0 having set nothing, and
# `cp --context=CTX` warned "ignoring --context" and copied
# anyway. getfilecon/setfilecon are getxattr/setxattr of
# security.selinux, so uu_ls/uu_cp get a pure-Rust xattr fallback
# (helpers in the uucore patch, gated on selinuxfs being mounted
# like libselinux's is_selinux_enabled): ls -Z/-l show the real
# context, cp --context=CTX and --preserve=context/-a set/copy
# it, kernel-validated. A bare `cp -Z` asks for the destination's
# *default* context -- a file_contexts/matchpathcon lookup, which
# is libselinux/rsguard territory -- so it now fails closed with
# an explicit error instead of silently leaving the creation
# label. chcon/runcon/getenforce/sestatus/restorecon still need
# a real libselinux (or rsguard) and are not shipped; see
# docs/pure-libc.md SELinux gap.
#
# sort (2026-12-27, patches/uu_sort-0.13.0-gnu-legacy-parallel-
# random.patch): a GNU differential of the shipped sort (271
# cases, docs/pure-libc.md) found silently-wrong results -- a
# lone legacy +POS key was accepted in modern mode, so
# `sort +1n` sorted stdin and silently dropped a file named +1n
# (GNU reads it as a file operand; the +POS1 -POS2 pair is always
# a key), --parallel=999999 hung spawning threads instead of
# clamping, --random-source produced a foldhash permutation
# instead of GNU's md5(salt||key) order, and a write error
# (-o /dev/full) exited 1 instead of GNU's 2. Same pinned-.crate
# pattern: fetch uu_sort, verify sha256, patch, [patch.crates-io].
# md-5 0.11 is already in the pinned lockfile/tree (md5sum), so
# the new uu_sort dependency adds no new crate. Sort's locales
# ride the same OX_PURE_EXTRA_LOCALES mechanism as id/ls/cp
# (sort=... below), for the same registry-scan reason.
set -eu

COREUTILS_VERSION=${COREUTILS_VERSION:-0.13.0}
OUT=${OUT:-output/coreutils}
TARGET=${TARGET:-x86_64-unknown-linux-musl}
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
mkdir -p "$OUT"

if [ "$COREUTILS_VERSION" != "0.13.0" ]; then
    echo "FAIL: COREUTILS_VERSION=$COREUTILS_VERSION has no reviewed" >&2
    echo "local uu_id/uu_ls/uu_cp/uu_sort/uucore patches/sha256" >&2
    echo "pins in packaging/coreutils/build-coreutils.sh; update" >&2
    echo "all (or drop a patch if upstream fixed that applet" >&2
    echo "without libselinux) in the same change as the pin bump." >&2
    exit 1
fi
COREUTILS_CRATE_SHA256=${COREUTILS_CRATE_SHA256:-0c36f1cd46a6a46d40ccfa4fdcabd0beb3097c5abc1c4357d4bbb5a92bb6224e}
UU_ID_CRATE_SHA256=${UU_ID_CRATE_SHA256:-4dc4aed890dfdcff87357074645de11b454f0cb616cfbab113324bbc03b8e2c5}
UU_LS_CRATE_SHA256=${UU_LS_CRATE_SHA256:-a9b575f96c61d07c470056bb8aa415b65a31edba8fa5ca51f325ea5fab090cec}
UU_CP_CRATE_SHA256=${UU_CP_CRATE_SHA256:-0b5bb40f891520c77dceb1acc73865d959dd017c4cad524224873aa7fa17b5f0}
UU_SORT_CRATE_SHA256=${UU_SORT_CRATE_SHA256:-409ec5edf13e9530c66518776c0c68ee1f3b96235d013f2891c9835d7d1df6da}
UUCORE_CRATE_SHA256=${UUCORE_CRATE_SHA256:-90cf14b33aa0368fd2842ef436d8890219dea9be20b2594836f0bba903533cca}

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
patch_file="$script_dir/patches/uu_id-$COREUTILS_VERSION-procfs-context.patch"
ls_patch_file="$script_dir/patches/uu_ls-$COREUTILS_VERSION-selinux-xattr.patch"
cp_patch_file="$script_dir/patches/uu_cp-$COREUTILS_VERSION-selinux-xattr.patch"
sort_patch_file="$script_dir/patches/uu_sort-$COREUTILS_VERSION-gnu-legacy-parallel-random.patch"
uucore_patch_file="$script_dir/patches/uucore-$COREUTILS_VERSION-pure.patch"
for check_patch in "$patch_file" "$ls_patch_file" "$cp_patch_file" "$sort_patch_file" "$uucore_patch_file"; do
    if [ ! -f "$check_patch" ]; then
        echo "FAIL: missing coreutils patch: $check_patch" >&2
        exit 1
    fi
done
if ! command -v patch >/dev/null 2>&1; then
    echo "FAIL: no patch(1) on PATH (needed to apply the local" >&2
    echo "coreutils patches; in a rust:alpine builder: apk add patch)." >&2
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
fetch_crate uu_ls "$COREUTILS_VERSION" "$UU_LS_CRATE_SHA256"
fetch_crate uu_cp "$COREUTILS_VERSION" "$UU_CP_CRATE_SHA256"
fetch_crate uu_sort "$COREUTILS_VERSION" "$UU_SORT_CRATE_SHA256"
fetch_crate uucore "$COREUTILS_VERSION" "$UUCORE_CRATE_SHA256"

rm -rf "$OUT/src-coreutils" "$OUT/src-uu_id" "$OUT/src-uu_ls" \
    "$OUT/src-uu_cp" "$OUT/src-uu_sort" "$OUT/src-uucore" \
    "$OUT/coreutils-$COREUTILS_VERSION" "$OUT/uu_id-$COREUTILS_VERSION" \
    "$OUT/uu_ls-$COREUTILS_VERSION" "$OUT/uu_cp-$COREUTILS_VERSION" \
    "$OUT/uu_sort-$COREUTILS_VERSION" \
    "$OUT/uucore-$COREUTILS_VERSION" "$OUT/root"
tar xzf "$OUT/coreutils-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_id-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_ls-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_cp-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_sort-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uucore-$COREUTILS_VERSION.crate" -C "$OUT"
mv "$OUT/coreutils-$COREUTILS_VERSION" "$OUT/src-coreutils"
mv "$OUT/uu_id-$COREUTILS_VERSION" "$OUT/src-uu_id"
mv "$OUT/uu_ls-$COREUTILS_VERSION" "$OUT/src-uu_ls"
mv "$OUT/uu_cp-$COREUTILS_VERSION" "$OUT/src-uu_cp"
mv "$OUT/uu_sort-$COREUTILS_VERSION" "$OUT/src-uu_sort"
mv "$OUT/uucore-$COREUTILS_VERSION" "$OUT/src-uucore"
(cd "$OUT/src-uu_id" && patch -p1 < "$patch_file")
(cd "$OUT/src-uu_ls" && patch -p1 < "$ls_patch_file")
(cd "$OUT/src-uu_cp" && patch -p1 < "$cp_patch_file")
(cd "$OUT/src-uu_sort" && patch -p1 < "$sort_patch_file")
(cd "$OUT/src-uucore" && patch -p1 < "$uucore_patch_file")
# Absolute paths: cargo resolves [patch] paths relative to the
# manifest, and $OUT may be relative to the caller's cwd.
uu_id_abs=$(CDPATH= cd -- "$OUT/src-uu_id" && pwd)
uu_ls_abs=$(CDPATH= cd -- "$OUT/src-uu_ls" && pwd)
uu_cp_abs=$(CDPATH= cd -- "$OUT/src-uu_cp" && pwd)
uu_sort_abs=$(CDPATH= cd -- "$OUT/src-uu_sort" && pwd)
uucore_abs=$(CDPATH= cd -- "$OUT/src-uucore" && pwd)
{
    echo ""
    echo "# Oxidation Pure local uu_id/uu_ls/uu_cp/uu_sort/uucore"
    echo "# patches; see build-coreutils.sh."
    echo "[patch.crates-io]"
    echo "uu_id = { path = \"$uu_id_abs\" }"
    echo "uu_ls = { path = \"$uu_ls_abs\" }"
    echo "uu_cp = { path = \"$uu_cp_abs\" }"
    echo "uu_sort = { path = \"$uu_sort_abs\" }"
    echo "uucore = { path = \"$uucore_abs\" }"
} >> "$OUT/src-coreutils/Cargo.toml"
# Rewrite only the patched crates' lock entries (source/checksum
# lines, plus uu_sort's md-5 dependency edge to the md-5 0.11
# already in the pinned lockfile), then install --locked against
# the pinned lockfile.
(cd "$OUT/src-coreutils" && cargo update -p uu_id -p uu_ls -p uu_cp -p uu_sort -p uucore)
# uucore's build script embeds the patched applets' locales from
# here (see header); a path-patched applet is not in the registry
# its locale scan walks.
OX_PURE_EXTRA_LOCALES="id=$uu_id_abs/locales;ls=$uu_ls_abs/locales;cp=$uu_cp_abs/locales;sort=$uu_sort_abs/locales"
export OX_PURE_EXTRA_LOCALES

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
