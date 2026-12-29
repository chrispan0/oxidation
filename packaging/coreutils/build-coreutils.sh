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
#
# stat/du (2026-12-27, patches/uu_stat-0.13.0-selinux-birth-
# quoting.patch, uu_du-0.13.0-time-validation.patch): a GNU
# differential of uniq/cut/stat/du/date (376 cases,
# docs/pure-libc.md) found stat silently wrong on an enforcing
# system -- %C printed "unsupported for this operating system"
# and the default/terse formats omitted the Context GNU prints,
# %w/%W always claimed birth time unknown (std created() is
# unsupported on Linux; statx stx_btime is not), and %N/terse/
# statfs name quoting diverged from GNU. Same xattr helper as
# ls/cp for the context; no libselinux. du accepted
# --time=birth/creation, which GNU rejects, and printed ???
# for every entry; now rejected like GNU. Their locales ride
# OX_PURE_EXTRA_LOCALES too (stat=/du= below).
#
# date (2026-12-27, patches/uu_date-0.13.0-epoch-max-tz-
# fallback.patch): the same differential's last two date cases.
# `@253402300799` (9999-12-31 23:59:59 UTC) was rejected because
# jiff::Timestamp's maximum is 9999-12-30 22:00 UTC, chosen so any
# offset still lands in the civil range, and parse_datetime's
# extended-year fallback does not run for @-forms; pure @-inputs
# past that maximum now route through the extended-year formatter
# GNU's output needs. And with TZ=Bogus/Zone (or any TZ naming no
# zoneinfo file and no complete POSIX rule) glibc falls back to a
# POSIX rule keeping the leading name at a zero offset, so GNU
# prints `Bogus +0000` for %Z/%z where the system-zone fallback
# printed UTC; uu_date now reproduces glibc's fallback. The same
# patch truncates LMT offset seconds in %z/%:z like GNU (Toronto
# -05:17:32 prints -0517/-05:17, seconds kept only in %::z/%:::z),
# where jiff rendered them in every spelling. Date's locales ride
# OX_PURE_EXTRA_LOCALES too (date= below).
#
# mv/cp preservation (2026-12-29, patches/uu_mv-0.13.0-cross-
# device-preserve.patch plus the backup hunks in the uu_cp
# patch): a broad GNU differential of the shipped coreutils
# (docs/pure-libc.md) found the cross-device mv fallback reset
# every timestamp to the move time, created fifos with a umask
# mode, and expanded sparse files; and cp --backup copied the
# destination to the backup (new mtime) and overwrote it in
# place (old mode/inode kept) where GNU renames it. mv now
# preserves atime/mtime, fifo mode and holes across devices;
# cp backs up by rename. Same pinned-.crate pattern; mv's
# locales ride OX_PURE_EXTRA_LOCALES too (mv= below).
set -eu

COREUTILS_VERSION=${COREUTILS_VERSION:-0.13.0}
OUT=${OUT:-output/coreutils}
TARGET=${TARGET:-x86_64-unknown-linux-musl}
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
mkdir -p "$OUT"

if [ "$COREUTILS_VERSION" != "0.13.0" ]; then
    echo "FAIL: COREUTILS_VERSION=$COREUTILS_VERSION has no reviewed" >&2
    echo "local uu_id/uu_ls/uu_cp/uu_sort/uu_stat/uu_du/uu_date/uu_mv/uucore patches/sha256" >&2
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
UU_STAT_CRATE_SHA256=${UU_STAT_CRATE_SHA256:-75a0bc4028673347c0fc64a123a65e89af112a5daebd8a034de1abdd8efd0999}
UU_DU_CRATE_SHA256=${UU_DU_CRATE_SHA256:-dc60f3fb4007ca7733f63622bdac3416079d700ea0fc6adba562e37e5965c45c}
UU_DATE_CRATE_SHA256=${UU_DATE_CRATE_SHA256:-7a53be18952676bdb7a1c2af8b575982387b0bf21d7cd33e5522feda400ca6dd}
UU_MV_CRATE_SHA256=${UU_MV_CRATE_SHA256:-f5b3d6ecf882d98f56d59aae508d7803774768e2bc83a434bd267ef644a724d3}
UUCORE_CRATE_SHA256=${UUCORE_CRATE_SHA256:-90cf14b33aa0368fd2842ef436d8890219dea9be20b2594836f0bba903533cca}

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
patch_file="$script_dir/patches/uu_id-$COREUTILS_VERSION-procfs-context.patch"
ls_patch_file="$script_dir/patches/uu_ls-$COREUTILS_VERSION-selinux-xattr.patch"
cp_patch_file="$script_dir/patches/uu_cp-$COREUTILS_VERSION-selinux-xattr.patch"
sort_patch_file="$script_dir/patches/uu_sort-$COREUTILS_VERSION-gnu-legacy-parallel-random.patch"
stat_patch_file="$script_dir/patches/uu_stat-$COREUTILS_VERSION-selinux-birth-quoting.patch"
du_patch_file="$script_dir/patches/uu_du-$COREUTILS_VERSION-time-validation.patch"
date_patch_file="$script_dir/patches/uu_date-$COREUTILS_VERSION-epoch-max-tz-fallback.patch"
mv_patch_file="$script_dir/patches/uu_mv-$COREUTILS_VERSION-cross-device-preserve.patch"
uucore_patch_file="$script_dir/patches/uucore-$COREUTILS_VERSION-pure.patch"
for check_patch in "$patch_file" "$ls_patch_file" "$cp_patch_file" "$sort_patch_file" "$stat_patch_file" "$du_patch_file" "$date_patch_file" "$mv_patch_file" "$uucore_patch_file"; do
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
fetch_crate uu_stat "$COREUTILS_VERSION" "$UU_STAT_CRATE_SHA256"
fetch_crate uu_du "$COREUTILS_VERSION" "$UU_DU_CRATE_SHA256"
fetch_crate uu_date "$COREUTILS_VERSION" "$UU_DATE_CRATE_SHA256"
fetch_crate uu_mv "$COREUTILS_VERSION" "$UU_MV_CRATE_SHA256"
fetch_crate uucore "$COREUTILS_VERSION" "$UUCORE_CRATE_SHA256"

rm -rf "$OUT/src-coreutils" "$OUT/src-uu_id" "$OUT/src-uu_ls" \
    "$OUT/src-uu_cp" "$OUT/src-uu_sort" "$OUT/src-uu_stat" \
    "$OUT/src-uu_du" "$OUT/src-uu_date" "$OUT/src-uu_mv" "$OUT/src-uucore" \
    "$OUT/coreutils-$COREUTILS_VERSION" "$OUT/uu_id-$COREUTILS_VERSION" \
    "$OUT/uu_ls-$COREUTILS_VERSION" "$OUT/uu_cp-$COREUTILS_VERSION" \
    "$OUT/uu_sort-$COREUTILS_VERSION" "$OUT/uu_stat-$COREUTILS_VERSION" \
    "$OUT/uu_du-$COREUTILS_VERSION" "$OUT/uu_date-$COREUTILS_VERSION" \
    "$OUT/uu_mv-$COREUTILS_VERSION" \
    "$OUT/uucore-$COREUTILS_VERSION" "$OUT/root"
tar xzf "$OUT/coreutils-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_id-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_ls-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_cp-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_sort-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_stat-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_du-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_date-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uu_mv-$COREUTILS_VERSION.crate" -C "$OUT"
tar xzf "$OUT/uucore-$COREUTILS_VERSION.crate" -C "$OUT"
mv "$OUT/coreutils-$COREUTILS_VERSION" "$OUT/src-coreutils"
mv "$OUT/uu_id-$COREUTILS_VERSION" "$OUT/src-uu_id"
mv "$OUT/uu_ls-$COREUTILS_VERSION" "$OUT/src-uu_ls"
mv "$OUT/uu_cp-$COREUTILS_VERSION" "$OUT/src-uu_cp"
mv "$OUT/uu_sort-$COREUTILS_VERSION" "$OUT/src-uu_sort"
mv "$OUT/uu_stat-$COREUTILS_VERSION" "$OUT/src-uu_stat"
mv "$OUT/uu_du-$COREUTILS_VERSION" "$OUT/src-uu_du"
mv "$OUT/uu_date-$COREUTILS_VERSION" "$OUT/src-uu_date"
mv "$OUT/uu_mv-$COREUTILS_VERSION" "$OUT/src-uu_mv"
mv "$OUT/uucore-$COREUTILS_VERSION" "$OUT/src-uucore"
(cd "$OUT/src-uu_id" && patch -p1 < "$patch_file")
(cd "$OUT/src-uu_ls" && patch -p1 < "$ls_patch_file")
(cd "$OUT/src-uu_cp" && patch -p1 < "$cp_patch_file")
(cd "$OUT/src-uu_sort" && patch -p1 < "$sort_patch_file")
(cd "$OUT/src-uu_stat" && patch -p1 < "$stat_patch_file")
(cd "$OUT/src-uu_du" && patch -p1 < "$du_patch_file")
(cd "$OUT/src-uu_date" && patch -p1 < "$date_patch_file")
(cd "$OUT/src-uu_mv" && patch -p1 < "$mv_patch_file")
(cd "$OUT/src-uucore" && patch -p1 < "$uucore_patch_file")
# Absolute paths: cargo resolves [patch] paths relative to the
# manifest, and $OUT may be relative to the caller's cwd.
uu_id_abs=$(CDPATH= cd -- "$OUT/src-uu_id" && pwd)
uu_ls_abs=$(CDPATH= cd -- "$OUT/src-uu_ls" && pwd)
uu_cp_abs=$(CDPATH= cd -- "$OUT/src-uu_cp" && pwd)
uu_sort_abs=$(CDPATH= cd -- "$OUT/src-uu_sort" && pwd)
uu_stat_abs=$(CDPATH= cd -- "$OUT/src-uu_stat" && pwd)
uu_du_abs=$(CDPATH= cd -- "$OUT/src-uu_du" && pwd)
uu_date_abs=$(CDPATH= cd -- "$OUT/src-uu_date" && pwd)
uu_mv_abs=$(CDPATH= cd -- "$OUT/src-uu_mv" && pwd)
uucore_abs=$(CDPATH= cd -- "$OUT/src-uucore" && pwd)
{
    echo ""
    echo "# Oxidation Pure local uu_id/uu_ls/uu_cp/uu_sort/uu_stat/uu_du/uu_date/uu_mv/uucore"
    echo "# patches; see build-coreutils.sh."
    echo "[patch.crates-io]"
    echo "uu_id = { path = \"$uu_id_abs\" }"
    echo "uu_ls = { path = \"$uu_ls_abs\" }"
    echo "uu_cp = { path = \"$uu_cp_abs\" }"
    echo "uu_sort = { path = \"$uu_sort_abs\" }"
    echo "uu_stat = { path = \"$uu_stat_abs\" }"
    echo "uu_du = { path = \"$uu_du_abs\" }"
    echo "uu_date = { path = \"$uu_date_abs\" }"
    echo "uu_mv = { path = \"$uu_mv_abs\" }"
    echo "uucore = { path = \"$uucore_abs\" }"
} >> "$OUT/src-coreutils/Cargo.toml"
# Rewrite only the patched crates' lock entries (source/checksum
# lines, plus uu_sort's md-5 dependency edge to the md-5 0.11
# already in the pinned lockfile), then install --locked against
# the pinned lockfile.
(cd "$OUT/src-coreutils" && cargo update -p uu_id -p uu_ls -p uu_cp -p uu_sort -p uu_stat -p uu_du -p uu_date -p uu_mv -p uucore)
# uucore's build script embeds the patched applets' locales from
# here (see header); a path-patched applet is not in the registry
# its locale scan walks.
OX_PURE_EXTRA_LOCALES="id=$uu_id_abs/locales;ls=$uu_ls_abs/locales;cp=$uu_cp_abs/locales;sort=$uu_sort_abs/locales;stat=$uu_stat_abs/locales;du=$uu_du_abs/locales;date=$uu_date_abs/locales;mv=$uu_mv_abs/locales"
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
