#!/bin/bash
# Build Anaconda product.img (installer branding overlay) from
# installer/anaconda-branding/. See that directory's README.md for the
# mechanism: Anaconda dracut unpacks images/product.img over the
# installer root filesystem before Anaconda starts.
#
# Format is a gzipped newc cpio archive, which dracut's img-lib
# unpack_img accepts directly (no loop mount, no root). The archive
# is reproducible: sorted entries, zeroed mtimes/inodes, gzip -n.
#
# Exit: 0 built and verified, 1 verification failure, 2 usage,
# 3 missing tool.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
src="$repo/installer/anaconda-branding"

usage() {
  cat <<'USAGE'
Usage: scripts/build-anaconda-product-img.sh OUT.img
Packs installer/anaconda-branding/ (except its README.md) into OUT.img
as a gzipped cpio product.img for /images/product.img on the ISO.
Refuses to overwrite an existing OUT.img.
Exit: 0 ok; 1 verification failure; 2 usage; 3 missing tool.
USAGE
}
die() { echo "ERROR: $*" >&2; exit "${2:-1}"; }

case "${1:-}" in -h|--help) usage; exit 0 ;; esac
(( $# == 1 )) || { usage >&2; exit 2; }
out=$1
[[ "$out" == /* ]] || out="$PWD/$out"
for tool in cpio gzip find sort; do
  command -v "$tool" >/dev/null 2>&1 || die "missing tool: $tool" 3
done
[[ -d "$src" ]] || die "branding tree missing: $src"
[[ ! -e "$out" ]] || die "refusing to overwrite existing $out"
[[ -d "$(dirname -- "$out")" ]] || die "output directory does not exist: $(dirname -- "$out")"

# Required branding files; a missing one means the overlay would let
# base-distro branding show through on that surface.
required=(
  .buildstamp
  etc/almalinux-release
  etc/anaconda/profile.d/oxidation.conf
  etc/chrony.conf
  etc/issue
  etc/motd
  usr/lib/os-release
  usr/share/anaconda/pixmaps/oxidation.css
  usr/share/anaconda/pixmaps/redhat.css
  usr/share/anaconda/pixmaps/sidebar-bg.png
  usr/share/anaconda/pixmaps/sidebar-logo.png
  usr/share/anaconda/pixmaps/topbar-bg.png
  usr/share/oxidation/EULA
  usr/share/fonts/google-noto-vf/NotoSansEthiopic[wght].ttf
  usr/share/fonts/google-noto-vf/NotoSansArabic[wght].ttf
  usr/share/fonts/google-noto-vf/NotoSansHebrew[wght].ttf
  usr/share/fonts/google-noto-vf/NotoSansThai[wght].ttf
  usr/share/fonts/google-noto-vf/NotoSansBengali[wght].ttf
  usr/share/fonts/google-noto-vf/NotoSansTamil[wght].ttf
)
for f in "${required[@]}"; do
  [[ -s "$src/$f" ]] || die "branding file missing or empty: installer/anaconda-branding/$f"
done
grep -qx 'Product=Oxidation' "$src/.buildstamp" ||
  die ".buildstamp Product is not Oxidation"
grep -qx 'ID="oxidation"' "$src/usr/lib/os-release" ||
  die "installer os-release ID is not oxidation"
grep -qx 'efi_dir = oxidation' "$src/etc/anaconda/profile.d/oxidation.conf" ||
  die "Anaconda profile efi_dir is not oxidation"
grep -qx 'server time.nrc.ca iburst' "$src/etc/chrony.conf" ||
  die "installer chrony.conf does not use time.nrc.ca"
if grep -qi 'almalinux\|pool.ntp.org' "$src/etc/chrony.conf"; then
  die "installer chrony.conf still references a base-distro NTP pool"
fi
# No base-distro name in visible text. Upstream mirror URLs and the
# GPG key path in the repo definitions are the only allowed mentions:
# they are not installer UI, and rewriting them would break the repos.
if grep -rIn 'AlmaLinux' "$src" --exclude=README.md |
     grep -vE '\.repo:[0-9]+:(mirrorlist=|# baseurl=|gpgkey=)' >/dev/null; then
  die "branding tree contains a visible AlmaLinux reference"
fi

tmp_out=$(mktemp -- "$(dirname -- "$out")/.product-img.XXXXXXXX") ||
  die "cannot create temp file next to $out"
trap 'rm -f -- "$tmp_out"' EXIT
# Pack from inside the tree so paths are ./-relative like lorax
# product.img. README.md documents the tree; it is not installer data.
(cd "$src" && find . -path ./README.md -prune -o -print0 |
   LC_ALL=C sort -z |
   cpio --null --reproducible --owner 0:0 -o -H newc --quiet) |
  gzip -n -9 > "$tmp_out"
[[ -s "$tmp_out" ]] || die "product.img packing produced no output"

# Verify the archive round-trips and carries every required path.
listing=$(gzip -dc -- "$tmp_out" | cpio -it --quiet 2>/dev/null) ||
  die "built product.img does not list as a cpio archive"
for f in "${required[@]}"; do
  # cpio strips the leading ./ from archive member names. Fixed-string
  # match: font filenames contain [wght], which is regex syntax.
  grep -qxF "$f" <<<"$listing" || grep -qxF "./$f" <<<"$listing" ||
    die "product.img is missing $f"
done
if grep -qxE '(\./)?README\.md' <<<"$listing"; then
  die "product.img must not contain the branding README.md"
fi

mv -- "$tmp_out" "$out"
trap - EXIT
echo "Wrote $out (Anaconda product.img branding overlay, $(stat -c %s -- "$out") bytes)"
