#!/bin/bash
# Rebrand an Anaconda installer ISO to Oxidation OS: volume label,
# GRUB menu titles, and the Anaconda product.img branding overlay
# (installer/anaconda-branding/). Works on the rootless remastered ISO
# and on a bootc-image-builder ISO; both are Anaconda ISOs with
# /EFI/BOOT/grub.cfg, /boot/grub2/grub.cfg (legacy BIOS) and
# /images/install.img. Every boot config must be rewritten: the
# 1.0 Azure ISO shipped with only the EFI config rebranded, so BIOS
# boots searched the old volume label and died missing inst.stage2.
#
# The volume label, the GRUB search label and inst.stage2=hd:LABEL=
# must change together or Anaconda cannot find its stage2. This
# script reads the current volume id, rewrites every occurrence of it
# in grub.cfg (and isolinux.cfg when present) to the Oxidation label,
# renames base-distro menu entries, maps product.img to
# /images/product.img, and verifies the result before writing OUT.
# Any failure deletes the partial output: a half-rebranded ISO must
# never be mistaken for a branded one.
#
# Honest limits: .discinfo/.treeinfo and the payload image are not
# rewritten here (payload identity is the Containerfile's job), and
# the media-check menu entry still relies on the implanted checksum,
# which any remaster invalidates; that predates this script.
#
# Exit: 0 rebranded and verified, 1 failure, 2 usage, 3 missing tool.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD

usage() {
  cat <<'USAGE'
Usage: scripts/rebrand-iso.sh IN.iso OUT.iso
Rebrands IN.iso to Oxidation OS 1.1 Azure: ISO volume label
OXIDATION_1_1_AZURE, GRUB/isolinux menu titles, and
/images/product.img (Anaconda branding overlay). OUT.iso must not
exist and must differ from IN.iso. Boot image layout is replayed
unchanged. Env: OX_XORRISO_BIN OX_ISO_VOLUME_ID
Exit: 0 ok; 1 failure; 2 usage; 3 missing tool.
USAGE
}
die() { echo "ERROR: $*" >&2; exit "${2:-1}"; }

case "${1:-}" in -h|--help) usage; exit 0 ;; esac
(( $# == 2 )) || { usage >&2; exit 2; }
in_iso=$1 out_iso=$2
[[ "$in_iso" == /* ]] || in_iso="$PWD/$in_iso"
[[ "$out_iso" == /* ]] || out_iso="$PWD/$out_iso"
[[ "$in_iso" != "$out_iso" ]] || die "input and output ISO must differ" 2
[[ -f "$in_iso" && -s "$in_iso" ]] || die "input ISO missing or empty: $in_iso"
[[ ! -e "$out_iso" ]] || die "refusing to overwrite existing $out_iso"
[[ -d "$(dirname -- "$out_iso")" ]] || die "output directory does not exist: $(dirname -- "$out_iso")"
xorriso_bin=${OX_XORRISO_BIN:-xorriso}
volume_id=${OX_ISO_VOLUME_ID:-OXIDATION_1_1_AZURE}
# ISO9660 volume ids: at most 32 chars; keep to the portable set so
# LABEL= lookups and Ventoy display behave everywhere.
[[ "$volume_id" =~ ^[A-Z0-9_]{1,32}$ ]] ||
  die "OX_ISO_VOLUME_ID must be 1-32 chars of A-Z, 0-9, _: $volume_id" 2
for tool in "$xorriso_bin" python3; do
  command -v "$tool" >/dev/null 2>&1 || die "missing tool: $tool" 3
done

scratch=$(mktemp -d "${TMPDIR:-/tmp}/oxidation-rebrand-iso.XXXXXXXX") ||
  die "cannot create scratch directory"
tmp_out=""
cleanup() {
  rm -rf -- "$scratch"
  [[ -n "${tmp_out:-}" ]] && rm -f -- "$tmp_out"
  true
}
trap cleanup EXIT

# Current volume id: grub.cfg references it for stage2 lookup.
old_volume_id=$("$xorriso_bin" -indev "$in_iso" -pvd_info 2>/dev/null |
  sed -n 's/^Volume Id[[:space:]]*:[[:space:]]*//p' | head -n 1)
[[ -n "$old_volume_id" ]] || die "cannot read ISO volume id from $in_iso"

# Extract the boot configs that carry visible titles / label refs.
"$xorriso_bin" -osirrox on -indev "$in_iso" \
  -extract /EFI/BOOT/grub.cfg "$scratch/grub.cfg" >/dev/null 2>&1 ||
  die "ISO has no /EFI/BOOT/grub.cfg; not an Anaconda UEFI ISO?"
have_isolinux=0
if "$xorriso_bin" -osirrox on -indev "$in_iso" \
     -extract /isolinux/isolinux.cfg "$scratch/isolinux.cfg" >/dev/null 2>&1; then
  have_isolinux=1
fi
# Legacy BIOS GRUB config. BIB ISOs carry it next to the EFI one and
# it references the same volume label for inst.stage2/inst.ks, so it
# must be rewritten and verified exactly like the EFI config.
have_bios_grub=0
if "$xorriso_bin" -osirrox on -indev "$in_iso" \
     -extract /boot/grub2/grub.cfg "$scratch/bios-grub.cfg" >/dev/null 2>&1; then
  have_bios_grub=1
fi

# Rewrite titles and label references. Menu entries are renamed by
# pattern, not by exact base-distro string, so a base version bump
# does not silently leak its name back into the boot menu.
boot_configs=("$scratch/grub.cfg")
[[ $have_bios_grub == 1 ]] && boot_configs+=("$scratch/bios-grub.cfg")
[[ $have_isolinux == 1 ]] && boot_configs+=("$scratch/isolinux.cfg")
OLD_VOLUME_ID=$old_volume_id NEW_VOLUME_ID=$volume_id python3 - \
  "${boot_configs[@]}" <<'PY'
import os, re, sys
from pathlib import Path

old_label = os.environ["OLD_VOLUME_ID"]
new_label = os.environ["NEW_VOLUME_ID"]
for name in sys.argv[1:]:
    p = Path(name)
    text = p.read_text()
    # Stage2 lookup must follow the volume label change.
    if old_label != new_label:
        text = text.replace(old_label, new_label)
    # Visible menu titles (GRUB menuentry/submenu, isolinux menu label).
    text = re.sub(r"Install AlmaLinux [0-9.]+", "Install Oxidation OS 1.1 Azure", text)
    text = re.sub(r"install AlmaLinux [0-9.]+", "install Oxidation OS 1.1 Azure", text)
    text = text.replace("Rescue an AlmaLinux system", "Rescue an Oxidation OS system")
    text = text.replace("AlmaLinux", "Oxidation OS")
    # BIB titles carry the payload VERSION_ID ("Install Oxidation OS
    # 10.3" on pre-branding payloads, bare "10" once VERSION_ID became
    # the EL platform version, "1.0.0" in display strings); normalize
    # every Oxidation title to the release name so no base version
    # leaks. The bare-integer form is what shipped in 1.0 Azure.
    # Negative lookahead keeps rebranding idempotent: an already
    # branded "Oxidation OS 1.1 Azure" title must not become
    # "Oxidation OS 1.1 Azure Azure" on a second pass.
    text = re.sub(r"Oxidation OS [0-9]+(\.[0-9]+)* Azure",
                  "Oxidation OS 1.1 Azure", text)
    text = re.sub(r"Oxidation OS [0-9]+(\.[0-9]+)*(?! Azure)",
                  "Oxidation OS 1.1 Azure", text)
    text = text.replace("Oxidation OS 1.1 Azure Azure",
                        "Oxidation OS 1.1 Azure")
    text = text.replace("Rescue a Oxidation OS system",
                        "Rescue an Oxidation OS system")
    # GRUB theme icon class for the base distro; Oxidation has no
    # theme icons, the class name is the only visible trace in config.
    text = text.replace("--class fedora", "--class oxidation")
    p.write_text(text)
    if "alma" in text.lower():
        sys.exit(f"base-distro reference remains in {name}")
PY

"$repo/scripts/build-anaconda-product-img.sh" "$scratch/product.img" >/dev/null ||
  die "product.img build failed"

tmp_out=$(mktemp -- "$(dirname -- "$out_iso")/.rebranded-iso.XXXXXXXX") ||
  die "cannot create temp file next to $out_iso"
rm -f -- "$tmp_out"
map_args=(
  -map "$scratch/grub.cfg" /EFI/BOOT/grub.cfg
  -map "$scratch/product.img" /images/product.img
)
if (( have_bios_grub )); then
  map_args+=(-map "$scratch/bios-grub.cfg" /boot/grub2/grub.cfg)
fi
if (( have_isolinux )); then
  map_args+=(-map "$scratch/isolinux.cfg" /isolinux/isolinux.cfg)
fi
"$xorriso_bin" -indev "$in_iso" -outdev "$tmp_out" \
  -boot_image any replay \
  -volid "$volume_id" \
  "${map_args[@]}" \
  -commit >/dev/null 2>&1 ||
  die "xorriso remaster failed; no output written"
[[ -s "$tmp_out" ]] || die "xorriso produced no ISO"

# Verify before publishing OUT: volume label, every boot config's
# titles/label refs, and the branding overlay present. Fail closed,
# partial deleted.
new_volume_id=$("$xorriso_bin" -indev "$tmp_out" -pvd_info 2>/dev/null |
  sed -n 's/^Volume Id[[:space:]]*:[[:space:]]*//p' | head -n 1)
[[ "$new_volume_id" == "$volume_id" ]] ||
  die "rebranded ISO volume id is ${new_volume_id:-unknown}, expected $volume_id"
verify_configs=("/EFI/BOOT/grub.cfg")
(( have_bios_grub )) && verify_configs+=("/boot/grub2/grub.cfg")
(( have_isolinux )) && verify_configs+=("/isolinux/isolinux.cfg")
for cfg in "${verify_configs[@]}"; do
  "$xorriso_bin" -osirrox on -indev "$tmp_out" \
    -extract "$cfg" "$scratch/verify.cfg" >/dev/null 2>&1 ||
    die "cannot re-read $cfg from rebranded ISO"
  if grep -qi 'alma' "$scratch/verify.cfg"; then
    die "rebranded $cfg still contains a base-distro reference"
  fi
  if [[ "$old_volume_id" != "$volume_id" ]] &&
     grep -qF "$old_volume_id" "$scratch/verify.cfg"; then
    die "rebranded $cfg still references old volume label $old_volume_id"
  fi
  grep -q "Install Oxidation OS 1.1 Azure" "$scratch/verify.cfg" ||
    die "rebranded $cfg has no 'Install Oxidation OS 1.1 Azure' entry"
  if grep -q 'LABEL=' "$scratch/verify.cfg" &&
     ! grep -q "LABEL=$volume_id" "$scratch/verify.cfg"; then
    die "$cfg LABEL= does not match the new volume id $volume_id"
  fi
done
"$xorriso_bin" -osirrox on -indev "$tmp_out" -find /images -maxdepth 1 -type f 2>/dev/null |
  grep -qx "'/images/product.img'" ||
  die "rebranded ISO is missing /images/product.img"

mv -- "$tmp_out" "$out_iso"
tmp_out=""
echo "Rebranded $out_iso (volume id $volume_id, was $old_volume_id; Anaconda product.img overlay added)"
