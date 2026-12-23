#!/bin/bash
# Live GUI gate check for a built ISO.
#
# The GUI can only start in the ISO boot environment if BOTH hold:
#   1. the ISO boot entry carries oxidation.live=1 and
#      systemd.wants=oxidation-installer-gui.service, and
#   2. Anaconda's /images/install.img actually contains the GUI unit
#      and /usr/libexec/oxidation-installer binary.
# The Anaconda environment is not the payload root filesystem, so (2)
# is the leg that decides whether a kernel-append-only approach can
# ever work. Verified 2026-12-22 on a rootless proof ISO remastered
# from AlmaLinux 10.3 boot ISO: install.img had no Oxidation files.
#
# Exit: 0 gate met, 1 gate not met (evidence readable), 2 usage,
# 3 inconclusive (ISO parts missing/unreadable or tools absent).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

usage() {
  cat <<'USAGE'
Usage: scripts/live-gui-iso-check.sh [install.iso]
Default ISO: output/bootiso/install.iso
Env: OX_XORRISO_BIN OX_UNSQUASHFS_BIN
Exit: 0 live GUI gate met; 1 gate not met; 2 usage; 3 inconclusive.
USAGE
}
iso=${1:-output/bootiso/install.iso}
case "$iso" in -h|--help) usage; exit 0 ;; -*) echo "unknown argument: $iso" >&2; exit 2 ;; esac
(( $# <= 1 )) || { usage >&2; exit 2; }
[[ "$iso" == /* ]] || iso="$PWD/$iso"
[[ -f "$iso" && -s "$iso" ]] || { echo "INCONCLUSIVE: ISO missing or empty: $iso" >&2; exit 3; }
xorriso_bin=${OX_XORRISO_BIN:-xorriso}
unsquashfs_bin=${OX_UNSQUASHFS_BIN:-unsquashfs}
for tool in "$xorriso_bin" "$unsquashfs_bin"; do
  command -v "$tool" >/dev/null 2>&1 || { echo "INCONCLUSIVE: missing tool: $tool" >&2; exit 3; }
done
scratch=$(mktemp -d "${TMPDIR:-/tmp}/live-gui-iso-check.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

# grep >/dev/null rather than -q in pipelines: under pipefail, grep -q
# exiting early can SIGPIPE its producer and fail the pipeline (SC2337).
append_ok=no
if "$xorriso_bin" -osirrox on -indev "$iso" \
     -extract /EFI/BOOT/grub.cfg "$scratch/grub.cfg" >/dev/null 2>&1 &&
   grep -E 'linuxefi' "$scratch/grub.cfg" | grep -E '(^|[[:space:]])oxidation\.live=1([[:space:]]|$)' >/dev/null &&
   grep -E 'linuxefi' "$scratch/grub.cfg" | grep -E '(^|[[:space:]])systemd\.wants=oxidation-installer-gui\.service([[:space:]]|$)' >/dev/null &&
   awk '/linuxefi/ && /(^|[[:space:]])oxidation\.live=1([[:space:]]|$)/ && /(^|[[:space:]])systemd\.wants=oxidation-installer-gui\.service([[:space:]]|$)/ {found=1} END{exit !found}' "$scratch/grub.cfg"; then
  append_ok=yes
fi
echo "iso_boot_append=$append_ok (oxidation.live=1 + systemd.wants on a linuxefi entry)"

if ! "$xorriso_bin" -osirrox on -indev "$iso" \
       -extract /images/install.img "$scratch/install.img" >/dev/null 2>&1 ||
   [[ ! -s "$scratch/install.img" ]]; then
  echo "INCONCLUSIVE: no readable /images/install.img in ISO" >&2
  exit 3
fi
listing=$("$unsquashfs_bin" -l "$scratch/install.img" 2>/dev/null) || {
  echo "INCONCLUSIVE: unsquashfs could not list install.img" >&2; exit 3; }
unit_ok=no bin_ok=no
grep -Eq '(^|/)usr/lib/systemd/system/oxidation-installer-gui\.service$' <<< "$listing" && unit_ok=yes
grep -Eq '(^|/)usr/libexec/oxidation-installer$' <<< "$listing" && bin_ok=yes
echo "install_img_gui_unit=$unit_ok install_img_installer_binary=$bin_ok"

if [[ "$append_ok" == yes && "$unit_ok" == yes && "$bin_ok" == yes ]]; then
  echo "PASS: live GUI gate met for $iso (boot test still required to prove it starts)"
  exit 0
fi
echo "FAIL: live GUI gate not met for $iso" >&2
if [[ "$unit_ok" == no || "$bin_ok" == no ]]; then
  echo "Anaconda install.img lacks the GUI unit/binary, so a kernel append alone cannot start the GUI in the ISO boot environment. Needs a live rootfs ISO or GUI injection into install.img." >&2
fi
[[ "$append_ok" == yes ]] || echo "ISO boot entry lacks oxidation.live=1 / systemd.wants GUI args." >&2
exit 1
