#!/bin/sh
# Build a keyless Oxidation Pure UEFI ISO (Ventoy-compatible).
# Wraps the ESP tree from scripts/pure-build-vm.sh (OX_PURE_KEYLESS=1)
# into an ISO9660 image with an EFI El Torito boot image via xorriso.
# The ISO boots kernel+initramfs; installation to disk is
# oxidation-pure-install from the booted system. No seed key, no
# console seed, no host key: first boot generates host key on var.
#
# Usage: OX_PURE_OUT=output/pure scripts/pure-build-iso.sh [out.iso]
# Requires: $OX_PURE_OUT/esp.img (kept by pure-build-vm.sh when
# OX_PURE_KEEP_ESP=1) or $OX_PURE_OUT/esp/ tree + grub2-mkstandalone.
set -eu
OUT=${OX_PURE_OUT:-output/pure}
ISO=${1:-$OUT/oxidation-pure.iso}
command -v xorriso >/dev/null || { echo "FAIL: xorriso not found" >&2; exit 1; }
if [ ! -f "$OUT/vmlinuz" ] || [ ! -f "$OUT/initramfs.cpio.zst" ]; then
  echo "FAIL: run OX_PURE_KEYLESS=1 scripts/pure-build-vm.sh first" >&2; exit 1
fi
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT INT TERM
mkdir -p "$STAGE/boot/grub" "$STAGE/EFI/BOOT"
cp "$OUT/vmlinuz" "$STAGE/boot/vmlinuz"
# initrd.zst: ISO9660-safe single-dot name (see pure-build-vm.sh).
# GRUB under Ventoy reads this ISO filesystem, where
# initramfs.cpio.zst is mangled to INITRAMFS_CPIO.ZST and the
# initrd line fails while vmlinuz (no dot) still loads.
cp "$OUT/initramfs.cpio.zst" "$STAGE/boot/initrd.zst"
# Ship grub.cfg on the ISO too: Ventoy GRUB2/loopback mode and
# other loopback booters configfile it from the ISO filesystem.
if [ -f "$OUT/grub.cfg" ]; then
  cp "$OUT/grub.cfg" "$STAGE/boot/grub/grub.cfg"
fi
if [ -f "$OUT/esp/EFI/BOOT/BOOTX64.EFI" ]; then
  cp "$OUT/esp/EFI/BOOT/BOOTX64.EFI" "$STAGE/EFI/BOOT/BOOTX64.EFI"
else
  echo "FAIL: $OUT/esp/EFI/BOOT/BOOTX64.EFI missing (build VM bundle first)" >&2
  exit 1
fi
# EFI boot image: FAT filesystem holding the bootloader.
dd if=/dev/zero of="$STAGE/efi.img" bs=1M count=64 status=none
mkfs.vfat -n OXPURE_EFI "$STAGE/efi.img" >/dev/null
mmd -i "$STAGE/efi.img" ::/EFI ::/EFI/BOOT ::/boot
mcopy -i "$STAGE/efi.img" "$STAGE/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/
mcopy -i "$STAGE/efi.img" "$STAGE/boot/vmlinuz" ::/boot/
mcopy -i "$STAGE/efi.img" "$STAGE/boot/initrd.zst" ::/boot/
xorriso -as mkisofs -iso-level 3 -full-iso9660-filenames \
  -volid OXIDATION_PURE -eltorito-alt-boot -e efi.img \
  -no-emul-boot -output "$ISO" "$STAGE" >/dev/null
echo "ISO: $ISO"
ls -lh "$ISO"
sha256sum "$ISO"
