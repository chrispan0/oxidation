#!/bin/bash
# Guards for build-iso-rootless-proof.sh dry-run and live-gui-iso-check.sh.
# No network, no Podman, no QEMU. Fixture ISO only if xorriso+mksquashfs exist.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
pass=0 fail=0
ok() { pass=$((pass+1)); printf 'ok %s\n' "$*"; }
bad() { fail=$((fail+1)); printf 'FAIL %s\n' "$*" >&2; }
scratch=$(mktemp -d "${TMPDIR:-/tmp}/rootless-iso-check.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
ssh-keygen -q -t ed25519 -N '' -C fixture -f "$scratch/id" 2>/dev/null ||
  printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKeyMaterialForTestOnly1234567890 fixture\n' > "$scratch/id.pub"

if out=$(scripts/build-iso-rootless-proof.sh --dry-run --ssh-pubkey-file "$scratch/id.pub" 2>&1) &&
  [[ "$out" == *"rootless-proof-not-bib"* && "$out" == *"ostreecontainer"* ]]; then
  ok "rootless proof dry-run renders plan"
else
  bad "rootless proof dry-run"
fi
if scripts/build-iso-rootless-proof.sh --dry-run >/dev/null 2>&1; then
  bad "missing pubkey accepted"
else
  ok "missing pubkey refused"
fi
printf 'not a key\n' > "$scratch/bad.pub"
if scripts/build-iso-rootless-proof.sh --dry-run --ssh-pubkey-file "$scratch/bad.pub" >/dev/null 2>&1; then
  bad "bad pubkey accepted"
else
  ok "bad pubkey refused"
fi
if out=$(scripts/build-iso-rootless-proof.sh --dry-run --live-gui-args --ssh-pubkey-file "$scratch/id.pub" 2>&1) &&
  [[ "$out" == *"live GUI kernel args on ISO boot entry: yes"* ]]; then
  ok "live-gui-args dry-run"
else
  bad "live-gui-args dry-run"
fi

scripts/live-gui-iso-check.sh "$scratch/missing.iso" >/dev/null 2>&1; rc=$?
if [[ $rc -eq 3 ]]; then ok "missing ISO inconclusive (3)"; else bad "missing ISO exit"; fi

if command -v xorriso >/dev/null && command -v mksquashfs >/dev/null && command -v unsquashfs >/dev/null; then
  make_iso() { # $1=dir $2=with_gui(0/1) $3=append(0/1) $4=out
    mkdir -p "$1/EFI/BOOT" "$1/images" "$1/rootfs"
    if [[ "$3" == 1 ]]; then
      printf 'menuentry x {\n linuxefi /vmlinuz oxidation.live=1 systemd.wants=oxidation-installer-gui.service\n}\n' > "$1/EFI/BOOT/grub.cfg"
    else
      printf 'menuentry x {\n linuxefi /vmlinuz quiet\n}\n' > "$1/EFI/BOOT/grub.cfg"
    fi
    if [[ "$2" == 1 ]]; then
      mkdir -p "$1/rootfs/usr/lib/systemd/system" "$1/rootfs/usr/libexec"
      : > "$1/rootfs/usr/lib/systemd/system/oxidation-installer-gui.service"
      : > "$1/rootfs/usr/libexec/oxidation-installer"
    else
      mkdir -p "$1/rootfs/etc"; : > "$1/rootfs/etc/os-release"
    fi
    mksquashfs "$1/rootfs" "$1/images/install.img" -quiet -noappend >/dev/null
    xorriso -as mkisofs -o "$4" -V FIXTURE -graft-points "/EFI=$1/EFI" "/images=$1/images" >/dev/null 2>&1
  }
  make_iso "$scratch/no-gui" 0 1 "$scratch/no-gui.iso"
  scripts/live-gui-iso-check.sh "$scratch/no-gui.iso" >/dev/null 2>&1; rc=$?
  if [[ $rc -eq 1 ]]; then ok "append without GUI in install.img fails gate (1)"; else bad "no-gui fixture exit"; fi
  make_iso "$scratch/gui" 1 1 "$scratch/gui.iso"
  scripts/live-gui-iso-check.sh "$scratch/gui.iso" >/dev/null 2>&1; rc=$?
  if [[ $rc -eq 0 ]]; then ok "append + GUI in install.img passes gate (0)"; else bad "gui fixture exit"; fi
  make_iso "$scratch/no-append" 1 0 "$scratch/no-append.iso"
  scripts/live-gui-iso-check.sh "$scratch/no-append.iso" >/dev/null 2>&1; rc=$?
  if [[ $rc -eq 1 ]]; then ok "GUI without append fails gate (1)"; else bad "no-append fixture exit"; fi
else
  echo "skip fixture ISO tests (xorriso/mksquashfs/unsquashfs missing)"
fi
printf 'rootless-iso-check: %d pass, %d fail\n' "$pass" "$fail"
(( fail == 0 ))
