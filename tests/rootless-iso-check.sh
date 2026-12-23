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
  [[ "$out" == *"live GUI kernel args on ISO boot entry: yes"* &&
     "$out" == *"inject GUI unit/binary"* &&
     "$out" == *"fail closed unless scripts/live-gui-iso-check.sh passes"* ]]; then
  ok "live-gui-args dry-run plans injection + fail-closed gate"
else
  bad "live-gui-args dry-run"
fi

if out=$(scripts/build-iso-rootless-proof.sh --dry-run --interactive-gui --ssh-pubkey-file "$scratch/id.pub" 2>&1) &&
  [[ "$out" == *"interactive graphical Kickstart"* &&
     "$out" == *"no clearpart/autopart/part/ignoredisk"* &&
     "$out" == *"not a public download"* &&
     "$out" != *"render unattended Kickstart"* ]]; then
  ok "interactive-gui dry-run plans graphical hub, no disk directives"
else
  bad "interactive-gui dry-run"
fi
# The interactive Kickstart/grub rendering itself: graphical, never
# text/clearpart/autopart/poweroff (that is the unattended proof).
if grep -q '^graphical$' scripts/build-iso-rootless-proof.sh &&
  grep -q 'inst.graphical' scripts/build-iso-rootless-proof.sh &&
  grep -q 'disk_directives=none-user-selected' scripts/build-iso-rootless-proof.sh; then
  ok "interactive-gui renders graphical kickstart + inst.graphical"
else
  bad "interactive-gui kickstart rendering"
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
  # install.img injection: exactly the GUI unit+binary added, root-owned
  # with SELinux labels, original files preserved; refusals fail closed.
  mkdir -p "$scratch/inject/root/usr/lib/systemd/system" "$scratch/inject/root/usr/libexec"
  echo base > "$scratch/inject/root/usr/lib/systemd/system/anaconda.service"
  mksquashfs "$scratch/inject/root" "$scratch/inject/install.img" -quiet -noappend -all-root -comp xz >/dev/null
  cp rootfs/usr/lib/systemd/system/oxidation-installer-gui.service "$scratch/inject/unit.service"
  printf '\177ELF fixture binary\n' > "$scratch/inject/installer"
  # grep >/dev/null rather than -q in pipelines: under pipefail, grep -q
  # exiting early can SIGPIPE its producer and fail the pipeline (SC2337).
  # Regression: run the inject under en_US collation when available; its
  # sort order (usr/libexec before usr/lib/systemd) once made the inject
  # script reject its own two intended paths. CI's C.UTF-8 hid it.
  inject_lc=C
  if locale -a 2>/dev/null | grep -iE '^en_US\.utf-?8$' >/dev/null; then
    inject_lc=en_US.UTF-8
  fi
  if env LC_ALL="$inject_lc" scripts/inject-live-gui-install-img.sh "$scratch/inject/install.img" \
       "$scratch/inject/out.img" "$scratch/inject/unit.service" \
       "$scratch/inject/installer" >/dev/null 2>&1 &&
     unsquashfs -ll "$scratch/inject/out.img" 2>/dev/null |
       grep -E '^-rw-r--r-- root/root .*oxidation-installer-gui\.service$' >/dev/null &&
     unsquashfs -ll "$scratch/inject/out.img" 2>/dev/null |
       grep -E '^-rwxr-xr-x root/root .*usr/libexec/oxidation-installer$' >/dev/null &&
     unsquashfs -l "$scratch/inject/out.img" 2>/dev/null |
       grep 'anaconda\.service$' >/dev/null &&
     unsquashfs -pf - "$scratch/inject/out.img" 2>/dev/null |
       grep 'oxidation-installer-gui.service x security.selinux=.*systemd_unit_file_t' >/dev/null &&
     unsquashfs -pf - "$scratch/inject/out.img" 2>/dev/null |
       grep 'usr/libexec/oxidation-installer x security.selinux=.*bin_t' >/dev/null; then
    ok "inject adds root-owned labelled GUI unit+binary, preserves originals"
  else
    bad "inject fixture"
  fi
  scripts/inject-live-gui-install-img.sh "$scratch/inject/out.img" \
    "$scratch/inject/out2.img" "$scratch/inject/unit.service" \
    "$scratch/inject/installer" >/dev/null 2>&1; rc=$?
  if [[ $rc -eq 1 && ! -e "$scratch/inject/out2.img" ]]; then
    ok "double injection refused, no output"
  else
    bad "double injection"
  fi
  scripts/inject-live-gui-install-img.sh "$scratch/inject/install.img" \
    "$scratch/inject/out.img" "$scratch/inject/unit.service" \
    "$scratch/inject/installer" >/dev/null 2>&1; rc=$?
  if [[ $rc -eq 1 ]]; then ok "overwrite refused"; else bad "overwrite"; fi
  printf 'not an elf\n' > "$scratch/inject/badbin"
  scripts/inject-live-gui-install-img.sh "$scratch/inject/install.img" \
    "$scratch/inject/out3.img" "$scratch/inject/unit.service" \
    "$scratch/inject/badbin" >/dev/null 2>&1; rc=$?
  if [[ $rc -eq 1 && ! -e "$scratch/inject/out3.img" ]]; then
    ok "non-ELF binary refused, no output"
  else
    bad "non-ELF binary"
  fi
  cp "$scratch/inject/unit.service" "$scratch/inject/unit with space.service"
  if scripts/inject-live-gui-install-img.sh "$scratch/inject/install.img" \
       "$scratch/inject/out-space.img" "$scratch/inject/unit with space.service" \
       "$scratch/inject/installer" >/dev/null 2>&1 &&
     unsquashfs -l "$scratch/inject/out-space.img" 2>/dev/null |
       grep 'oxidation-installer-gui\.service$' >/dev/null; then
    ok "inject handles unit path with spaces"
  else
    bad "inject unit path with spaces"
  fi
  scripts/inject-live-gui-install-img.sh "$scratch/inject/missing.img" \
    "$scratch/inject/out4.img" "$scratch/inject/unit.service" \
    "$scratch/inject/installer" >/dev/null 2>&1; rc=$?
  if [[ $rc -eq 3 ]]; then ok "missing install.img inconclusive (3)"; else bad "missing install.img exit"; fi
else
  echo "skip fixture ISO tests (xorriso/mksquashfs/unsquashfs missing)"
fi
printf 'rootless-iso-check: %d pass, %d fail\n' "$pass" "$fail"
(( fail == 0 ))
