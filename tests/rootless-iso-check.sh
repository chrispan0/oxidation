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
# Unattended proof install must not bake a proof hostname/NIC profile
# or a sudo dead-end into the installed disk.
if grep -q -- '--hostname=oxidation$' scripts/build-iso-rootless-proof.sh &&
  ! grep -q -- '--hostname=oxidation-proof' scripts/build-iso-rootless-proof.sh &&
  grep -q 'rm -f /etc/NetworkManager/system-connections/\*.nmconnection' scripts/build-iso-rootless-proof.sh &&
  grep -q "oxidation ALL=(ALL) NOPASSWD: ALL" scripts/build-iso-rootless-proof.sh; then
  ok "proof kickstart: hostname oxidation, NIC profile purged, sudo path"
else
  bad "proof kickstart baked hostname/NIC/sudo dead-end"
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

if out=$(scripts/build-iso-rootless-proof.sh --dry-run --interactive-gui --ssh-pubkey-file "$scratch/id.pub" 2>&1) &&
  [[ "$out" == *"rebrand ISO (scripts/rebrand-iso.sh): volume label OXIDATION_1_1_AZURE"* &&
     "$out" == *"/images/product.img Anaconda branding overlay"* ]]; then
  ok "dry-run plans ISO rebrand (volume label, GRUB titles, product.img)"
else
  bad "dry-run rebrand plan"
fi

# Anaconda branding overlay: buildstamp/product identity, sidebar
# artwork, oxidation profile with efi_dir=oxidation, and no visible
# base-distro name (upstream repo URLs are the only allowed mention).
if command -v cpio >/dev/null && command -v gzip >/dev/null; then
  if scripts/build-anaconda-product-img.sh "$scratch/product.img" >/dev/null 2>&1 &&
     listing=$(gzip -dc "$scratch/product.img" | cpio -it --quiet 2>/dev/null) &&
     [[ "$listing" == *".buildstamp"* &&
        "$listing" == *"etc/anaconda/profile.d/oxidation.conf"* &&
        "$listing" == *"usr/share/anaconda/pixmaps/sidebar-logo.png"* &&
        "$listing" == *"usr/share/anaconda/pixmaps/sidebar-bg.png"* &&
        "$listing" != *"README.md"* ]] &&
     gzip -dc "$scratch/product.img" | cpio -i --quiet --to-stdout .buildstamp 2>/dev/null |
       grep -qx 'Product=Oxidation' &&
     gzip -dc "$scratch/product.img" | cpio -i --quiet --to-stdout etc/anaconda/profile.d/oxidation.conf 2>/dev/null |
       grep -qx 'efi_dir = oxidation'; then
    ok "product.img carries Oxidation buildstamp, profile, sidebar artwork"
  else
    bad "product.img contents"
  fi
  scripts/build-anaconda-product-img.sh "$scratch/product.img" >/dev/null 2>&1; rc=$?
  if [[ $rc -eq 1 ]]; then ok "product.img overwrite refused"; else bad "product.img overwrite"; fi
else
  echo "skip product.img tests (cpio/gzip missing)"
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
  # ISO rebrand: volume label, GRUB titles and stage2 LABEL change
  # together, product.img lands in /images, refusals fail closed.
  if command -v cpio >/dev/null; then
    mkdir -p "$scratch/rebrand/EFI/BOOT" "$scratch/rebrand/boot/grub2" \
      "$scratch/rebrand/images"
    cat > "$scratch/rebrand/EFI/BOOT/grub.cfg" <<'GRUB'
set default="0"
search --no-floppy --set=root -l 'AlmaLinux-10-3-x86_64-dvd'
menuentry 'Install AlmaLinux 10.3' --class fedora --class gnu-linux {
	linuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd inst.ks=cdrom:/oxidation.ks
	initrdefi /images/pxeboot/initrd.img
}
menuentry 'Test this media & install Oxidation OS 10.3' --class fedora {
	linuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd rd.live.check
	initrdefi /images/pxeboot/initrd.img
}
menuentry 'Install Oxidation OS 1.0 Azure' --class oxidation {
\tlinuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd
\tinitrdefi /images/pxeboot/initrd.img
}
menuentry 'Rescue an AlmaLinux system' --class fedora {
	linuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd inst.rescue
	initrdefi /images/pxeboot/initrd.img
}
GRUB
    # Legacy BIOS config, as BIB writes it: same old volume label,
    # bare platform-version title ("Oxidation OS 10"). This is the
    # config whose omission broke BIOS/Ventoy-BIOS boots in 1.0 Azure.
    cat > "$scratch/rebrand/boot/grub2/grub.cfg" <<'GRUB'
search --no-floppy --set=root -l 'AlmaLinux-10-3-x86_64-dvd'
menuentry 'Install Oxidation OS 10' --class fedora --class gnu-linux {
	linux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd inst.ks=hd:LABEL=AlmaLinux-10-3-x86_64-dvd:/osbuild.ks quiet
	initrd /images/pxeboot/initrd.img
}
menuentry 'Rescue a Oxidation OS system' --class fedora {
	linux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd inst.rescue
	initrd /images/pxeboot/initrd.img
}
GRUB
    : > "$scratch/rebrand/images/install.img"
    xorriso -as mkisofs -o "$scratch/rebrand-in.iso" -V AlmaLinux-10-3-x86_64-dvd \
      -graft-points "/EFI=$scratch/rebrand/EFI" "/boot=$scratch/rebrand/boot" \
      "/images=$scratch/rebrand/images" >/dev/null 2>&1
    if scripts/rebrand-iso.sh "$scratch/rebrand-in.iso" "$scratch/rebrand-out.iso" >/dev/null 2>&1 &&
       xorriso -indev "$scratch/rebrand-out.iso" -pvd_info 2>/dev/null |
         grep -q 'Volume Id.*OXIDATION_1_1_AZURE' &&
       xorriso -osirrox on -indev "$scratch/rebrand-out.iso" \
         -extract /EFI/BOOT/grub.cfg "$scratch/rebrand-grub.cfg" >/dev/null 2>&1 &&
       grep -q "Install Oxidation OS 1.1 Azure" "$scratch/rebrand-grub.cfg" &&
       grep -q "Rescue an Oxidation OS system" "$scratch/rebrand-grub.cfg" &&
       grep -q "Test this media & install Oxidation OS 1.1 Azure" "$scratch/rebrand-grub.cfg" &&
       ! grep -q "Azure Azure" "$scratch/rebrand-grub.cfg" &&
       ! grep -q "10\.3" "$scratch/rebrand-grub.cfg" &&
       grep -q "LABEL=OXIDATION_1_1_AZURE" "$scratch/rebrand-grub.cfg" &&
       ! grep -qi alma "$scratch/rebrand-grub.cfg" &&
       xorriso -osirrox on -indev "$scratch/rebrand-out.iso" \
         -extract /boot/grub2/grub.cfg "$scratch/rebrand-bios-grub.cfg" >/dev/null 2>&1 &&
       grep -q "Install Oxidation OS 1.1 Azure" "$scratch/rebrand-bios-grub.cfg" &&
       grep -q "Rescue an Oxidation OS system" "$scratch/rebrand-bios-grub.cfg" &&
       grep -q "inst.stage2=hd:LABEL=OXIDATION_1_1_AZURE" "$scratch/rebrand-bios-grub.cfg" &&
       ! grep -q "AlmaLinux-10-3" "$scratch/rebrand-bios-grub.cfg" &&
       ! grep -q "Oxidation OS 10" "$scratch/rebrand-bios-grub.cfg" &&
       xorriso -osirrox on -indev "$scratch/rebrand-out.iso" -find /images -maxdepth 1 -type f 2>/dev/null |
         grep -qx "'/images/product.img'"; then
      ok "rebrand-iso: volume label, EFI+BIOS GRUB titles, LABEL sync, product.img"
    else
      bad "rebrand-iso fixture"
    fi
    scripts/rebrand-iso.sh "$scratch/rebrand-in.iso" "$scratch/rebrand-out.iso" >/dev/null 2>&1; rc=$?
    if [[ $rc -eq 1 ]]; then ok "rebrand overwrite refused"; else bad "rebrand overwrite"; fi
    scripts/rebrand-iso.sh "$scratch/rebrand-in.iso" "$scratch/rebrand-in.iso" >/dev/null 2>&1; rc=$?
    if [[ $rc -eq 2 ]]; then ok "rebrand in==out refused"; else bad "rebrand in==out"; fi
  else
    echo "skip rebrand fixture (cpio missing)"
  fi
else
  echo "skip fixture ISO tests (xorriso/mksquashfs/unsquashfs missing)"
fi
printf 'rootless-iso-check: %d pass, %d fail\n' "$pass" "$fail"
(( fail == 0 ))
