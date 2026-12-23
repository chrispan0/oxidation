#!/bin/bash
# Rootless (non-sudo) proof ISO builder.
#
# bootc-image-builder refuses rootless Podman ("must be run in rootful
# (not rootless) podman", verified 2026-12-22), so scripts/build-iso.sh
# needs sudo locally or a rootful CI runner. This script is the local
# non-sudo proof route instead: it remasters a checksum-pinned AlmaLinux
# boot ISO with xorriso, embedding the Oxidation image as an OCI layout
# at /container and an unattended Kickstart that installs it via
# ostreecontainer --transport=oci (the same payload layout BIB uses).
#
# Honest limits: this is NOT a bootc-image-builder ISO. It has no
# /.treeinfo, its installer environment is AlmaLinux Anaconda, and it
# proves install/boot of the embedded image only. It does not prove
# the BIB ISO or Secure Boot. With --live-gui-args it also injects
# the GUI unit/binary (taken from the payload image) into Anaconda's
# install.img and refuses to write a manifest unless
# scripts/live-gui-iso-check.sh passes on the built ISO; that is
# structural gate evidence, not proof the GUI starts (the Kickstart
# %pre probe marker on the serial console is the boot evidence).
# The manifest records mode=rootless-proof-not-bib and
# boot_tested=no; pair it with scripts/iso-install-test.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD

usage() {
  cat <<'USAGE'
Usage: scripts/build-iso-rootless-proof.sh [--dry-run] [--live-gui-args]
        [--image IMAGE] [--base-iso FILE] [--output-dir DIR]
        --ssh-pubkey-file FILE
  --image            Local rootless Podman image (default localhost/oxidation:dev)
  --base-iso         AlmaLinux boot ISO to remaster (default: download pinned)
  --output-dir       Default output/rootless-proof
  --ssh-pubkey-file  Public key authorized for user oxidation (required)
  --live-gui-args    Put oxidation.live=1 + systemd.wants GUI args on the ISO
                     boot entry AND inject the GUI unit/binary from the
                     payload image into Anaconda install.img (a kernel
                     append alone cannot start the GUI: install.img is
                     the installer environment, not the payload rootfs).
                     The build fails closed if the live-GUI gate check
                     fails on the finished ISO. A Kickstart %pre probe
                     logs OXIDATION_LIVE_GUI_HTTP=<code> to the serial
                     console. See scripts/inject-live-gui-install-img.sh.
  --dry-run          Validate and print the plan; no network, writes, or Podman.
Env: OX_ALMA_ISO_URL OX_ALMA_ISO_SHA256 OX_XORRISO_BIN
Default base: AlmaLinux-10.3-x86_64-boot.iso, SHA-256 pinned below.
USAGE
}
die() { echo "ERROR: $*" >&2; exit "${2:-1}"; }
dry=0 live_gui_args=0 image=localhost/oxidation:dev base_iso='' outdir='' pubkey_file=''
while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --dry-run) dry=1; shift ;;
    --live-gui-args) live_gui_args=1; shift ;;
    --image|--base-iso|--output-dir|--ssh-pubkey-file)
      [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || die "$1 needs a value" 2
      case "$1" in
        --image) image=$2 ;; --base-iso) base_iso=$2 ;;
        --output-dir) outdir=$2 ;; --ssh-pubkey-file) pubkey_file=$2 ;;
      esac; shift 2 ;;
    *) die "unknown argument: $1" 2 ;;
  esac
done
[[ -n "$pubkey_file" ]] || die "--ssh-pubkey-file is required (no known password is ever shipped)" 2
[[ -f "$pubkey_file" && -r "$pubkey_file" ]] || die "cannot read SSH public key file: $pubkey_file" 2
pubkey=$(cat -- "$pubkey_file")
[[ "$pubkey" != *$'\n'* ]] || die "SSH public key file must contain exactly one key" 2
[[ "$pubkey" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[A-Za-z0-9-]+|sk-ssh-ed25519@openssh\.com)[[:space:]][A-Za-z0-9+/=]+([[:space:]].*)?$ ]] ||
  die "SSH public key does not look like a public key line" 2
command -v ssh-keygen >/dev/null 2>&1 || die "missing required tool: ssh-keygen" 2
key_info=$(ssh-keygen -l -E sha256 -f "$pubkey_file" 2>/dev/null) ||
  die "SSH public key is not a valid OpenSSH public key" 2
read -r _ ssh_key_fingerprint _ <<< "$key_info"
[[ "$ssh_key_fingerprint" =~ ^SHA256:[A-Za-z0-9+/]+$ ]] || die "could not read SSH key fingerprint" 2
command -v ssh-keygen >/dev/null 2>&1 || die "missing required tool: ssh-keygen" 2
key_info=$(ssh-keygen -l -E sha256 -f "$pubkey_file" 2>/dev/null) ||
  die "SSH public key is not a valid OpenSSH public key" 2
read -r _ ssh_key_fingerprint _ <<< "$key_info"
[[ "$ssh_key_fingerprint" =~ ^SHA256:[A-Za-z0-9+/]+$ ]] || die "could not read SSH key fingerprint" 2
outdir=${outdir:-output/rootless-proof}
[[ "$outdir" == /* ]] || outdir="$repo/$outdir"
iso_out="$outdir/oxidation-proof.iso"
alma_url=${OX_ALMA_ISO_URL:-https://repo.almalinux.org/almalinux/10/isos/x86_64/AlmaLinux-10.3-x86_64-boot.iso}
alma_sha=${OX_ALMA_ISO_SHA256:-d842df0dca98a3bf79c84cfcce49505ba7a7f56f03dcb02639b8377410154f4d}
[[ "$alma_sha" =~ ^[0-9a-f]{64}$ ]] || die "OX_ALMA_ISO_SHA256 must be 64 lowercase hex" 2
xorriso_bin=${OX_XORRISO_BIN:-xorriso}

if (( dry )); then
  echo "Dry run: nothing downloaded, written, or built."
  echo "Plan: verify base ISO SHA-256 $alma_sha (${base_iso:-download $alma_url})"
  echo "Plan: skopeo copy containers-storage:$image to OCI layout $outdir/container"
  echo "Plan: render unattended Kickstart (poweroff, ostreecontainer --transport=oci, key-only oxidation user)"
  echo "Plan: remaster with $xorriso_bin -boot_image any replay -> $iso_out"
  echo "Plan: live GUI kernel args on ISO boot entry: $([[ $live_gui_args == 1 ]] && echo yes || echo no)"
  if (( live_gui_args )); then
    echo "Plan: inject GUI unit/binary from $image into Anaconda install.img (scripts/inject-live-gui-install-img.sh)"
    echo "Plan: fail closed unless scripts/live-gui-iso-check.sh passes on $iso_out before writing the manifest"
  fi
  echo "Plan: write $iso_out.sha256 and $outdir/manifest.txt (mode=rootless-proof-not-bib, boot_tested=no)"
  exit 0
fi

for tool in podman skopeo curl python3 sha256sum ssh-keygen "$xorriso_bin"; do
  command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done
if (( live_gui_args )); then
  for tool in unsquashfs mksquashfs; do
    command -v "$tool" >/dev/null 2>&1 ||
      die "missing required tool for --live-gui-args injection: $tool"
  done
  "$repo/scripts/live-gui-check.sh" >/dev/null ||
    die "live GUI wiring check failed; run scripts/live-gui-check.sh for details"
fi
[[ ! -e "$iso_out" ]] || die "refusing to overwrite existing $iso_out"
[[ ! -e "$outdir/container" ]] || die "refusing to reuse existing $outdir/container"
image_id=$(podman image inspect "$image" --format '{{.Id}}' 2>/dev/null) ||
  die "image $image not in rootless Podman storage; build it first (scripts/build-image.sh)"
mkdir -p -- "$outdir"
if [[ -z "$base_iso" ]]; then
  base_iso="$outdir/AlmaLinux-boot.iso"
  if [[ ! -f "$base_iso" ]]; then
    echo "Downloading $alma_url"
    curl -fL --retry 3 -o "$base_iso.part" "$alma_url"
    mv -- "$base_iso.part" "$base_iso"
  fi
fi
[[ -f "$base_iso" && -s "$base_iso" ]] || die "base ISO missing or empty: $base_iso"
echo "$alma_sha  $base_iso" | sha256sum -c - >/dev/null ||
  die "base ISO SHA-256 does not match pinned $alma_sha (set OX_ALMA_ISO_SHA256 only for a reviewed base)"

echo "Exporting $image ($image_id) as OCI layout"
skopeo copy "containers-storage:$image" "oci:$outdir/container:proof" >/dev/null
cat > "$outdir/oxidation.ks" <<KS
text
eula --agreed
lang en_US.UTF-8
timezone UTC
network --bootproto=dhcp --device=link --activate --hostname=oxidation-proof
rootpw --lock
user --name=oxidation --groups=wheel --lock
sshkey --username=oxidation "$pubkey"
firewall --enabled --service=ssh --service=cockpit
selinux --enforcing
services --enabled=sshd,firewalld,cockpit.socket
ostreecontainer --url=/run/install/repo/container --transport=oci --no-signature-verification
ignoredisk --only-use=vda
clearpart --all --initlabel --disklabel=gpt --drives=vda
bootloader --boot-drive=vda --append="console=tty0 console=ttyS0,115200"
part /boot/efi --fstype=efi --size=512 --ondisk=vda
part /boot --fstype=ext4 --size=1024 --ondisk=vda
part / --fstype=xfs --size=1024 --grow --ondisk=vda
poweroff
KS
if (( live_gui_args )); then
  # Boot evidence probe: %pre runs in the installer environment, where
  # the injected GUI should already be answering on loopback. Log the
  # result to the serial console; never block the install on it.
  cat >> "$outdir/oxidation.ks" <<'PRE'
%pre --log=/tmp/oxidation-live-gui-probe.log
code=000
for i in $(seq 1 30); do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:7878/ || echo 000)
  [ "$code" = 200 ] && break
  sleep 2
done
echo "OXIDATION_LIVE_GUI_HTTP=$code" > /dev/ttyS0
if [ "$code" != 200 ]; then
  systemctl status oxidation-installer-gui.service --no-pager > /dev/ttyS0 2>&1 || true
  journalctl -u oxidation-installer-gui.service --no-pager -n 30 > /dev/ttyS0 2>&1 || true
fi
%end
PRE
fi
extract="$outdir/iso-extract"
mkdir -p -- "$extract"
"$xorriso_bin" -osirrox on -indev "$base_iso" \
  -extract /EFI/BOOT/grub.cfg "$extract/grub.cfg" >/dev/null 2>&1 ||
  die "could not extract /EFI/BOOT/grub.cfg from base ISO"
LIVE_GUI_ARGS=$live_gui_args python3 - "$extract/grub.cfg" <<'PY'
import os, sys
from pathlib import Path
p = Path(sys.argv[1])
extra = " inst.ks=cdrom:/oxidation.ks inst.text console=tty0 console=ttyS0,115200"
if os.environ.get("LIVE_GUI_ARGS") == "1":
    extra += " oxidation.live=1 systemd.wants=oxidation-installer-gui.service"
lines = []
for line in p.read_text().splitlines():
    if "linuxefi" in line:
        line = line.replace(" quiet", "").replace(" rhgb", "") + extra
    lines.append(line)
text = "\n".join(lines) + "\n"
text = text.replace('set default="1"', 'set default="0"')
text = text.replace("set timeout=60", "set timeout=5")
p.write_text(text)
PY
install_img_map=()
if (( live_gui_args )); then
  # Take the unit and binary from the payload image itself, so the
  # installer environment runs exactly what the installed system ships.
  gui_dir="$outdir/live-gui"
  mkdir -p -- "$gui_dir"
  cid=$(podman create "$image") || die "podman create $image failed"
  trap 'podman rm -f "$cid" >/dev/null 2>&1 || true' EXIT
  podman cp "$cid:/usr/lib/systemd/system/oxidation-installer-gui.service" "$gui_dir/unit.service" ||
    die "payload image has no oxidation-installer-gui.service"
  podman cp "$cid:/usr/libexec/oxidation-installer" "$gui_dir/oxidation-installer" ||
    die "payload image has no /usr/libexec/oxidation-installer"
  podman rm "$cid" >/dev/null; trap - EXIT
  "$xorriso_bin" -osirrox on -indev "$base_iso" \
    -extract /images/install.img "$gui_dir/install.img" >/dev/null 2>&1 ||
    die "could not extract /images/install.img from base ISO"
  "$repo/scripts/inject-live-gui-install-img.sh" \
    "$gui_dir/install.img" "$gui_dir/install-injected.img" \
    "$gui_dir/unit.service" "$gui_dir/oxidation-installer" ||
    die "GUI injection into install.img failed"
  install_img_map=(-map "$gui_dir/install-injected.img" /images/install.img)
fi
echo "Remastering proof ISO (no sudo)"
"$xorriso_bin" -indev "$base_iso" -outdev "$iso_out" \
  -boot_image any replay \
  -map "$outdir/oxidation.ks" /oxidation.ks \
  -map "$outdir/container" /container \
  -map "$extract/grub.cfg" /EFI/BOOT/grub.cfg \
  "${install_img_map[@]}" \
  -commit >/dev/null
[[ -s "$iso_out" ]] || die "xorriso produced no ISO"
if (( live_gui_args )); then
  # Fail closed: no manifest/checksum for an ISO whose live GUI gate
  # does not pass, so it cannot be mistaken for gate evidence.
  "$repo/scripts/live-gui-iso-check.sh" "$iso_out" ||
    die "live GUI gate failed on $iso_out; ISO kept without manifest/checksum"
fi
(cd -- "$outdir" && sha256sum oxidation-proof.iso > oxidation-proof.iso.sha256)
iso_sha=$(awk '{print $1}' "$outdir/oxidation-proof.iso.sha256")
[[ "$iso_sha" =~ ^[0-9a-f]{64}$ ]] || die "cannot record ISO checksum"
iso_size=$(stat -c %s -- "$iso_out") || die "cannot record ISO size"
[[ "$iso_size" =~ ^[1-9][0-9]*$ ]] || die "cannot record ISO size"
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) || die "cannot record timestamp"
git_rev=$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)
{
  echo "mode=rootless-proof-not-bib"
  echo "image=$image"
  echo "image_id=$image_id"
  echo "arch=amd64"
  echo "format=anaconda-iso"
  echo "base_iso_sha256=$alma_sha"
  echo "git_rev=$git_rev"
  echo "built_utc=$built_utc"
  echo "sha256=$iso_sha"
  echo "size_bytes=$iso_size"
  echo "ssh_key_embedded=yes"
  echo "ssh_key_fingerprint=$ssh_key_fingerprint"
  echo "live_gui_args=$([[ $live_gui_args == 1 ]] && echo yes || echo no)"
  if (( live_gui_args )); then
    echo "live_gui_install_img=injected-from-payload-image"
    echo "live_gui_gate=pass"
  fi
  echo "boot_tested=no"
} > "$outdir/manifest.txt"
ls -lh -- "$iso_out"
echo "Wrote $iso_out (rootless proof ISO, not BIB; boot_tested=no)"
echo "Next: scripts/iso-install-test.sh --key <private-key> $iso_out"
