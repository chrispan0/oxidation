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
# the BIB ISO, Secure Boot, or the live GUI. The manifest records
# mode=rootless-proof-not-bib and boot_tested=no; pair it with
# scripts/iso-install-test.sh for install+boot evidence.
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
  --live-gui-args    Also put oxidation.live=1 + systemd.wants GUI args on the
                     ISO boot entry, for live-GUI gate evidence. The GUI unit
                     is not in Anaconda install.img, so this alone cannot
                     start the GUI; see scripts/live-gui-iso-check.sh.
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
  echo "Plan: write $iso_out.sha256 and $outdir/manifest.txt (mode=rootless-proof-not-bib, boot_tested=no)"
  exit 0
fi

for tool in podman skopeo curl python3 sha256sum ssh-keygen "$xorriso_bin"; do
  command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done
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
echo "Remastering proof ISO (no sudo)"
"$xorriso_bin" -indev "$base_iso" -outdev "$iso_out" \
  -boot_image any replay \
  -map "$outdir/oxidation.ks" /oxidation.ks \
  -map "$outdir/container" /container \
  -map "$extract/grub.cfg" /EFI/BOOT/grub.cfg \
  -commit >/dev/null
[[ -s "$iso_out" ]] || die "xorriso produced no ISO"
(cd -- "$outdir" && sha256sum oxidation-proof.iso > oxidation-proof.iso.sha256)
iso_sha=$(awk '{print $1}' "$outdir/oxidation-proof.iso.sha256")
{
  echo "mode=rootless-proof-not-bib"
  echo "image=$image"
  echo "image_id=$image_id"
  echo "base_iso_sha256=$alma_sha"
  echo "git_rev=$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "sha256=$iso_sha"
  echo "size_bytes=$(stat -c %s -- "$iso_out")"
  echo "ssh_key_fingerprint=$(ssh-keygen -lf "$pubkey_file" | awk '{print $2}')"
  echo "live_gui_args=$([[ $live_gui_args == 1 ]] && echo yes || echo no)"
  echo "boot_tested=no"
} > "$outdir/manifest.txt"
ls -lh -- "$iso_out"
echo "Wrote $iso_out (rootless proof ISO, not BIB; boot_tested=no)"
echo "Next: scripts/iso-install-test.sh --key <private-key> $iso_out"
