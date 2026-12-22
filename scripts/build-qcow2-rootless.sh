#!/bin/bash
# Rootless (non-sudo) qcow2 boot proof.
#
# bootc-image-builder and `bootc install` both refuse rootless Podman
# (verified 2026-12-22: BIB "must be run in rootful (not rootless)
# podman"; bootc "must be run in the root user namespace"), and
# fuse2fs targets are rejected ("Unknown filesystem: fuse.ext4").
# So the local non-sudo qcow2 route is: build the rootless proof ISO
# (scripts/build-iso-rootless-proof.sh), unattended-install it onto a
# fresh qcow2 target in QEMU (scripts/iso-install-test.sh, which
# already boot-probes the installed disk over key-only SSH), then
# boot-test that qcow2 standalone (scripts/boot-test.sh --check).
#
# Honest limits: this qcow2 is installer-produced, NOT
# bootc-image-builder output. It proves the embedded Oxidation image
# installs and boots from qcow2 without sudo; it does not prove the
# BIB qcow2 artifact. The manifest records
# mode=rootless-iso-install-not-bib. A throwaway SSH key is embedded
# for the login probe: test artifact, do not publish.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  cat <<'USAGE'
Usage: scripts/build-qcow2-rootless.sh [--dry-run] [--image IMAGE]
        [--output-dir DIR] [--base-iso FILE]
  --image       Local rootless Podman image (default localhost/oxidation:dev)
  --output-dir  Default output/qcow2-rootless
  --base-iso    AlmaLinux boot ISO for the proof ISO (default: pinned download;
                pass output/w29-rootless/AlmaLinux-10.3-x86_64-boot.iso to reuse)
  --dry-run     Print the plan; write and run nothing.
Env: OX_SSH_PORT (2223) OX_COCKPIT_PORT (9091)
USAGE
}
dry=0 image=localhost/oxidation:dev outdir=output/qcow2-rootless base_iso=
while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --dry-run) dry=1; shift ;;
    --image|--output-dir|--base-iso)
      [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: $1 needs a value" >&2; exit 2; }
      case "$1" in
        --image) image=$2 ;; --output-dir) outdir=$2 ;; --base-iso) base_iso=$2 ;;
      esac; shift 2 ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ $EUID -ne 0 ]] || { echo "ERROR: run without sudo; rootful route is scripts/build-qcow2.sh" >&2; exit 2; }

disk="$outdir/disk.qcow2"
if (( dry )); then
  echo "Dry run: would build rootless proof ISO from $image,"
  echo "  unattended-install onto fresh $disk in QEMU (key-only SSH probe),"
  echo "  then scripts/boot-test.sh --check $disk and write manifest.txt"
  echo "  mode=rootless-iso-install-not-bib. Nothing written or run."
  exit 0
fi
[[ ! -e "$disk" ]] || { echo "ERROR: $disk exists; move it aside first (never overwritten)" >&2; exit 2; }
mkdir -p "$outdir"
key="$outdir/throwaway-key"
[[ -f "$key" ]] || ssh-keygen -q -t ed25519 -N '' -f "$key"
chmod 600 "$key"

iso_args=(--image "$image" --output-dir "$outdir/iso" --ssh-pubkey-file "$key.pub")
[[ -n "$base_iso" ]] && iso_args+=(--base-iso "$base_iso")
scripts/build-iso-rootless-proof.sh "${iso_args[@]}"
iso=$(find "$outdir/iso" -maxdepth 1 -name '*.iso' | head -1)
[[ -n "$iso" ]] || { echo "ERROR: proof ISO not found under $outdir/iso" >&2; exit 1; }

OX_SSH_PORT="${OX_SSH_PORT:-2223}" OX_COCKPIT_PORT="${OX_COCKPIT_PORT:-9091}" \
  scripts/iso-install-test.sh --target "$disk" --keep-target \
  --log-dir "$outdir/install-test" --key "$key" "$iso"

# Standalone boot of the produced qcow2 (snapshot=on, artifact unchanged).
OX_SSH_PORT="${OX_SSH_PORT:-2223}" OX_COCKPIT_PORT="${OX_COCKPIT_PORT:-9091}" \
  scripts/boot-test.sh --check --timeout 300 --log "$outdir/boot-test-serial.log" "$disk"

qemu-img check "$disk"
(cd "$outdir" && sha256sum disk.qcow2 > disk.qcow2.sha256)
{
  echo "image=$image"
  echo "mode=rootless-iso-install-not-bib"
  echo "format=qcow2"
  echo "sha256=$(awk '{print $1}' "$outdir/disk.qcow2.sha256")"
  echo "size_bytes=$(stat -c %s "$disk")"
  echo "git_rev=$(git rev-parse HEAD)"
  echo "built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "ssh_key_embedded=yes"
  echo "artifact_warning=Embedded throwaway SSH key. Test artifact only. Do not publish."
  echo "boot_tested=yes"
} > "$outdir/manifest.txt"
echo "Rootless qcow2 boot proof OK: $disk (mode=rootless-iso-install-not-bib)"
