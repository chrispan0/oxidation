#!/bin/bash
# Convert the ARM64 Oxidation bootc image to qcow2 via bootc-image-builder.
# Usage: sudo scripts/build-qcow2-arm64.sh [--allow-stale] [image]
#        scripts/build-qcow2-arm64.sh --dry-run [image]  # guards + plan
#        (default localhost/oxidation:dev-arm64, from scripts/build-arm64.sh)
# Needs rootful podman + >=20 GB free, same constraint as build-qcow2.sh:
# bootc-image-builder refuses rootless podman. This script never calls
# sudo itself; run it under sudo or on a rootful build host/CI runner.
# The image must be in rootful podman storage (sudo podman build/pull, or
# podman save | sudo podman load).
#
# Guards mirror build-qcow2.sh (tests/qcow2-guards.sh): arm64 image
# only, image present, Created within 24h unless --allow-stale.
# BOOTC_IMAGE_BUILDER_IMAGE overrides the builder image (digest-pinned by default;
# an unpinned override is refused for a real privileged build).
set -euo pipefail

IMAGE="localhost/oxidation:dev-arm64"
DRY_RUN=0
ALLOW_STALE=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --allow-stale) ALLOW_STALE=1 ;;
    -h|--help) sed -n '2,/^set -euo pipefail/{ /^set -euo pipefail/d; s/^# \{0,1\}//; p; }' "$0"; exit 0 ;;
    -*) echo "ERROR: unknown argument: $arg" >&2; exit 2 ;;
    *) IMAGE="$arg" ;;
  esac
done
BUILDER="${BOOTC_IMAGE_BUILDER_IMAGE:-quay.io/centos-bootc/bootc-image-builder@sha256:d4898a27ad6376f2fb813b3600c16813f5765388edbc73e809eb4a61b031932d}"
cd "$(dirname "$0")/.."

if [[ $DRY_RUN -eq 0 && $EUID -ne 0 ]]; then
  echo "ERROR: bootc-image-builder needs rootful podman; re-run as:" >&2
  echo "  sudo scripts/build-qcow2-arm64.sh $IMAGE" >&2
  echo "Or check the guards without root: scripts/build-qcow2-arm64.sh --dry-run" >&2
  exit 2
fi

free_kb=$(df -Pk . | awk 'NR==2 {print $4}')
if [[ -z "$free_kb" || "$free_kb" -lt 20971520 ]]; then
  echo "ERROR: need at least 20 GB free, have $(( ${free_kb:-0} / 1048576 )) GB" >&2
  exit 2
fi

command -v podman >/dev/null || { echo "ERROR: podman not found" >&2; exit 2; }
if ! podman image exists "$IMAGE"; then
  echo "ERROR: $IMAGE not in $([[ $EUID -eq 0 ]] && echo rootful || echo current-user) podman storage. Build/load it first." >&2
  exit 2
fi
arch=$(podman image inspect "$IMAGE" --format '{{.Architecture}}')
if [[ "$arch" != "arm64" ]]; then
  echo "ERROR: $IMAGE is arch=$arch, expected arm64 (x86_64: scripts/build-qcow2.sh)" >&2
  exit 2
fi
created=$(podman image inspect "$IMAGE" --format '{{.Created}}')
image_id=$(podman image inspect "$IMAGE" --format '{{.Id}}')
echo "Image: $IMAGE"
echo "Id: $image_id Arch: $arch Created: $created"
# Podman prints "... +0000 UTC"; GNU date rejects the trailing zone name.
created_epoch=$(date -d "${created% UTC}" +%s 2>/dev/null || echo "")
if [[ -n "$created_epoch" ]]; then
  age_s=$(( $(date +%s) - created_epoch ))
  age_h=$(( age_s / 3600 ))
  echo "Image age: ${age_h}h"
  # A future Created stamp (beyond 1h clock skew) would pass the age check forever.
  if (( created_epoch > $(date +%s) + 3600 )); then
    echo "ERROR: image Created time ($created) is in the future; refusing (not overridable by --allow-stale)" >&2
    exit 2
  fi
  if [[ $age_s -gt 86400 && $ALLOW_STALE -eq 0 ]]; then
    echo "ERROR: image is ${age_h}h old (>24h). Refresh it, or pass --allow-stale if you really mean to convert this one." >&2
    exit 2
  fi
elif [[ $ALLOW_STALE -eq 0 ]]; then
  echo "ERROR: could not parse image Created time ($created); staleness unchecked. Pass --allow-stale to convert anyway." >&2
  exit 2
else
  echo "WARN: could not parse image Created time; converting under --allow-stale" >&2
fi
case "$BUILDER" in
  *@sha256:[0-9a-f]*) ;;
  *) if [[ $DRY_RUN -eq 1 ]]; then echo "WARN: builder image $BUILDER is not digest-pinned; a real privileged build would refuse it" >&2;
     else echo "ERROR: builder image $BUILDER is not digest-pinned; refusing privileged execution of a mutable tag. Set BOOTC_IMAGE_BUILDER_IMAGE=<image>@sha256:<digest>" >&2; exit 2; fi ;;
esac

if [[ $DRY_RUN -eq 1 ]]; then
  echo "Dry run: guards pass. Would run bootc-image-builder ($BUILDER)"
  echo "  --type qcow2 --local --config /output/config.toml $IMAGE"
  echo "  output: output-arm64/qcow2/disk.qcow2 (+ .sha256, manifest.txt)"
  echo "Nothing written, converted, or boot-tested."
  exit 0
fi

mkdir -p output-arm64
# Same directory lock build-iso.sh takes: config.toml is shared.
exec {build_lock}<output-arm64
flock --nonblock "$build_lock" || { echo "ERROR: another build is using output-arm64" >&2; exit 1; }
cat > output-arm64/config.toml <<'TOML'
[[customizations.user]]
name = "oxidation"
groups = ["wheel"]
# Set a password or SSH key before real use; key-only is the intended default.
TOML
tty_args=()
[[ -t 0 && -t 1 ]] && tty_args=(-it)
pre_id=$(stat -c '%i:%s:%.9Y' output-arm64/qcow2/disk.qcow2 2>/dev/null || echo none)
podman run --rm "${tty_args[@]}" --privileged \
  --security-opt label=type:unconfined_t \
  -v "$(pwd)/output-arm64:/output" \
  -v /var/lib/containers/storage:/var/lib/containers/storage \
  "$BUILDER" \
  --type qcow2 --local --config /output/config.toml "$IMAGE"
[[ -s output-arm64/qcow2/disk.qcow2 ]] || { echo "ERROR: builder produced no disk.qcow2" >&2; exit 1; }
if [[ "$(stat -c '%i:%s:%.9Y' output-arm64/qcow2/disk.qcow2)" == "$pre_id" ]]; then
  echo "ERROR: disk.qcow2 is unchanged by this build (an older artifact); manifest not written" >&2; exit 1
fi
ls -lh output-arm64/qcow2/disk.qcow2
if command -v qemu-img >/dev/null; then
  qemu-img check output-arm64/qcow2/disk.qcow2
else
  echo "WARN: qemu-img not found; disk.qcow2 not integrity-checked" >&2
fi
(cd output-arm64/qcow2 && sha256sum disk.qcow2 > disk.qcow2.sha256)
disk_sha=$(awk '{print $1}' output-arm64/qcow2/disk.qcow2.sha256)
[[ "$disk_sha" =~ ^[0-9a-f]{64}$ ]] || { echo "ERROR: cannot record disk checksum" >&2; exit 1; }
disk_size=$(stat -c %s output-arm64/qcow2/disk.qcow2) || { echo "ERROR: cannot record disk size" >&2; exit 1; }
[[ "$disk_size" =~ ^[1-9][0-9]*$ ]] || { echo "ERROR: cannot record disk size" >&2; exit 1; }
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) || { echo "ERROR: cannot record timestamp" >&2; exit 1; }
git_rev=$(git rev-parse HEAD 2>/dev/null || echo unknown)
{
  echo "image=$IMAGE"
  echo "image_id=$image_id"
  echo "arch=$arch"
  echo "image_created=$created"
  echo "builder=$BUILDER"
  echo "git_rev=$git_rev"
  echo "built_utc=$built_utc"
  echo "format=qcow2"
  echo "sha256=$disk_sha"
  echo "size_bytes=$disk_size"
  echo "ssh_key_embedded=no"
  echo "ssh_key_fingerprint="
  echo "boot_tested=no"
} > output-arm64/qcow2/manifest.txt
echo "Wrote output-arm64/qcow2/disk.qcow2.sha256 and manifest.txt (boot_tested=no)"
echo "Boot test needs qemu-system-aarch64 + AAVMF firmware (not scripted yet)."
