#!/bin/bash
# Convert the ARM64 Oxidation bootc image to qcow2 via bootc-image-builder.
# Usage: sudo scripts/build-qcow2-arm64.sh [image]
#        (default localhost/oxidation:dev-arm64, from scripts/build-arm64.sh)
# Needs rootful podman + ~15 GB free, same constraint as build-qcow2.sh:
# bootc-image-builder refuses rootless podman. This script never calls
# sudo itself; run it under sudo or on a rootful build host/CI runner.
# The image must be in rootful podman storage (sudo podman build/pull, or
# podman save | sudo podman load).
set -euo pipefail
IMAGE="${1:-localhost/oxidation:dev-arm64}"
cd "$(dirname "$0")/.."

free_gb=$(df -Pk . | awk 'NR==2 {print int($4/1024/1024)}')
echo "Free disk: ${free_gb} GB"
[ "$free_gb" -ge 20 ] || { echo "ERROR: need >=20 GB free (build budget), have ${free_gb} GB"; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: bootc-image-builder needs rootful podman; re-run as:"
  echo "  sudo scripts/build-qcow2-arm64.sh $IMAGE"
  exit 1
fi

arch=$(podman image inspect "$IMAGE" --format '{{.Architecture}}' 2>/dev/null || true)
[ -n "$arch" ] || { echo "ERROR: image $IMAGE not in rootful storage. Build/load it first."; exit 1; }
[ "$arch" = "arm64" ] || { echo "ERROR: $IMAGE is arch=$arch, expected arm64"; exit 1; }

mkdir -p output-arm64
cat > output-arm64/config.toml <<'TOML'
[[customizations.user]]
name = "oxidation"
groups = ["wheel"]
# Set a password or SSH key before real use; key-only is the intended default.
TOML
podman run --rm -it --privileged --pull=newer \
  --security-opt label=type:unconfined_t \
  -v "$(pwd)/output-arm64:/output" \
  -v /var/lib/containers/storage:/var/lib/containers/storage \
  quay.io/centos-bootc/bootc-image-builder:latest \
  --type qcow2 --local --config /output/config.toml "$IMAGE"
ls -lh output-arm64/qcow2/disk.qcow2
echo "Boot test needs qemu-system-aarch64 + AAVMF firmware (not scripted yet)."
