#!/bin/bash
# Build the Oxidation bootc OCI image for ARM64 (linux/arm64).
# Usage: scripts/build-arm64.sh [tag]   (default localhost/oxidation:dev-arm64)
# On an x86_64 host this needs qemu-user binfmt emulation for aarch64
# (qemu-user-static / podman machine style setup); without it the build
# fails early here instead of halfway through dnf/cargo. No sudo is used.
set -euo pipefail
TAG="${1:-localhost/oxidation:dev-arm64}"
cd "$(dirname "$0")/.."

free_gb=$(df -Pk . | awk 'NR==2 {print int($4/1024/1024)}')
echo "Free disk: ${free_gb} GB"
[ "$free_gb" -ge 20 ] || { echo "ERROR: need >=20 GB free (build budget), have ${free_gb} GB"; exit 1; }

host_arch=$(uname -m)
if [ "$host_arch" != "aarch64" ] && [ "$host_arch" != "arm64" ]; then
  if [ ! -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ]; then
    echo "ERROR: host is $host_arch and qemu-aarch64 binfmt is not registered."
    echo "Install/enable qemu-user-static binfmt (needs admin once), or build"
    echo "on a native ARM64 host/CI runner. Refusing to start a doomed build."
    exit 1
  fi
  echo "Cross-building arm64 on $host_arch via qemu binfmt (slow; cargo especially)."
fi

podman build --platform linux/arm64 --pull=newer -t "$TAG" -f Containerfile .
podman images "$TAG"
podman image inspect "$TAG" --format 'arch={{.Architecture}} os={{.Os}} id={{.Id}}'
if [ "${SMOKE:-0}" = "1" ]; then
  echo "Smoke (emulated on cross hosts):"
  podman run --rm --platform linux/arm64 "$TAG" /usr/bin/oxctl status
else
  echo "Skipping smoke run; set SMOKE=1 to run oxctl under emulation/native."
fi
echo "Next: podman save \"$TAG\" | sudo podman load   # rootless -> rootful storage"
echo "Then: sudo scripts/build-qcow2-arm64.sh $TAG   # rootful, see images/variants.md"
