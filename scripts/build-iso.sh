#!/bin/bash
# Build an installer ISO (Anaconda) from the Oxidation bootc image via
# bootc-image-builder. Usage: sudo scripts/build-iso.sh [image]
#        (default localhost/oxidation:dev; pass dev-arm64 for ARM64)
# Needs rootful podman + ~15 GB free; bootc-image-builder refuses
# rootless podman. This script never calls sudo itself. The image must
# be in rootful podman storage and match the target architecture.
# Output: output/bootiso/install.iso (output-arm64/ for arm64 images).
set -euo pipefail
IMAGE="${1:-localhost/oxidation:dev}"
cd "$(dirname "$0")/.."

free_gb=$(df -Pk . | awk 'NR==2 {print int($4/1024/1024)}')
echo "Free disk: ${free_gb} GB"
[ "$free_gb" -ge 20 ] || { echo "ERROR: need >=20 GB free (build budget), have ${free_gb} GB"; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: bootc-image-builder needs rootful podman; re-run as:"
  echo "  sudo scripts/build-iso.sh $IMAGE"
  exit 1
fi

arch=$(podman image inspect "$IMAGE" --format '{{.Architecture}}' 2>/dev/null || true)
[ -n "$arch" ] || { echo "ERROR: image $IMAGE not in rootful storage. Build/load it first."; exit 1; }
case "$arch" in
  amd64) outdir=output ;;
  arm64) outdir=output-arm64 ;;
  *) echo "ERROR: unsupported image arch=$arch"; exit 1 ;;
esac
echo "Building anaconda-iso for arch=$arch into $outdir/"

mkdir -p "$outdir"
cat > "$outdir/config.toml" <<'TOML'
[[customizations.user]]
name = "oxidation"
groups = ["wheel"]
# Set a password or SSH key before real use; key-only is the intended default.
# Installer ISOs must never ship a known password.
TOML
podman run --rm -it --privileged --pull=newer \
  --security-opt label=type:unconfined_t \
  -v "$(pwd)/$outdir:/output" \
  -v /var/lib/containers/storage:/var/lib/containers/storage \
  quay.io/centos-bootc/bootc-image-builder:latest \
  --type anaconda-iso --local --config /output/config.toml "$IMAGE"
ls -lh "$outdir/bootiso/install.iso"
sha256sum "$outdir/bootiso/install.iso"
