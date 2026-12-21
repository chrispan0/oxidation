#!/bin/bash
# Convert Oxidation bootc image to qcow2 via bootc-image-builder.
# Needs rootful podman + ~15GB free. Usage: sudo scripts/build-qcow2.sh [image]
set -euo pipefail
IMAGE="${1:-localhost/oxidation:dev}"
cd "$(dirname "$0")/.."
mkdir -p output
cat > output/config.toml <<'TOML'
[[customizations.user]]
name = "oxidation"
groups = ["wheel"]
# Set a password or SSH key before real use; key-only is the intended default.
TOML
podman run --rm -it --privileged --pull=newer \
  --security-opt label=type:unconfined_t \
  -v "$(pwd)/output:/output" \
  -v /var/lib/containers/storage:/var/lib/containers/storage \
  quay.io/centos-bootc/bootc-image-builder:latest \
  --type qcow2 --local --config /output/config.toml "$IMAGE"
ls -lh output/qcow2/disk.qcow2
