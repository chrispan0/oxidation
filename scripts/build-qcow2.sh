#!/bin/bash
# Convert Oxidation bootc image to qcow2 via bootc-image-builder.
# Needs rootful podman + >=20GB free. Usage: sudo scripts/build-qcow2.sh [image]
# Refresh and load a current image first, from the repo root:
#   scripts/build-image.sh
#   podman save localhost/oxidation:dev | sudo podman load
set -euo pipefail
IMAGE="${1:-localhost/oxidation:dev}"
cd "$(dirname "$0")/.."

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: run with sudo from the repo root: sudo scripts/build-qcow2.sh" >&2
  echo "Refresh first: scripts/build-image.sh && podman save localhost/oxidation:dev | sudo podman load" >&2
  exit 2
fi

free_kb=$(df -Pk . | awk 'NR==2 {print $4}')
if [[ -z "$free_kb" || "$free_kb" -lt 20971520 ]]; then
  echo "ERROR: need at least 20 GB free, have $(( ${free_kb:-0} / 1048576 )) GB" >&2
  exit 2
fi

if ! podman image exists "$IMAGE"; then
  echo "ERROR: $IMAGE not in rootful podman storage." >&2
  echo "Load it first: podman save $IMAGE | sudo podman load" >&2
  exit 2
fi
echo "Image: $IMAGE"
podman image inspect "$IMAGE" --format 'Id: {{.Id}} Created: {{.Created}}'
echo "Check Created is current. A stale :dev tag converts fine and silently boot-tests an old image."

mkdir -p output
cat > output/config.toml <<'TOML'
[[customizations.user]]
name = "oxidation"
groups = ["wheel"]
# Set a password or SSH key before real use; key-only is the intended default.
TOML
tty_args=()
[[ -t 0 && -t 1 ]] && tty_args=(-it)
podman run --rm "${tty_args[@]}" --privileged --pull=newer \
  --security-opt label=type:unconfined_t \
  -v "$(pwd)/output:/output" \
  -v /var/lib/containers/storage:/var/lib/containers/storage \
  quay.io/centos-bootc/bootc-image-builder:latest \
  --type qcow2 --local --config /output/config.toml "$IMAGE"
ls -lh output/qcow2/disk.qcow2
