#!/bin/bash
# Build Oxidation bootc OCI image. Usage: scripts/build-image.sh [tag]
set -euo pipefail
TAG="${1:-localhost/oxidation:dev}"
cd "$(dirname "$0")/.."
echo "Free disk:"; df -h . | tail -1
podman build --pull=newer -t "$TAG" -f Containerfile .
podman images "$TAG"
echo "Lint:"; podman run --rm "$TAG" bootc container lint || true
echo "Smoke:"; podman run --rm "$TAG" /usr/bin/oxctl status
