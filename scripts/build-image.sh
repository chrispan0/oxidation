#!/bin/bash
# Build Oxidation bootc OCI image. Usage: scripts/build-image.sh [tag]
set -euo pipefail
TAG="${1:-localhost/oxidation:dev}"
cd "$(dirname "$0")/.."
if rev=$(git rev-parse --verify HEAD 2>/dev/null); then
  status=$(git status --porcelain --untracked-files=normal)
  if [[ -n "$status" ]]; then
    rev+=-dirty
  fi
else
  rev=unknown
fi
echo "Free disk:"; df -h . | tail -1
echo "Image revision: $rev"
podman build --pull=newer --build-arg "OX_GIT_REV=$rev" -t "$TAG" -f Containerfile .
podman images "$TAG"
echo "Lint:"; podman run --rm "$TAG" bootc container lint || true
echo "Smoke:"; podman run --rm "$TAG" /usr/bin/oxctl status
