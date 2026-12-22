#!/bin/bash
# Generate an SPDX JSON SBOM for a local podman image with Syft.
# Usage: scripts/sbom.sh [image] [output]
#   image   local image ref (default: localhost/oxidation:dev)
#   output  SBOM path (default: sbom.spdx.json)
# Requires: podman, syft (https://github.com/anchore/syft), python3
# (scripts/verify-sbom.sh validates the result; failure fails this script).
# In CI, .github/workflows/publish.yml installs Syft and calls this.
set -euo pipefail

IMAGE="${1:-localhost/oxidation:dev}"
OUTPUT="${2:-sbom.spdx.json}"

command -v podman >/dev/null || {
  echo "error: podman not found" >&2
  exit 1
}
command -v syft >/dev/null || {
  echo "error: syft not found; install it from https://github.com/anchore/syft" >&2
  exit 1
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Scan an OCI archive rather than podman storage directly: the archive
# is exactly what would be pushed, and it works the same rootful,
# rootless, and in CI without a podman socket.
echo "Exporting $IMAGE to OCI archive..."
podman save --format oci-archive -o "$tmp/image.tar" "$IMAGE"

echo "Generating SPDX SBOM -> $OUTPUT"
syft scan "oci-archive:$tmp/image.tar" -o "spdx-json=$OUTPUT"

# Verification failure fails generation (set -e); see scripts/verify-sbom.sh.
"$(dirname "$0")/verify-sbom.sh" "$OUTPUT"
