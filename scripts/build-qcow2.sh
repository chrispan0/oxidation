#!/bin/bash
# Convert Oxidation bootc image to qcow2 via bootc-image-builder.
# Needs rootful podman + >=20GB free.
# Usage: sudo scripts/build-qcow2.sh [--allow-stale] [image]
#        scripts/build-qcow2.sh --dry-run [image]   # guards + plan only
# Refresh and load a current image first, from the repo root:
#   scripts/build-image.sh
#   podman save localhost/oxidation:dev | sudo podman load
#
# Guards (tests/qcow2-guards.sh): x86_64 image only, >=20 GB free,
# image present in rootful storage, and image Created within 24h.
# A stale :dev tag converts fine and silently boot-tests an old
# image, so staleness is a refusal, not a warning; --allow-stale is
# the explicit override. BOOTC_IMAGE_BUILDER_IMAGE overrides the
# builder image (pin it by digest for release builds; the default
# :latest is unpinned and says so).
# Set OX_QCOW2_SSH_PUBKEY_FILE to a throwaway OpenSSH public key for
# an SSH login test as oxidation. Keyed images are test artifacts.
set -euo pipefail

IMAGE="localhost/oxidation:dev"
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
BUILDER="${BOOTC_IMAGE_BUILDER_IMAGE:-quay.io/centos-bootc/bootc-image-builder:latest}"
key_file="${OX_QCOW2_SSH_PUBKEY_FILE:-}"
if [[ -n "$key_file" && "$key_file" != /* ]]; then
  key_file="$PWD/$key_file"
fi
cd "$(dirname "$0")/.."

if [[ $DRY_RUN -eq 0 && $EUID -ne 0 ]]; then
  echo "ERROR: run with sudo from the repo root: sudo scripts/build-qcow2.sh" >&2
  echo "Refresh first: scripts/build-image.sh && podman save localhost/oxidation:dev | sudo podman load" >&2
  echo "Or check the guards without root: scripts/build-qcow2.sh --dry-run" >&2
  exit 2
fi

ssh_key=""
ssh_key_fingerprint=""
if [[ -n "$key_file" ]]; then
  if [[ ! -f "$key_file" || ! -r "$key_file" ]]; then
    echo "ERROR: OX_QCOW2_SSH_PUBKEY_FILE must name a readable public key file" >&2
    exit 2
  fi
  # Read through EOF, preserving newlines. A successful read found a NUL.
  if IFS= read -r -d '' key_line < "$key_file"; then
    echo "ERROR: public key file contains a NUL byte" >&2
    exit 2
  fi
  key_line=${key_line%$'\n'}
  key_pattern='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:blank:]]+([A-Za-z0-9+/]+={0,2})([[:blank:]].*)?$'
  if [[ "$key_line" == *$'\n'* || "$key_line" == *$'\r'* || ! "$key_line" =~ $key_pattern ]]; then
    echo "ERROR: expected one OpenSSH public key line with a supported key type" >&2
    exit 2
  fi
  # Only embed the type and blob. Comments are unnecessary for login.
  ssh_key="${BASH_REMATCH[1]} ${BASH_REMATCH[3]}"
  command -v ssh-keygen >/dev/null || { echo "ERROR: ssh-keygen not found" >&2; exit 2; }
  if ! key_info=$(ssh-keygen -l -E sha256 -f - <<< "$ssh_key" 2>/dev/null); then
    echo "ERROR: invalid OpenSSH public key" >&2
    exit 2
  fi
  read -r _ ssh_key_fingerprint _ <<< "$key_info"
  echo "SSH key fingerprint: $ssh_key_fingerprint"
  echo "WARN: qcow2 with an embedded SSH key is a test artifact. Do not publish it." >&2
fi

free_kb=$(df -Pk . | awk 'NR==2 {print $4}')
if [[ -z "$free_kb" || "$free_kb" -lt 20971520 ]]; then
  echo "ERROR: need at least 20 GB free, have $(( ${free_kb:-0} / 1048576 )) GB" >&2
  exit 2
fi

command -v podman >/dev/null || { echo "ERROR: podman not found" >&2; exit 2; }
if ! podman image exists "$IMAGE"; then
  echo "ERROR: $IMAGE not in $([[ $EUID -eq 0 ]] && echo rootful || echo current-user) podman storage." >&2
  echo "Load it first: podman save $IMAGE | sudo podman load" >&2
  exit 2
fi
arch=$(podman image inspect "$IMAGE" --format '{{.Architecture}}')
if [[ "$arch" != "amd64" ]]; then
  echo "ERROR: $IMAGE is arch=$arch, expected amd64 (ARM64: scripts/build-qcow2-arm64.sh)" >&2
  exit 2
fi
created=$(podman image inspect "$IMAGE" --format '{{.Created}}')
image_id=$(podman image inspect "$IMAGE" --format '{{.Id}}')
echo "Image: $IMAGE"
echo "Id: $image_id Arch: $arch Created: $created"
# Podman prints "... +0000 UTC"; GNU date rejects the trailing zone name.
created_epoch=$(date -d "${created% UTC}" +%s 2>/dev/null || echo "")
if [[ -n "$created_epoch" ]]; then
  age_h=$(( ( $(date +%s) - created_epoch ) / 3600 ))
  echo "Image age: ${age_h}h"
  # A future Created stamp (beyond 1h clock skew) would pass the age check forever.
  if (( created_epoch > $(date +%s) + 3600 )); then
    echo "ERROR: image Created time ($created) is in the future; refusing (not overridable by --allow-stale)" >&2
    exit 2
  fi
  if [[ $age_h -gt 24 && $ALLOW_STALE -eq 0 ]]; then
    echo "ERROR: image is ${age_h}h old (>24h). Refresh it, or pass --allow-stale if you really mean to convert this one:" >&2
    echo "  scripts/build-image.sh && podman save $IMAGE | sudo podman load" >&2
    exit 2
  fi
elif [[ $ALLOW_STALE -eq 0 ]]; then
  echo "ERROR: could not parse image Created time ($created); staleness unchecked. Pass --allow-stale to convert anyway." >&2
  exit 2
else
  echo "WARN: could not parse image Created time; converting under --allow-stale" >&2
fi
case "$BUILDER" in
  *@sha256:*) ;;
  *) echo "WARN: builder image $BUILDER is not digest-pinned; set BOOTC_IMAGE_BUILDER_IMAGE=<image>@sha256:<digest> for a release build" >&2 ;;
esac

if [[ $DRY_RUN -eq 1 ]]; then
  echo "Dry run: guards pass. Would run bootc-image-builder ($BUILDER)"
  echo "  --type qcow2 --local --config /output/config.toml $IMAGE"
  echo "  output: output/qcow2/disk.qcow2 (+ .sha256, manifest.txt)"
  echo "Nothing written, converted, or boot-tested."
  exit 0
fi

mkdir -p output
cat > output/config.toml <<'TOML'
[[customizations.user]]
name = "oxidation"
groups = ["wheel"]
TOML
if [[ -n "$ssh_key" ]]; then
  printf 'key = "%s"\n' "$ssh_key" >> output/config.toml
fi
tty_args=()
[[ -t 0 && -t 1 ]] && tty_args=(-it)
podman run --rm "${tty_args[@]}" --privileged --pull=newer \
  --security-opt label=type:unconfined_t \
  -v "$(pwd)/output:/output" \
  -v /var/lib/containers/storage:/var/lib/containers/storage \
  "$BUILDER" \
  --type qcow2 --local --config /output/config.toml "$IMAGE"
ls -lh output/qcow2/disk.qcow2
if command -v qemu-img >/dev/null; then
  qemu-img check output/qcow2/disk.qcow2
else
  echo "WARN: qemu-img not found; disk.qcow2 not integrity-checked" >&2
fi
(cd output/qcow2 && sha256sum disk.qcow2 > disk.qcow2.sha256)
{
  echo "image=$IMAGE"
  echo "image_id=$image_id"
  echo "arch=$arch"
  echo "image_created=$created"
  echo "builder=$BUILDER"
  echo "git_rev=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ -n "$ssh_key" ]]; then
    echo "ssh_key_embedded=yes"
    echo "ssh_key_fingerprint=$ssh_key_fingerprint"
    echo "artifact_warning=Embedded SSH key. Test artifact only. Do not publish."
  else
    echo "ssh_key_embedded=no"
    echo "ssh_key_fingerprint="
  fi
  echo "boot_tested=no"
} > output/qcow2/manifest.txt
echo "Wrote output/qcow2/disk.qcow2.sha256 and manifest.txt (boot_tested=no until QEMU boot + SSH + bootc status pass)"
