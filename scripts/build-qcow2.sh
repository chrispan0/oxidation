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
# image present in rootful storage, and image Created within 24h or a
# clean image revision matching HEAD. Future or invalid timestamps fail.
# A stale :dev tag converts fine and silently boot-tests an old
# image, so staleness is a refusal, not a warning; --allow-stale is
# the explicit override. BOOTC_IMAGE_BUILDER_IMAGE overrides the
# builder image (digest-pinned by default; an unpinned override
# is refused for a real privileged build).
# Set OX_QCOW2_SSH_PUBKEY_FILE to a throwaway OpenSSH public key for
# an SSH login test as oxidation. Keyed images are test artifacts and
# also carry a sudoers drop-in letting oxidation run exactly
# `bootc status --json` passwordlessly: the BIB user has no password,
# so wheel sudo can never authenticate, and unprivileged
# `bootc status` cannot read the deployment (qcow2 proof runs
# 51217444726 and 51221368680 failed at ssh-auth on this). The
# cloud-init route grants NOPASSWD via 99-oxidation.cfg; a BIB qcow2
# booted without a datasource never gets that entry. Unkeyed builds
# get neither the key nor the drop-in.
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
BUILDER="${BOOTC_IMAGE_BUILDER_IMAGE:-quay.io/centos-bootc/bootc-image-builder@sha256:d4898a27ad6376f2fb813b3600c16813f5765388edbc73e809eb4a61b031932d}"
key_file="${OX_QCOW2_SSH_PUBKEY_FILE:-}"
if [[ -n "$key_file" && "$key_file" != /* ]]; then
  key_file="$PWD/$key_file"
fi
cd "$(dirname "$0")/.."
# shellcheck source=scripts/artifact-lib.sh
. "$PWD/scripts/artifact-lib.sh"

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
revision=$(podman image inspect "$IMAGE" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' 2>/dev/null) || revision=
head_rev=$(git -c safe.directory="$PWD" rev-parse --verify HEAD 2>/dev/null) || head_rev=
echo "Image: $IMAGE Revision: ${revision:-unknown}"
echo "Id: $image_id Arch: $arch Created: $created"
art_image_age_guard "$created" "$ALLOW_STALE" "$IMAGE" "$revision" "$head_rev" || exit 2
case "$BUILDER" in
  *@sha256:[0-9a-f]*) ;;
  *) if [[ $DRY_RUN -eq 1 ]]; then echo "WARN: builder image $BUILDER is not digest-pinned; a real privileged build would refuse it" >&2;
     else echo "ERROR: builder image $BUILDER is not digest-pinned; refusing privileged execution of a mutable tag. Set BOOTC_IMAGE_BUILDER_IMAGE=<image>@sha256:<digest>" >&2; exit 2; fi ;;
esac

if [[ $DRY_RUN -eq 1 ]]; then
  echo "Dry run: guards pass. Would run bootc-image-builder ($BUILDER)"
  echo "  --type qcow2 --local --config /output/config.toml $IMAGE"
  echo "  output: output/qcow2/disk.qcow2 (+ .sha256, manifest.txt)"
  echo "Nothing written, converted, or boot-tested."
  exit 0
fi

mkdir -p output
exec {build_lock}<output
flock --nonblock "$build_lock" || { echo "ERROR: another build is using output" >&2; exit 1; }
out_dir=output/qcow2
mkdir -p "$out_dir"
disk=$out_dir/disk.qcow2
# A failed or killed rebuild must not leave an older disk looking fresh. The
# old artifacts are kept (never deleted); this marker makes every verifier
# (boot-test.sh --verify-manifest, boot-proof.sh) refuse them until a build
# finishes and regenerates hash + manifest.
marker=$out_dir/BUILD-INCOMPLETE.txt
# A rebuild invalidates any earlier boot proof beside the artifact.
if [[ -f "$out_dir/boot-proof.txt" ]]; then
  proof_backup=$(mktemp -- "$out_dir/boot-proof.txt.prev-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
  mv -fT -- "$out_dir/boot-proof.txt" "$proof_backup"
  echo "Moved the previous boot proof to $proof_backup (rebuild invalidates it)"
fi
pre_id=$(stat -c '%i:%s:%.9Y' "$disk" 2>/dev/null || echo none)
printf 'A build of %s started %s and has not finished.\nAny disk.qcow2 here may be an older build; its manifest.txt/.sha256 must not be trusted.\n' \
  "$IMAGE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$marker"
config_tmp=$(mktemp output/.qcow2-config.XXXXXX)
cleanup_config() { rm -f -- "$config_tmp" output/config.toml; }
trap cleanup_config EXIT
# Written 0600; with an embedded key it is a labelled test artifact and is
# removed again on every exit path.
cat > "$config_tmp" <<'TOML'
# TEST ARTIFACT: transient bootc-image-builder config, removed after the build.
[[customizations.user]]
name = "oxidation"
groups = ["wheel"]
TOML
if [[ -n "$ssh_key" ]]; then
  printf 'key = "%s"\n' "$ssh_key" >> "$config_tmp"
  cat >> "$config_tmp" <<'TOML'

[[customizations.files]]
path = "/etc/sudoers.d/oxidation-bootc-status"
mode = "0440"
user = "root"
group = "root"
data = "oxidation ALL=(root) NOPASSWD: /usr/bin/bootc status --json\n"
TOML
fi
mv -fT -- "$config_tmp" output/config.toml
tty_args=()
[[ -t 0 && -t 1 ]] && tty_args=(-it)
podman run --rm "${tty_args[@]}" --privileged \
  --security-opt label=type:unconfined_t \
  -v "$(pwd)/output:/output" \
  -v /var/lib/containers/storage:/var/lib/containers/storage \
  "$BUILDER" \
  --type qcow2 --local --config /output/config.toml "$IMAGE"
cleanup_config
echo "Removed transient output/config.toml"
[[ -s "$disk" ]] || { echo "ERROR: builder produced no $disk; $marker left in place" >&2; exit 1; }
if [[ "$(stat -c '%i:%s:%.9Y' "$disk")" == "$pre_id" ]]; then
  echo "ERROR: $disk is unchanged by this build (an older artifact); $marker left in place, old files kept" >&2
  exit 1
fi
ls -lh "$disk"
if command -v qemu-img >/dev/null; then
  qemu-img check "$disk"
else
  echo "WARN: qemu-img not found; disk.qcow2 not integrity-checked" >&2
fi
(cd "$out_dir" && sha256sum disk.qcow2 > disk.qcow2.sha256)
disk_sha=$(awk '{print $1}' "$out_dir/disk.qcow2.sha256")
[[ "$disk_sha" =~ ^[0-9a-f]{64}$ ]] || { echo "ERROR: cannot record disk checksum; $marker left in place" >&2; exit 1; }
disk_size=$(stat -c %s "$disk") || { echo "ERROR: cannot record disk size; $marker left in place" >&2; exit 1; }
[[ "$disk_size" =~ ^[1-9][0-9]*$ ]] || { echo "ERROR: cannot record disk size; $marker left in place" >&2; exit 1; }
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) || { echo "ERROR: cannot record timestamp; $marker left in place" >&2; exit 1; }
{
  echo "image=$IMAGE"
  echo "image_id=$image_id"
  echo "arch=$arch"
  echo "image_created=$created"
  echo "builder=$BUILDER"
  echo "git_rev=${head_rev:-unknown}"
  echo "built_utc=$built_utc"
  echo "format=qcow2"
  echo "sha256=$disk_sha"
  echo "size_bytes=$disk_size"
  if [[ -n "$ssh_key" ]]; then
    echo "ssh_key_embedded=yes"
    echo "ssh_key_fingerprint=$ssh_key_fingerprint"
    echo "artifact_warning=Embedded SSH key. Test artifact only. Do not publish."
  else
    echo "ssh_key_embedded=no"
    echo "ssh_key_fingerprint="
  fi
  echo "boot_tested=no"
} > "$out_dir/manifest.txt"
# Under sudo, hand the artifacts to the invoking user so an unprivileged
# boot-test/boot-proof can read them and write its record next to them.
if [[ -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
  chown "$SUDO_UID:$SUDO_GID" output "$out_dir" "$disk" "$out_dir/disk.qcow2.sha256" "$out_dir/manifest.txt"
fi
rm -f -- "$marker"
echo "Wrote output/qcow2/disk.qcow2.sha256 and manifest.txt (boot_tested=no)"
