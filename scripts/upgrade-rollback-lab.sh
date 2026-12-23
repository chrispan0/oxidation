#!/bin/bash
# Rootless local lab for scripts/upgrade-rollback-test.sh --apply.
#
# Boots a throwaway qcow2 overlay of an installed proof disk
# (scripts/build-qcow2-rootless.sh) under KVM, serves a target image from a
# registry bound to 127.0.0.1, and runs the harness against the guest.
#
# The proof disk locks the oxidation password and has no sudo rule. This lab
# attaches a NoCloud seed granting passwordless sudo only to its disposable
# oxidation account. The shipped cloud policy does not grant that access.
# The seed also allows plain HTTP to the lab registry. Both changes exist
# only in the overlay, which is deleted on exit.
# No image, Containerfile or rootfs gains access, and the disk is not written.
#
# Limits: plain HTTP and unsigned, so this says nothing about signature
# policy, TLS, a public registry, Secure Boot or real hardware.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/artifact-lib.sh
. "$PWD/scripts/artifact-lib.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/upgrade-rollback-lab.sh [--dry-run] --disk FILE --key FILE
        --target-image IMAGE [--out DIR]
  --disk          Installed proof qcow2; opened read-only as a backing file
  --key           Throwaway private key authorized on that disk
  --target-image  Local rootless Podman image to upgrade to. A derived image
                  adds one marker file, so it always differs from the baseline
  --out           New or empty directory (default output/upgrade-lab/<UTC time>)
  --dry-run       Validate inputs and print the plan; start and write nothing
Env: OX_SSH_PORT (2230) OX_REGISTRY_PORT (5055) OX_QEMU_MEMORY (4096 MiB)
     OX_QEMU_CPUS (2) OX_OVMF_CODE OX_REGISTRY_IMAGE (digest-pinned)
Exit: the harness exit code, or 1/2 for a lab failure/usage error.
Evidence: DIR/harness/result.txt, DIR/lab.txt, DIR/guest-*.txt, DIR/serial.log
USAGE
}
die() { echo "ERROR: $*" >&2; exit "${rc_die:-2}"; }
note() { echo "[$(date -u +%H:%M:%S)] lab: $*"; }

dry=0 disk="" key="" target_image="" out=""
while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --dry-run) dry=1; shift ;;
    --disk|--key|--target-image|--out)
      [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || die "$1 needs a value"
      case "$1" in
        --disk) disk=$2 ;; --key) key=$2 ;; --target-image) target_image=$2 ;; --out) out=$2 ;;
      esac; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[[ -n "$disk" && -n "$key" && -n "$target_image" ]] || die "--disk, --key and --target-image are required"
[[ $EUID -ne 0 ]] || die "run without sudo"
[[ -f "$disk" && -r "$disk" ]] || die "--disk is not a readable file: $disk"
[[ -f "$key" && -r "$key" ]] || die "--key is not a readable file: $key"
ssh_port=${OX_SSH_PORT:-2230} reg_port=${OX_REGISTRY_PORT:-5055}
mem=${OX_QEMU_MEMORY:-4096} cpus=${OX_QEMU_CPUS:-2}
for v in "$ssh_port" "$reg_port" "$mem" "$cpus"; do
  [[ "$v" =~ ^[1-9][0-9]{0,5}$ ]] || die "ports, memory and CPUs must be positive integers: $v"
done
registry_image=${OX_REGISTRY_IMAGE:-quay.io/libpod/registry@sha256:da1fbcd13a7ddc77d0d964a5c5c4cb707b5d440a028b0b42fe574b9e99077e27}
disk=$(realpath -- "$disk")
run=$(date -u +%Y%m%dt%H%M%Sz)-$$
out=${out:-output/upgrade-lab/$run}
name=oxidation-upgrade-lab-$run
# 10.0.2.2 is the host loopback as seen through QEMU user networking.
guest_ref=10.0.2.2:$reg_port/oxidation:next

if (( dry )); then
  cat <<PLAN
Dry run (upgrade-rollback-lab): nothing started, nothing written.
  1. overlay of $disk in $out (backing file read-only)
  2. derive a marked target from $target_image; push to 127.0.0.1:$reg_port
  3. boot under KVM, SSH on 127.0.0.1:$ssh_port, NoCloud seed attached
  4. scripts/upgrade-rollback-test.sh --check, then --apply --target $guest_ref
  5. verify the marker, stop the VM and registry, delete overlay and seed
PLAN
  exit 0
fi

for t in podman qemu-system-x86_64 qemu-img xorriso ssh curl sha256sum; do
  command -v "$t" >/dev/null 2>&1 || die "missing required tool: $t"
done
[[ -w /dev/kvm ]] || die "/dev/kvm is not writable"
for p in "$ssh_port" "$reg_port"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then die "port $p is already in use"; fi
done
podman image exists "$target_image" || die "$target_image is not in rootless Podman storage"
[[ ! -e "$out" || ( -d "$out" && -z "$(ls -A -- "$out")" ) ]] || die "--out must be new or empty: $out"
mkdir -p -- "$out"
out=$(realpath -- "$out")
rc_die=1

scratch=$(mktemp -d "$out/.scratch.XXXXXX")
qpid=""
# shellcheck disable=SC2317,SC2329 # Invoked by the EXIT trap.
cleanup() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM HUP
  if [[ -n "$qpid" ]]; then kill "$qpid" 2>/dev/null || true; wait "$qpid" 2>/dev/null || true; fi
  podman rm -f -v "$name" >/dev/null 2>&1 || true
  podman rmi "localhost/$name" >/dev/null 2>&1 || true
  rm -rf -- "$scratch"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

disk_before=$(sha256sum < "$disk")
note "building marked target from $target_image"
marker=/usr/share/oxidation-upgrade-lab-marker
printf 'FROM %s\nRUN echo %s > %s\n' "$target_image" "$run" "$marker" |
  podman build --pull=never -t "localhost/$name" -f - "$scratch" > "$out/target-build.log" 2>&1 ||
  die "target build failed; see $out/target-build.log"
podman run -d --name "$name" -p "127.0.0.1:$reg_port:5000" "$registry_image" >/dev/null
for _ in {1..30}; do curl -fsS "http://127.0.0.1:$reg_port/v2/" >/dev/null 2>&1 && break; sleep 1; done
podman push -q --tls-verify=false --digestfile "$scratch/digest" \
  "localhost/$name" "docker://127.0.0.1:$reg_port/oxidation:next"
digest=$(< "$scratch/digest")
note "target digest $digest"

printf 'instance-id: %s\nlocal-hostname: oxidation-lab\n' "$name" > "$scratch/meta-data"
cat > "$scratch/user-data" <<SEED
#cloud-config
users:
  - name: oxidation
    lock_passwd: true
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
write_files:
  - path: /etc/containers/registries.conf.d/99-upgrade-lab.conf
    permissions: '0644'
    content: |
      [[registry]]
      location = "10.0.2.2:$reg_port"
      insecure = true
SEED
xorriso -as mkisofs -quiet -V cidata -J -r -o "$scratch/seed.iso" \
  "$scratch/meta-data" "$scratch/user-data" 2> "$out/seed.log" || die "seed ISO failed; see $out/seed.log"
qemu-img create -q -f qcow2 -b "$disk" -F qcow2 "$scratch/overlay.qcow2"
art_ovmf_firmware_args "${OX_OVMF_CODE:-$(art_find_ovmf)}" "$scratch/OVMF_VARS.fd"
qemu-system-x86_64 -m "$mem" -smp "$cpus" -machine q35,accel=kvm -cpu host \
  "${art_firmware_args[@]}" \
  -drive "file=${scratch//,/,,}/overlay.qcow2,format=qcow2,if=virtio" \
  -drive "file=${scratch//,/,,}/seed.iso,format=raw,if=virtio,readonly=on" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$ssh_port-:22" -device virtio-net-pci,netdev=net0 \
  -display none -serial "file:$out/serial.log" -monitor none &
qpid=$!

sshopts=(-F /dev/null -i "$key" -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes
  -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -o GlobalKnownHostsFile=/dev/null
  -o LogLevel=ERROR -o UserKnownHostsFile="$scratch/known_hosts" -p "$ssh_port" oxidation@127.0.0.1)
guest() { timeout --foreground 180 ssh "${sshopts[@]}" "$@"; }
note "waiting for the guest"
deadline=$((SECONDS + 300)) up=0
while (( SECONDS < deadline )); do
  kill -0 "$qpid" 2>/dev/null || die "QEMU exited; see $out/serial.log"
  # cloud-init regenerates host keys on the new instance, so do not pin early.
  rm -f -- "$scratch/known_hosts"
  if guest 'sudo -n true' 2> "$scratch/ssh.err"; then up=1; break; fi
  sleep 5
done
if (( ! up )); then cat "$scratch/ssh.err" >&2; die "no key-only SSH with passwordless sudo within 300s"; fi

# The harness judges health itself; this only waits and records.
snapshot() { # snapshot <file>
  guest 'cloud-init status --wait --long; systemctl is-system-running --wait; systemctl --failed --no-pager
    getenforce; uname -r; sudo -n journalctl --list-boots --no-pager
    sudo -n bootc status; echo "--- SELinux denials, all boots"
    sudo -n journalctl --no-pager -o short-iso --grep "avc: +denied"; echo "--- warnings, this boot"
    sudo -n journalctl -b -p warning --no-pager | tail -n 80' > "$out/$1" 2>&1 || true
}
snapshot guest-before.txt
guest "test ! -e $marker" || die "the marker exists on the baseline"

harness=(--host 127.0.0.1 --port "$ssh_port" --user oxidation --identity "$key")
scripts/upgrade-rollback-test.sh --check "${harness[@]}" --log-dir "$out/preflight"
rc=0
scripts/upgrade-rollback-test.sh --apply "${harness[@]}" --target "$guest_ref" \
  --expect-digest "$digest" --log-dir "$out/harness" --i-understand-this-reboots-the-guest || rc=$?
snapshot guest-after.txt

# After a pass the upgraded deployment is the rollback slot: its tree must
# hold this run's marker and the booted baseline must not.
marker_ok=no
if (( rc == 0 )); then
  upgraded=$(sed -n 's/^upgraded_checksum=//p' "$out/harness/result.txt")
  if guest "test ! -e $marker && sudo -n cat /ostree/deploy/*/deploy/$upgraded.*$marker" > "$scratch/marker" &&
     [[ "$(< "$scratch/marker")" == "$run" ]]; then marker_ok=yes; else rc=1; fi
fi
disk_after=$(sha256sum < "$disk")
{
  echo "harness_and_lab_exit=$rc"
  echo "git_rev=$(git rev-parse HEAD)"
  echo "git_dirty=$([[ -z "$(git status --porcelain)" ]] && echo no || echo yes)"
  echo "baseline_disk=$disk"
  echo "baseline_disk_sha256=${disk_before%% *}"
  echo "baseline_disk_unchanged=$([[ "$disk_before" == "$disk_after" ]] && echo yes || echo no)"
  echo "target_source_image=$target_image"
  echo "target_source_id=$(podman image inspect "$target_image" --format '{{.Id}}')"
  echo "target_source_revision=$(podman image inspect "$target_image" --format '{{index .Labels "org.opencontainers.image.revision"}}')"
  echo "target_digest=$digest"
  echo "marker_only_in_upgraded_deployment=$marker_ok"
  echo "transport=plain HTTP registry on host loopback, unsigned"
} > "$out/lab.txt"
[[ "$disk_before" == "$disk_after" ]] || die "the baseline disk changed during the run"
note "exit $rc; evidence in $out"
exit "$rc"
