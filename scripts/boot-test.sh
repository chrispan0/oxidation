#!/bin/bash
# QEMU boot test for output/qcow2/disk.qcow2 (UEFI if OVMF present).
#
# Interactive (default): serial console on stdio, Ctrl-A x to quit QEMU.
#   scripts/boot-test.sh [disk.qcow2]
# Headless automation: boot, poll for a serial success marker or an SSH
# banner on the forwarded port, then power the VM off.
#   scripts/boot-test.sh --check [--timeout SECONDS] [--log FILE] [disk.qcow2]
#
# Env overrides: OX_BOOT_DISK, OX_BOOT_TIMEOUT, OX_BOOT_LOG,
# OX_BOOT_SUCCESS_REGEX, OX_QEMU_BIN, OX_QEMU_MEMORY (MiB), OX_QEMU_CPUS,
# OX_SSH_PORT, OX_COCKPIT_PORT, OX_OVMF_CODE.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  cat <<'USAGE'
Usage: scripts/boot-test.sh [--check] [--timeout SECONDS] [--log FILE] [disk.qcow2]
  --check          Headless: succeed on serial marker or SSH banner, then stop VM
  --timeout N      Seconds to wait in --check mode (default: 180)
  --log FILE       Serial log in --check mode (default: output/boot-test-serial.log)
  -h, --help       Show this help
Env: OX_BOOT_DISK OX_BOOT_TIMEOUT OX_BOOT_LOG OX_BOOT_SUCCESS_REGEX
     OX_QEMU_BIN OX_QEMU_MEMORY OX_QEMU_CPUS OX_SSH_PORT OX_COCKPIT_PORT OX_OVMF_CODE
USAGE
}

mode="interactive"
disk="${OX_BOOT_DISK:-output/qcow2/disk.qcow2}"
timeout_s="${OX_BOOT_TIMEOUT:-180}"
log="${OX_BOOT_LOG:-output/boot-test-serial.log}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check) mode="check"; shift ;;
    --timeout)
      [ "$#" -ge 2 ] || { echo "--timeout needs a value" >&2; exit 2; }
      timeout_s="$2"; shift 2 ;;
    --log)
      [ "$#" -ge 2 ] || { echo "--log needs a value" >&2; exit 2; }
      log="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    *) disk="$1"; shift ;;
  esac
done
[ "$#" -eq 0 ] || disk="$1"

case "$timeout_s" in
  ''|*[!0-9]*) echo "timeout must be a positive integer: $timeout_s" >&2; exit 2 ;;
esac
[ -f "$disk" ] || { echo "missing $disk - run scripts/build-qcow2.sh first" >&2; exit 1; }

qemu_bin="${OX_QEMU_BIN:-qemu-system-x86_64}"
command -v "$qemu_bin" >/dev/null 2>&1 || {
  echo "missing $qemu_bin - install qemu-system-x86 (Fedora: qemu-system-x86-core)" >&2
  exit 1
}

ssh_port="${OX_SSH_PORT:-2222}"
cockpit_port="${OX_COCKPIT_PORT:-9090}"
args=(
  -m "${OX_QEMU_MEMORY:-4096}"
  -smp "${OX_QEMU_CPUS:-2}"
  -drive "file=$disk,format=qcow2,if=virtio"
  -netdev "user,id=net0,hostfwd=tcp::$ssh_port-:22,hostfwd=tcp::$cockpit_port-:9090"
  -device "virtio-net-pci,netdev=net0"
)
if [ -w /dev/kvm ]; then
  args+=(-machine "q35,accel=kvm" -cpu host)
else
  echo "warning: /dev/kvm not writable, falling back to TCG (slow)" >&2
  args+=(-machine "q35,accel=tcg" -cpu max)
fi

ovmf="${OX_OVMF_CODE:-}"
if [ -n "$ovmf" ] && [ ! -f "$ovmf" ]; then
  echo "OX_OVMF_CODE not found: $ovmf" >&2; exit 1
fi
if [ -z "$ovmf" ]; then
  for f in /usr/share/edk2/ovmf/OVMF_CODE.fd \
           /usr/share/OVMF/OVMF_CODE_4M.fd \
           /usr/share/OVMF/OVMF_CODE.fd \
           /usr/share/edk2/x64/OVMF_CODE.fd \
           /usr/share/qemu-kvm/edk2-x86_64-code.fd; do
    if [ -f "$f" ]; then ovmf="$f"; break; fi
  done
fi
if [ -n "$ovmf" ]; then
  args+=(-bios "$ovmf")
else
  echo "warning: no OVMF firmware found, trying legacy BIOS boot" >&2
fi

if [ "$mode" = "interactive" ]; then
  echo "Booting $disk (SSH localhost:$ssh_port, Cockpit localhost:$cockpit_port, Ctrl-A x quits)"
  exec "$qemu_bin" "${args[@]}" -nographic -serial "mon:stdio"
fi

# Headless check: success = serial marker or a real SSH banner from the guest.
# Note: the serial marker needs a serial console in the image; the SSH banner
# does not, but needs sshd enabled and first-boot provisioning finished.
success_regex="${OX_BOOT_SUCCESS_REGEX:-login:|multi-user\.target|Reached target Multi-User}"
mkdir -p "$(dirname "$log")"
: > "$log"
echo "Boot check: $disk, timeout ${timeout_s}s, serial log $log"
"$qemu_bin" "${args[@]}" -display none -serial "file:$log" -monitor none &
qpid="$!"
cleanup() { kill "$qpid" 2>/dev/null || true; wait "$qpid" 2>/dev/null || true; }
trap cleanup EXIT

deadline=$((SECONDS + timeout_s))
while kill -0 "$qpid" 2>/dev/null; do
  if grep -Eiq "$success_regex" "$log"; then
    echo "boot check passed: serial success marker in $log"
    exit 0
  fi
  if command -v ssh-keyscan >/dev/null 2>&1 &&
     ssh-keyscan -T 2 -p "$ssh_port" 127.0.0.1 2>/dev/null | grep -q .; then
    echo "boot check passed: SSH banner on localhost:$ssh_port"
    exit 0
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "boot check failed: no success marker within ${timeout_s}s" >&2
    tail -n 40 "$log" >&2 || true
    exit 1
  fi
  sleep 5
done

echo "boot check failed: QEMU exited before a success marker" >&2
tail -n 40 "$log" >&2 || true
exit 1
