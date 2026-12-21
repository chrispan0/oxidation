#!/bin/bash
# QEMU boot test for output/qcow2/disk.qcow2 (UEFI if OVMF present).
set -euo pipefail
cd "$(dirname "$0")/.."
DISK="${1:-output/qcow2/disk.qcow2}"
[ -f "$DISK" ] || { echo "missing $DISK - run scripts/build-qcow2.sh first"; exit 1; }
OVMF=""
for f in /usr/share/edk2/ovmf/OVMF_CODE.fd /usr/share/OVMF/OVMF_CODE.fd; do
  [ -f "$f" ] && OVMF="-bios $f" && break
done
exec qemu-system-x86_64 -machine q35,accel=kvm:tcg -cpu host -m 4096 -smp 2 \
  $OVMF -drive file="$DISK",format=qcow2,if=virtio \
  -netdev user,id=net0,hostfwd=tcp::2222-:22,hostfwd=tcp::9090-:9090 \
  -device virtio-net-pci,netdev=net0 -nographic -serial mon:stdio
