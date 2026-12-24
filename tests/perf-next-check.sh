#!/bin/bash
# Speed round 3 guards (docs/perf-next.md): services that used to sit
# in the boot transaction / idle set without earning it stay out.
set -euo pipefail
cd "$(dirname "$0")/.."
preset=rootfs/usr/lib/systemd/system-preset/80-oxidation.preset
need() { grep -qF "$2" "$1" || { echo "FAIL: $3"; exit 1; }; }
need "$preset" "disable nfs-client.target" "preset: NFS client stack off by default"
need "$preset" "disable gssproxy.service" "preset: gssproxy idle daemon off"
need "$preset" "disable bootloader-update.service" "preset: bootloader update deferred"
need "$preset" "enable oxidation-bootloader-update.timer" "preset: bootloader timer on"
need Containerfile "nfs-client.target gssproxy.service bootloader-update.service" "image: base enable symlinks removed"
need Containerfile "oxidation-bootloader-update.timer" "image: bootloader timer enabled"
need rootfs/usr/lib/systemd/system/oxidation-bootloader-update.timer "Unit=bootloader-update.service" "timer starts bootloader-update"
need rootfs/usr/lib/systemd/system/ntpd-rs.service.d/10-oxidation.conf "After=network.target" "ntpd-rs: off network-online"
if grep -q "^After=network.target" rootfs/usr/lib/systemd/system/oxidation-agent.service; then
  echo "FAIL: oxidation-agent still ordered after network.target (loopback only)"; exit 1
fi
need benchmarks/vm-compare/probe.sh "cloud-init analyze show" "probe: cloud-init module blame captured"
echo "perf-next-check: PASS"
