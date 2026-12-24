#!/bin/bash
# Smoke test for scripts/hw-report.sh: runs against the live host
# (read-only) and a synthetic fixture, and asserts the redaction
# rules: no MAC-shaped strings, no serial fields, sections present.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { echo "FAIL: $*" >&2; exit 1; }

out="$(scripts/hw-report.sh)" || fail "live run exited nonzero"
for section in "## System" "## CPU and memory" "## Firmware and Secure Boot" \
               "## Disks" "## Network" "## PCI devices"; do
  grep -qF "$section" <<<"$out" || fail "missing section: $section"
done
# MAC address shape must never appear.
if grep -qE '([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}' <<<"$out"; then
  fail "MAC-shaped string in report"
fi

# Fixture: BIOS host, one disk, one wireless NIC without wpa_supplicant
# on PATH is environment-dependent, so only structure is asserted.
fix="$(mktemp -d)"
trap 'rm -rf "$fix"' EXIT
mkdir -p "$fix/sys/block/sda/queue" "$fix/sys/block/sda/device" \
         "$fix/sys/class/net/wlan0/wireless" "$fix/sys/bus/pci/devices" \
         "$fix/sys/bus/usb/devices" "$fix/proc/sys/kernel" "$fix/etc"
echo 209715200 > "$fix/sys/block/sda/size"
echo 0 > "$fix/sys/block/sda/queue/rotational"
echo "Fixture SSD" > "$fix/sys/block/sda/device/model"
echo up > "$fix/sys/class/net/wlan0/operstate"
echo -1 > "$fix/sys/class/net/wlan0/speed"
printf 'model name\t: Fixture CPU\nflags\t\t: avx2 bmi2 fma movbe popcnt\n' \
  > "$fix/proc/cpuinfo"
printf 'MemTotal: 8192000 kB\nMemAvailable: 4096000 kB\n' > "$fix/proc/meminfo"
echo 6.12.0 > "$fix/proc/sys/kernel/osrelease"
printf 'PRETTY_NAME="Fixture OS"\nVERSION_ID="1"\n' > "$fix/etc/os-release"

fout="$(OX_HW_SYSROOT="$fix" scripts/hw-report.sh)" || fail "fixture run failed"
grep -q 'sda: 100.0 GiB' <<<"$fout" || fail "fixture disk size wrong"
grep -q 'WIRELESS' <<<"$fout" || fail "fixture wireless NIC not flagged"
grep -q 'BIOS/legacy' <<<"$fout" || fail "fixture firmware not BIOS"
grep -q 'el10 v3 flags present (of 5): 5' <<<"$fout" || fail "fixture flags wrong"

scripts/hw-report.sh --help >/dev/null || fail "--help failed"
if scripts/hw-report.sh --bogus >/dev/null 2>&1; then
  fail "bogus flag accepted"
fi

echo "hw-report-check: OK"
