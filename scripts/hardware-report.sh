#!/usr/bin/env bash
# Read-only hardware report for triage/support. Changes nothing.
set -uo pipefail
echo "== Oxidation hardware report =="
echo "date: $(date -Is 2>/dev/null || date)"
echo "kernel: $(uname -srm 2>/dev/null)"
[ -r /etc/os-release ] && grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
echo "-- cpu --"
grep -m1 'model name' /proc/cpuinfo 2>/dev/null || true
echo "cpus: $(nproc 2>/dev/null || echo unknown)"
echo "-- memory --"
grep -E '^(MemTotal|MemAvailable|SwapTotal):' /proc/meminfo 2>/dev/null || true
echo "-- disks --"
command -v lsblk >/dev/null && lsblk -d -o NAME,SIZE,TYPE,MODEL 2>/dev/null || true
echo "-- network --"
command -v ip >/dev/null && ip -brief address 2>/dev/null || true
echo "-- boot mode --"
[ -d /sys/firmware/efi ] && echo "UEFI" || echo "BIOS/legacy or unknown"
[ -r /sys/firmware/efi/efivars/SecureBoot-* ] 2>/dev/null \
  && echo "SecureBoot efivar present" || echo "SecureBoot efivar not readable"
echo "-- failed units --"
command -v systemctl >/dev/null \
  && systemctl --failed --no-legend 2>/dev/null || echo "systemctl unavailable"
