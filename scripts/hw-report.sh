#!/bin/bash
# Oxidation hardware report: read-only, for bare-metal beta reports.
#
# Reads /sys and /proc only. The shipped image has no pciutils,
# usbutils, dmidecode or smartmontools (see docs/bare-metal.md), so
# this script must not depend on them. It also runs on any Linux
# live/rescue system before installing.
#
# Redaction: no serial numbers, no MAC addresses, no hostname, no
# IP addresses, no disk UUIDs. Model names and vendor:device IDs
# stay, because those are what a driver bug report needs.
#
# Usage: scripts/hw-report.sh [--output FILE]
# Env:   OX_HW_SYSROOT  prefix for /sys and /proc (fixture tests)
set -uo pipefail

SYS="${OX_HW_SYSROOT:-}/sys"
PROC="${OX_HW_SYSROOT:-}/proc"
ETC="${OX_HW_SYSROOT:-}/etc"
output=""

case "${1:-}" in
  "") ;;
  --output) output="${2:?--output needs a file}" ;;
  -h|--help) echo "usage: scripts/hw-report.sh [--output FILE]"; exit 0 ;;
  *) echo "usage: scripts/hw-report.sh [--output FILE]" >&2; exit 64 ;;
esac

read1() { # read1 FILE -> first line or "unknown"
  local v=""
  [ -r "$1" ] && IFS= read -r v < "$1" 2>/dev/null
  printf '%s' "${v:-unknown}"
}

report() {
  echo "# Oxidation hardware report"
  echo "generated: $(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
  echo "redacted: no serials, MACs, hostname, IPs or disk UUIDs"
  echo

  echo "## System"
  if [ -r "$ETC/os-release" ]; then
    grep -E '^(PRETTY_NAME|VERSION_ID)=' "$ETC/os-release" || true
  fi
  echo "kernel: $(read1 "$PROC/sys/kernel/osrelease") $(uname -m)"
  echo "dmi vendor: $(read1 "$SYS/devices/virtual/dmi/id/sys_vendor")"
  echo "dmi product: $(read1 "$SYS/devices/virtual/dmi/id/product_name")"
  echo "dmi board: $(read1 "$SYS/devices/virtual/dmi/id/board_name")"
  echo "bios: $(read1 "$SYS/devices/virtual/dmi/id/bios_vendor") $(read1 "$SYS/devices/virtual/dmi/id/bios_version") $(read1 "$SYS/devices/virtual/dmi/id/bios_date")"
  if command -v bootc >/dev/null 2>&1; then
    echo "bootc: $(bootc status --format json 2>/dev/null | head -c 400 || echo unavailable)"
  else
    echo "bootc: not present (live/rescue or other distro)"
  fi
  echo

  echo "## CPU and memory"
  grep -m1 'model name' "$PROC/cpuinfo" 2>/dev/null || echo "cpu: unknown"
  echo "cpus online: $(read1 "$SYS/devices/system/cpu/online")"
  grep -m1 '^flags' "$PROC/cpuinfo" 2>/dev/null | tr ' ' '\n' \
    | grep -cxE 'avx2|bmi2|fma|movbe|popcnt' \
    | sed 's/^/el10 v3 flags present (of 5): /' || true
  awk '/^MemTotal:|^MemAvailable:/ {print $1, $2, $3}' "$PROC/meminfo" 2>/dev/null || true
  echo

  echo "## Firmware and Secure Boot"
  if [ -d "$SYS/firmware/efi" ]; then
    echo "firmware: UEFI"
    sb="$SYS/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
    if [ -r "$sb" ]; then
      # 4 attribute bytes, then the value byte.
      val="$(od -An -tu1 -j4 -N1 "$sb" 2>/dev/null | tr -d ' ')"
      echo "secure boot efivar: ${val:-unknown} (1=enabled, 0=disabled)"
    else
      echo "secure boot efivar: unreadable (needs root or efivars not mounted)"
    fi
    echo "efi runtime services: $([ -d "$SYS/firmware/efi/efivars" ] && echo present || echo absent)"
  else
    echo "firmware: BIOS/legacy or masked (no /sys/firmware/efi)"
  fi
  command -v mokutil >/dev/null 2>&1 \
    && echo "mokutil sb-state: $(mokutil --sb-state 2>&1 | head -1)" \
    || echo "mokutil: not installed"
  command -v fwupdmgr >/dev/null 2>&1 \
    && echo "fwupd: present (run 'fwupdmgr get-devices' for firmware versions)" \
    || echo "fwupd: not installed"
  echo

  echo "## Disks (whole devices)"
  local d name size rot model tran
  for d in "$SYS"/block/*; do
    [ -e "$d" ] || continue
    name="$(basename "$d")"
    case "$name" in loop*|ram*|zram*|dm-*) continue ;; esac
    size="$(read1 "$d/size")"
    rot="$(read1 "$d/queue/rotational")"
    model="$(read1 "$d/device/model")"
    tran="unknown"
    case "$name" in nvme*) tran="nvme" ;; sd*|vd*) tran="sata/scsi/virtio" ;;
      mmcblk*) tran="mmc/sd" ;; esac
    if [ "$size" != unknown ]; then
      awk -v n="$name" -v s="$size" -v r="$rot" -v m="$model" -v t="$tran" \
        'BEGIN {printf "%s: %.1f GiB %s rotational=%s model=%s\n", n, s*512/1073741824, t, r, m}'
    else
      echo "$name: size unknown $tran model=$model"
    fi
  done
  echo

  echo "## Network"
  local n drv link speed wireless
  for n in "$SYS"/class/net/*; do
    [ -e "$n" ] || continue
    name="$(basename "$n")"
    [ "$name" = lo ] && continue
    drv="unknown"
    [ -e "$n/device/driver" ] && drv="$(basename "$(readlink -f "$n/device/driver")")"
    link="$(read1 "$n/operstate")"
    speed="$(read1 "$n/speed")"
    wireless="wired"
    [ -d "$n/wireless" ] || [ -d "$n/phy80211" ] && wireless="WIRELESS"
    echo "$name: $wireless driver=$drv state=$link speed=${speed}Mb/s"
    if [ "$wireless" = WIRELESS ]; then
      command -v wpa_supplicant >/dev/null 2>&1 \
        && echo "  wpa_supplicant: present" \
        || echo "  wpa_supplicant: MISSING (Wi-Fi cannot associate; see docs/bare-metal.md)"
    fi
  done
  echo

  echo "## PCI devices by class (vendor:device, driver)"
  local p class vendor device pdrv
  for p in "$SYS"/bus/pci/devices/*; do
    [ -e "$p" ] || continue
    class="$(read1 "$p/class")"
    vendor="$(read1 "$p/vendor")"
    device="$(read1 "$p/device")"
    pdrv="none"
    [ -e "$p/driver" ] && pdrv="$(basename "$(readlink -f "$p/driver")")"
    echo "$(basename "$p") class=$class $vendor:$device driver=$pdrv"
  done
  echo

  echo "## USB devices (vendor:product)"
  local u
  for u in "$SYS"/bus/usb/devices/*; do
    [ -e "$u/idVendor" ] || continue
    echo "$(basename "$u") $(read1 "$u/idVendor"):$(read1 "$u/idProduct") $(read1 "$u/product")"
  done
  echo

  echo "## Kernel modules and failed units"
  if [ -r "$PROC/modules" ]; then
    echo "loaded modules: $(wc -l < "$PROC/modules")"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl --failed --no-legend --plain 2>/dev/null | head -20 \
      || echo "systemctl --failed: unavailable"
  fi
  echo

  echo "## Firmware load errors (dmesg, if readable)"
  if dmesg >/dev/null 2>&1; then
    dmesg 2>/dev/null | grep -iE 'firmware.*(fail|error|not found)|Direct firmware load.*failed' \
      | head -20 || echo "none found"
  else
    echo "dmesg not readable as this user (try sudo); skipped, not a failure"
  fi
}

if [ -n "$output" ]; then
  report > "$output" && echo "wrote $output"
else
  report
fi
