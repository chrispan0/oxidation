#!/bin/bash
# A structural pass proves bootable layout only. A serial marker or SSH banner
# shows the installer environment reached that point. Neither proves a completed
# install, Secure Boot, or live-GUI kernel append scope.
# Split OVMF uses read-only CODE pflash and a scratch VARS copy.
# The ISO is read-only and the script leaves the manifest and boot_tested alone.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/artifact-lib.sh
. "$PWD/scripts/artifact-lib.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/iso-boot-test.sh [--check|--structural] [--dry-run]
        [--timeout N] [--log FILE] [--screendump FILE] [--verify-manifest]
        [--max-age-hours N] [--target-size-gb N] [--keep-target]
        [install.iso] [--then COMMAND [ARG...]]
  --check              Default. Check ISO layout if xorriso is available, then
                       boot in QEMU with a read-only ISO and disposable target.
  --structural         Check UEFI El Torito and required ISO files with xorriso.
  --dry-run            Validate and print the plan without writing or booting.
  --timeout N          Seconds to wait for a marker (default: 300).
  --log FILE           Serial log (default: output/iso-boot-serial.log).
  --screendump FILE    Timeout screenshot (default: output/iso-boot-screendump.ppm).
  --verify-manifest    Require matching sibling manifest.txt and install.iso.sha256.
  --max-age-hours N    Manifest freshness window (default: 24).
  --target-size-gb N   Scratch disk size, 5 to 200 GiB (default: 20).
  --keep-target        Keep the scratch disk and print its path.
  --then COMMAND...    Check mode only, must be last. Run after a marker with the
                       VM still up and return the command's exit status.
  -h, --help           Show this help.

Default ISO: output/bootiso/install.iso
Env: OX_BOOT_ISO OX_ISO_TIMEOUT OX_ISO_LOG OX_ISO_SUCCESS_REGEX (case insensitive)
     OX_QEMU_BIN OX_QEMU_MEMORY (4096 MiB) OX_QEMU_CPUS (2) OX_SSH_PORT (2222)
     OX_OVMF_CODE OX_OVMF_VARS_TEMPLATE OX_ISO_POLL (5 seconds) OX_XORRISO_BIN (xorriso)

Structural success proves bootable layout only. A serial or SSH marker shows
the installer environment reached that point. Neither proves a completed
install, Secure Boot, or live-GUI kernel append scope.
Split OVMF uses read-only CODE pflash and a scratch VARS copy.
A live VM with no marker at timeout is INCONCLUSIVE (exit 3). Use the log and
screendump to assess the boot. The script never updates boot_tested.
USAGE
}

die() { local rc=$1; shift; echo "$*" >&2; exit "$rc"; }
warn() { echo "WARNING: $*" >&2; }
posint() { [[ "$2" =~ ^[1-9][0-9]{0,8}$ ]] || die 2 "$1 must be a positive integer: $2"; }
print_cmd() { printf '%s:' "$1"; shift; printf ' %q' "$@"; printf '\n'; }

mode=""
dry_run=0
verify=0
keep_target=0
max_age=24
target_size=20
then_cmd=()
iso_arg=""
timeout_s="${OX_ISO_TIMEOUT-300}"
log="${OX_ISO_LOG:-output/iso-boot-serial.log}"
screendump=output/iso-boot-screendump.ppm
declare -A seen=()

while (( $# )); do
  case "$1" in
    --check|--structural)
      [[ -z "$mode" || "$mode" == "${1#--}" ]] || die 2 "--check and --structural conflict"
      mode="${1#--}"; shift ;;
    --dry-run) dry_run=1; shift ;;
    --verify-manifest) verify=1; shift ;;
    --keep-target) keep_target=1; shift ;;
    --timeout|--log|--screendump|--max-age-hours|--target-size-gb)
      [[ -z "${seen[$1]:-}" ]] || die 2 "$1 may only be given once"
      seen[$1]=1
      [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die 2 "$1 needs a value"
      case "$1" in
        --timeout) timeout_s="$2" ;;
        --log) log="$2" ;;
        --screendump) screendump="$2" ;;
        --max-age-hours) max_age="$2" ;;
        --target-size-gb) target_size="$2" ;;
      esac
      shift 2 ;;
    --then)
      shift
      [[ $# -ge 1 && -n "$1" ]] || die 2 "--then needs a command"
      then_cmd=("$@"); break ;;
    -h|--help) usage; exit 0 ;;
    -*) die 2 "unknown option: $1" ;;
    *)
      [[ -z "$iso_arg" && -n "$1" ]] || die 2 "expected one ISO path"
      iso_arg="$1"; shift ;;
  esac
done
mode="${mode:-check}"
[[ "${#then_cmd[@]}" -eq 0 || "$mode" == check ]] || die 2 "--then requires --check"

iso="${iso_arg:-${OX_BOOT_ISO:-output/bootiso/install.iso}}"
[[ "$iso" == /* ]] || iso="$PWD/$iso"
ssh_port="${OX_SSH_PORT-2222}"
mem="${OX_QEMU_MEMORY-4096}"
cpus="${OX_QEMU_CPUS-2}"
poll="${OX_ISO_POLL-5}"
success_regex="${OX_ISO_SUCCESS_REGEX-anaconda|Starting installer|oxidation-installer|Reached target|login:}"

posint timeout "$timeout_s"
posint OX_QEMU_MEMORY "$mem"
posint OX_QEMU_CPUS "$cpus"
posint OX_ISO_POLL "$poll"
posint --max-age-hours "$max_age"
if ! [[ "$ssh_port" =~ ^[1-9][0-9]{0,4}$ ]] || (( ssh_port > 65535 )); then
  die 2 "OX_SSH_PORT must be a port in 1-65535: $ssh_port"
fi
if ! [[ "$target_size" =~ ^[1-9][0-9]{0,2}$ ]] || (( target_size < 5 || target_size > 200 )); then
  die 2 "--target-size-gb must be an integer in 5..200: $target_size"
fi
re_rc=0
grep -Eiq -- "$success_regex" /dev/null 2>/dev/null || re_rc=$?
(( re_rc <= 1 )) || die 2 "OX_ISO_SUCCESS_REGEX is not a valid extended regex: $success_regex"
if grep -Eiq -- "$success_regex" <<< ""; then
  die 2 "OX_ISO_SUCCESS_REGEX matches an empty line and would pass on any output: $success_regex"
fi

[[ -f "$iso" && -s "$iso" ]] ||
  die 1 "missing or empty ISO: $iso. Run scripts/build-iso.sh (needs rootful Podman via sudo)."
iso_dir=$(dirname -- "$iso")
if (( verify )); then
  art_verify "$iso_dir" "$(basename -- "$iso")" "$max_age" ||
    die 1 "refusing ISO check: manifest verification failed"
fi

xorriso_bin="${OX_XORRISO_BIN:-xorriso}"
report_cmd=("$xorriso_bin" -indev "$iso" -report_el_torito plain)
list_cmd=("$xorriso_bin" -osirrox on -indev "$iso" -find / -type f)

check_layout() {
  local report files path
  report=$("${report_cmd[@]}" 2>/dev/null) || die 1 "xorriso could not read the El Torito report"
  grep -Eiq '^[[:space:]]*El Torito boot img[[:space:]]*:[[:space:]]*[0-9]+[[:space:]]+UEFI([[:space:]]|$)' <<< "$report" ||
    die 1 "ISO is missing a UEFI El Torito boot image"
  files=$("${list_cmd[@]}" 2>/dev/null) || die 1 "xorriso could not list ISO files"
  grep -Eiq "^'/EFI/BOOT/BOOT(X64|AA64)\.EFI'$" <<< "$files" ||
    die 1 "ISO is missing /EFI/BOOT/BOOTX64.EFI or /EFI/BOOT/BOOTAA64.EFI"
  for path in '/EFI/(.*/)?grub\.cfg' '/images/install\.img' '/\.(treeinfo|discinfo)'; do
    if ! grep -Eiq "^'${path}'$" <<< "$files"; then
      local name
      case "$path" in
        /EFI/*) name="grub.cfg under /EFI/" ;;
        /images/*) name=/images/install.img ;;
        *) name="/.treeinfo or /.discinfo" ;;
      esac
      [[ "$mode" == check ]] || die 1 "ISO is missing $name"
      warn "ISO is missing $name; continuing to the QEMU check"
    fi
  done
}

if ! command -v "$xorriso_bin" >/dev/null 2>&1; then
  if [[ "$mode" == structural && "$dry_run" -eq 0 ]]; then
    die 1 "missing $xorriso_bin; install xorriso for structural checks"
  fi
  warn "missing $xorriso_bin; ISO layout checks unavailable"
elif [[ "$mode" == check || "$dry_run" -eq 0 ]]; then
  check_layout
fi
if [[ "$mode" == structural ]]; then
  if (( dry_run )); then
    echo "Dry run (structural): nothing written."
    print_cmd "El Torito command" "${report_cmd[@]}"
    print_cmd "File list command" "${list_cmd[@]}"
    echo "Required: UEFI El Torito, EFI boot binary, grub.cfg under /EFI/, /images/install.img and /.treeinfo or /.discinfo (BIB Anaconda ISOs carry .discinfo, no .treeinfo)."
  else
    echo "ISO structural check passed: bootable layout only"
  fi
  exit 0
fi

# Check both canonical paths (including absent sidecars) and existing inodes.
guard_outputs() {
  local file resolved protected canonical
  local iso_path
  iso_path=$(realpath -m -- "$iso")
  for file in "$log" "$screendump"; do
    resolved=$(realpath -m -- "$file")
    for protected in "$iso" "$iso.sha256" "$iso_dir/manifest.txt" "$iso_dir/BUILD-INCOMPLETE.txt" \
      "$iso_path.sha256" "${iso_path%/*}/manifest.txt" "${iso_path%/*}/BUILD-INCOMPLETE.txt"; do
      canonical=$(realpath -m -- "$protected")
      if [[ "$resolved" == "$canonical" || "$file" -ef "$protected" ]]; then
        die 1 "output $file aliases a protected artifact file: $protected"
      fi
    done
  done
  if [[ "$(realpath -m -- "$log")" == "$(realpath -m -- "$screendump")" || "$log" -ef "$screendump" ]]; then
    die 1 "serial log and screendump must be different files"
  fi
}
guard_outputs

qemu_bin="${OX_QEMU_BIN:-qemu-system-x86_64}"
if ! command -v "$qemu_bin" >/dev/null 2>&1; then
  (( dry_run )) || die 1 "missing $qemu_bin; install QEMU"
  warn "missing $qemu_bin; a real run would fail"
fi

machine=(-machine "q35,accel=kvm" -cpu host)
if [[ ! -w /dev/kvm ]]; then
  warn "/dev/kvm not writable, falling back to TCG (slow)"
  machine=(-machine "q35,accel=tcg" -cpu max)
fi
ovmf="${OX_OVMF_CODE:-}"
[[ -z "$ovmf" || -f "$ovmf" ]] || die 1 "OX_OVMF_CODE not found: $ovmf"
[[ -n "$ovmf" ]] || ovmf=$(art_find_ovmf)
if [[ -z "$ovmf" ]]; then
  warn "no OVMF firmware found, trying legacy BIOS boot"
fi

target_format=raw
if command -v qemu-img >/dev/null 2>&1; then
  target_format=qcow2
fi
qemu_args() {
  local target=$1 monitor=$2
  args=(
    -m "$mem" -smp "$cpus"
    "${machine[@]}" "${art_firmware_args[@]}"
    -drive "file=${iso//,/,,},format=raw,media=cdrom,readonly=on"
    -drive "file=${target//,/,,},format=$target_format,if=virtio"
    -boot order=d
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$ssh_port-:22"
    -device "virtio-net-pci,netdev=net0"
    -display none -serial "file:$log"
    -monitor "unix:${monitor//,/,,},server,nowait"
  )
}
port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$ssh_port") 2>/dev/null; }

if (( dry_run )); then
  art_ovmf_firmware_args "$ovmf" '<scratch>/OVMF_VARS.run.fd' dry-run || exit 1
  qemu_args "<scratch>/target.$target_format" '<scratch>/monitor.sock'
  echo "Dry run (check): no VM started, nothing written."
  print_cmd "QEMU command" "$qemu_bin" "${args[@]}"
  echo "Plan: create a ${target_size} GiB $target_format scratch target in a temporary directory."
  if (( keep_target )); then echo "Keep the scratch target after the run."; fi
  echo "Poll serial log $log or SSH port $ssh_port for up to ${timeout_s}s. On timeout, try screendump $screendump."
  echo "Success regex: $success_regex"
  if (( ${#then_cmd[@]} )); then print_cmd "Then (VM still up)" "${then_cmd[@]}"; fi
  if port_busy; then warn "port $ssh_port already accepts connections; a real run would refuse"; fi
  exit 0
fi

if port_busy; then
  die 1 "port $ssh_port on 127.0.0.1 already accepts connections; free it or set OX_SSH_PORT"
fi

scratch=$(mktemp -d "${TMPDIR:-/tmp}/iso-boot-test.XXXXXXXX")
scratch=$(realpath -- "$scratch")
target="$scratch/target.$target_format"
monitor="$scratch/monitor.sock"
qpid=""
then_pid=""
# shellcheck disable=SC2317,SC2329 # Invoked by the EXIT trap.
cleanup() {
  local rc=$? pid
  trap - EXIT
  trap '' INT TERM HUP
  for pid in "$then_pid" "$qpid"; do
    [[ -n "$pid" ]] || continue
    kill -TERM "$pid" 2>/dev/null || true
  done
  for pid in "$then_pid" "$qpid"; do
    [[ -n "$pid" ]] || continue
    if kill -0 "$pid" 2>/dev/null; then
      sleep 0.2
      kill -KILL "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
  done
  if (( keep_target )) && [[ -f "$target" ]]; then
    rm -f -- "$scratch/OVMF_VARS.run.fd"
    echo "Kept scratch target: $target"
  else
    rm -rf -- "$scratch"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

art_ovmf_firmware_args "$ovmf" "$scratch/OVMF_VARS.run.fd" || exit 1

if [[ "$target_format" == qcow2 ]]; then
  qemu-img create -f qcow2 "$target" "${target_size}G"
else
  truncate -s "${target_size}G" -- "$target"
fi

mkdir -p -- "$(dirname -- "$log")"
guard_outputs
: > "$log"
qemu_args "$target" "$monitor"
echo "ISO boot check: $iso, timeout ${timeout_s}s, serial log $log"
"$qemu_bin" "${args[@]}" &
qpid=$!

passed() {
  echo "ISO boot check passed: $1"
  local then_rc=0
  if (( ${#then_cmd[@]} )); then
    "${then_cmd[@]}" <&0 &
    then_pid=$!
    wait "$then_pid" || then_rc=$?
    then_pid=""
    if (( then_rc )); then warn "--then command failed (exit $then_rc)"; fi
  fi
  exit "$then_rc"
}

capture_screen() {
  if [[ -e "$screendump" || -L "$screendump" ]]; then
    if mkdir -p -- "$(dirname -- "$screendump")"; then
      mv -fT -- "$screendump" "$screendump.prev-$(date -u +%Y%m%dT%H%M%SZ)" || true
    fi
  fi
  local image="$scratch/screen.ppm"
  if ! command -v python3 >/dev/null 2>&1 || ! command -v timeout >/dev/null 2>&1; then
    warn "screendump failed: python3 and timeout are required"
    return
  fi
  if timeout 4s python3 -I - "$monitor" "$image" <<'PY'
import json
import socket
import sys

with socket.socket(socket.AF_UNIX) as monitor:
    monitor.settimeout(2)
    monitor.connect(sys.argv[1])

    def read_prompt():
        tail = b""
        while chunk := monitor.recv(4096):
            tail = (tail + chunk)[-16:]
            if tail.endswith(b"(qemu) "):
                return
        raise RuntimeError("QEMU monitor closed before its prompt")

    read_prompt()
    monitor.sendall(("screendump " + json.dumps(sys.argv[2], ensure_ascii=False) + "\n").encode())
    read_prompt()
PY
  then
    if [[ -s "$image" ]] &&
      mkdir -p -- "$(dirname -- "$screendump")" &&
      mv -fT -- "$image" "$screendump"; then
      echo "Screendump: $screendump"
      return
    fi
  fi
  warn "screendump failed; no screenshot captured for this run"
}

deadline=$((SECONDS + timeout_s))
while kill -0 "$qpid" 2>/dev/null; do
  if grep -Eiq -- "$success_regex" "$log" && kill -0 "$qpid" 2>/dev/null; then
    passed "serial success marker in $log"
  fi
  remaining=$((deadline - SECONDS))
  if (( remaining <= 0 )); then break; fi
  if command -v ssh-keyscan >/dev/null 2>&1 &&
    ssh-keyscan -T 1 -p "$ssh_port" 127.0.0.1 >/dev/null 2>&1 &&
    kill -0 "$qpid" 2>/dev/null; then
    passed "SSH banner on localhost:$ssh_port"
  fi
  remaining=$((deadline - SECONDS))
  if (( remaining > 0 )); then
    sleep "$((poll < remaining ? poll : remaining))"
  fi
done

if kill -0 "$qpid" 2>/dev/null; then
  capture_screen
  die 3 "INCONCLUSIVE: no serial or SSH marker within ${timeout_s}s. This is not proof the ISO is broken: the installer may lack a serial console or SSH. Review the serial log ($log) and any screendump for boot evidence. boot_tested stays no."
fi
tail -n 40 -- "$log" >&2 || true
die 1 "ISO boot check failed: QEMU exited before a success marker"
