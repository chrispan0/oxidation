#!/bin/bash
# QEMU boot test for output/qcow2/disk.qcow2 (UEFI if OVMF present).
#
# Interactive (default): serial console on stdio, Ctrl-A x to quit QEMU.
# The disk is opened read-write, so guest writes persist in the artifact
# (and invalidate its recorded sha256).
#   scripts/boot-test.sh [disk.qcow2]
# Headless automation: boot, poll for a serial success marker or an SSH
# banner on the forwarded port, then power the VM off. The drive is
# snapshot=on, so the artifact and its hash are not modified.
#   scripts/boot-test.sh --check [--timeout SECONDS] [--log FILE] [disk.qcow2]
# A serial marker or SSH banner alone is NOT proof of a bootc boot: use
# --then to run an authenticated probe while the VM is still up (see
# scripts/boot-proof.sh).
#
# Env overrides: OX_BOOT_DISK, OX_BOOT_TIMEOUT, OX_BOOT_LOG,
# OX_BOOT_SUCCESS_REGEX, OX_QEMU_BIN, OX_QEMU_MEMORY (MiB), OX_QEMU_CPUS,
# OX_SSH_PORT, OX_COCKPIT_PORT, OX_OVMF_CODE, OX_OVMF_VARS_TEMPLATE, OX_BOOT_POLL (seconds between
# --check polls, default 5; tests lower it).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/artifact-lib.sh
. "$PWD/scripts/artifact-lib.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/boot-test.sh [--check] [--dry-run] [--timeout SECONDS] [--log FILE]
                            [--verify-manifest] [--max-age-hours N]
                            [--expect-fingerprint SHA256:...] [disk.qcow2]
                            [--then COMMAND [ARG...]]
  --check               Headless: succeed on serial marker or SSH banner, then stop VM.
                        Drive is snapshot=on (artifact unchanged). Refuses if the SSH
                        or Cockpit forwarded port already accepts connections.
  --dry-run             Validate everything and print the QEMU command; start and
                        write nothing (works with and without --check).
  --timeout N           Seconds to wait in --check mode, > 0 (default: 180)
  --log FILE            Serial log in --check mode (default: output/boot-test-serial.log)
  --verify-manifest     Require sibling manifest.txt + <disk>.sha256 to match the disk
                        (hash, size, fields, built_utc fresh and not future, SSH key
                        fields consistent). Off by default.
  --max-age-hours N     Freshness window for --verify-manifest (default: 24)
  --expect-fingerprint  Implies --verify-manifest; embedded key must have this fingerprint
  --then COMMAND...     --check only, must be last: after the success marker, run COMMAND
                        with the VM still up; its exit status is the result
  -h, --help            Show this help
Env: OX_BOOT_DISK OX_BOOT_TIMEOUT OX_BOOT_LOG OX_BOOT_SUCCESS_REGEX
     OX_QEMU_BIN OX_QEMU_MEMORY OX_QEMU_CPUS OX_SSH_PORT OX_COCKPIT_PORT
     OX_OVMF_CODE OX_OVMF_VARS_TEMPLATE
USAGE
}

rc_die=2
die() { echo "$*" >&2; exit "$rc_die"; }
posint() { [[ "$2" =~ ^[1-9][0-9]{0,8}$ ]] || die "$1 must be a positive integer: $2"; }
portnum() {
  [[ "$2" =~ ^[1-9][0-9]{0,4}$ ]] || die "$1 must be a port in 1-65535: $2"
  (( $2 <= 65535 )) || die "$1 must be a port in 1-65535: $2"
}
port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

mode="interactive"
dry_run=0
verify=0
max_age=24
expect_fp=""
then_cmd=()
disk="${OX_BOOT_DISK:-output/qcow2/disk.qcow2}"
timeout_s="${OX_BOOT_TIMEOUT:-180}"
log="${OX_BOOT_LOG:-output/boot-test-serial.log}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check) mode="check"; shift ;;
    --dry-run) dry_run=1; shift ;;
    --verify-manifest) verify=1; shift ;;
    --max-age-hours)
      [ "$#" -ge 2 ] || die "--max-age-hours needs a value"
      max_age="$2"; shift 2 ;;
    --expect-fingerprint)
      [ "$#" -ge 2 ] || die "--expect-fingerprint needs a value"
      expect_fp="$2"; verify=1; shift 2 ;;
    --timeout)
      [ "$#" -ge 2 ] || die "--timeout needs a value"
      timeout_s="$2"; shift 2 ;;
    --log)
      [ "$#" -ge 2 ] || die "--log needs a value"
      log="$2"; shift 2 ;;
    --then)
      shift
      [ "$#" -ge 1 ] || die "--then needs a command"
      then_cmd=("$@"); break ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    *) disk="$1"; shift ;;
  esac
done
if [ "${#then_cmd[@]}" -eq 0 ]; then
  [ "$#" -eq 0 ] || disk="$1"
fi
[ "${#then_cmd[@]}" -eq 0 ] || [ "$mode" = "check" ] || die "--then requires --check"

ssh_port="${OX_SSH_PORT:-2222}"
cockpit_port="${OX_COCKPIT_PORT:-9090}"
success_regex="${OX_BOOT_SUCCESS_REGEX:-login:|multi-user\.target|Reached target Multi-User}"
mem="${OX_QEMU_MEMORY:-4096}"
cpus="${OX_QEMU_CPUS:-2}"

posint timeout "$timeout_s"
posint "OX_QEMU_MEMORY" "$mem"
posint "OX_QEMU_CPUS" "$cpus"
posint "--max-age-hours" "$max_age"
posint "OX_BOOT_POLL" "${OX_BOOT_POLL:-5}"
portnum "OX_SSH_PORT" "$ssh_port"
portnum "OX_COCKPIT_PORT" "$cockpit_port"
[ "$ssh_port" != "$cockpit_port" ] || die "OX_SSH_PORT and OX_COCKPIT_PORT must differ: $ssh_port"
[ -n "$success_regex" ] || die "OX_BOOT_SUCCESS_REGEX must not be empty"
re_rc=0
grep -Eiq -- "$success_regex" /dev/null 2>/dev/null || re_rc=$?
[ "$re_rc" -le 1 ] || die "OX_BOOT_SUCCESS_REGEX is not a valid extended regex: $success_regex"
if grep -Eiq -- "$success_regex" <<< ""; then
  die "OX_BOOT_SUCCESS_REGEX matches an empty line and would pass on any output: $success_regex"
fi

rc_die=1
[ -f "$disk" ] || die "missing $disk - run scripts/build-qcow2.sh first"
[ -s "$disk" ] || die "$disk is empty - rebuild with scripts/build-qcow2.sh"
if [ "$verify" -eq 1 ]; then
  art_verify "$(dirname "$disk")" "$(basename "$disk")" "$max_age" "$expect_fp" ||
    die "refusing to boot: manifest verification failed (boot_tested stays no)"
fi

qemu_bin="${OX_QEMU_BIN:-qemu-system-x86_64}"
if ! command -v "$qemu_bin" >/dev/null 2>&1; then
  msg="missing $qemu_bin - install qemu-system-x86 (Fedora: qemu-system-x86-core)"
  if [ "$dry_run" -eq 1 ]; then echo "WARN: $msg (a real run would fail)" >&2; else die "$msg"; fi
fi

drive="file=${disk//,/,,},format=qcow2,if=virtio"
[ "$mode" = "check" ] && drive="$drive,snapshot=on"
args=(
  -m "$mem"
  -smp "$cpus"
  -drive "$drive"
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:$ssh_port-:22,hostfwd=tcp:127.0.0.1:$cockpit_port-:9090"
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
  die "OX_OVMF_CODE not found: $ovmf"
fi
[ -n "$ovmf" ] || ovmf=$(art_find_ovmf)
if [ -z "$ovmf" ]; then
  echo "warning: no OVMF firmware found, trying legacy BIOS boot" >&2
fi

if [ "$mode" = "interactive" ]; then
  final=(-nographic -serial "mon:stdio")
else
  final=(-display none -serial "file:$log" -monitor none)
fi

if [[ "$mode" == check ]]; then
  for protected in "$disk" "$disk.sha256" "$(dirname "$disk")/manifest.txt" "$(dirname "$disk")/BUILD-INCOMPLETE.txt"; do
    if [[ "$log" -ef "$protected" ]]; then
      die "serial log $log aliases a protected artifact file: $protected"
    fi
  done
fi

if [ "$dry_run" -eq 1 ]; then
  art_ovmf_firmware_args "$ovmf" '<scratch>/OVMF_VARS.run.fd' dry-run || exit 1
  args+=("${art_firmware_args[@]}")
  echo "Dry run (boot-test, $mode): nothing started, nothing written."
  printf 'QEMU command:'; printf ' %q' "$qemu_bin" "${args[@]}" "${final[@]}"; printf '\n'
  if [ "$mode" = "check" ]; then
    echo "Drive: snapshot=on (artifact not modified); serial log would be $log; timeout ${timeout_s}s"
    echo "Success regex: $success_regex"
    if [ "${#then_cmd[@]}" -gt 0 ]; then printf 'Then (VM still up):'; printf ' %q' "${then_cmd[@]}"; printf '\n'; fi
  else
    echo "Drive: persistent (guest writes change the artifact and invalidate its sha256)"
  fi
  for p in "$ssh_port" "$cockpit_port"; do
    if port_busy "$p"; then echo "Port $p: IN USE (a real --check run would refuse)"; else echo "Port $p: free"; fi
  done
  if [ "$verify" -eq 1 ]; then echo "Manifest: verified (see verify line above)"; else echo "Manifest: not verified (pass --verify-manifest)"; fi
  exit 0
fi

# A listener already on a forwarded port would false-pass the SSH banner probe.
if [[ "$mode" == check ]]; then
  for p in "$ssh_port" "$cockpit_port"; do
    if port_busy "$p"; then
      die "port $p on 127.0.0.1 already accepts connections; refusing (free it or set OX_SSH_PORT/OX_COCKPIT_PORT)"
    fi
  done
fi

scratch=""
qpid=""
then_pid=""
# shellcheck disable=SC2317,SC2329 # Invoked by the EXIT trap.
cleanup() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM HUP
  if [[ -n "$then_pid" ]]; then
    kill -TERM "$then_pid" 2>/dev/null || true
    wait "$then_pid" 2>/dev/null || true
  fi
  if [[ -n "$qpid" ]]; then
    kill -TERM "$qpid" 2>/dev/null || true
    wait "$qpid" 2>/dev/null || true
  fi
  if [[ -n "$scratch" ]]; then rm -rf -- "$scratch"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

if [[ -n "$ovmf" ]]; then
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/boot-test.XXXXXXXX")
fi
art_ovmf_firmware_args "$ovmf" "$scratch/OVMF_VARS.run.fd" || exit 1
args+=("${art_firmware_args[@]}")

if [[ "$mode" == interactive ]]; then
  echo "Booting $disk (SSH localhost:$ssh_port, Cockpit localhost:$cockpit_port, Ctrl-A x quits; disk is writable)"
  "$qemu_bin" "${args[@]}" "${final[@]}" <&0 &
  qpid=$!
  rc=0
  wait "$qpid" || rc=$?
  qpid=""
  exit "$rc"
fi

# Headless check: success = serial marker or a real SSH banner from the guest.
# Note: the serial marker needs a serial console in the image; the SSH banner
# does not, but needs sshd enabled and first-boot provisioning finished.
mkdir -p "$(dirname "$log")"
: > "$log"
echo "Boot check: $disk (snapshot), timeout ${timeout_s}s, serial log $log"
"$qemu_bin" "${args[@]}" "${final[@]}" &
qpid=$!

passed() {
  echo "boot check passed: $1"
  if [ "${#then_cmd[@]}" -gt 0 ]; then
    then_rc=0
    "${then_cmd[@]}" <&0 &
    then_pid=$!
    wait "$then_pid" || then_rc=$?
    then_pid=""
    [ "$then_rc" -eq 0 ] || echo "boot check: --then command failed (exit $then_rc)" >&2
    exit "$then_rc"
  fi
  exit 0
}

deadline=$((SECONDS + timeout_s))
while kill -0 "$qpid" 2>/dev/null; do
  remaining=$((deadline - SECONDS))
  if [ "$remaining" -le 0 ]; then
    echo "boot check failed: no success marker within ${timeout_s}s" >&2
    tail -n 40 "$log" >&2 || true
    exit 1
  fi
  if grep -Eiq -- "$success_regex" "$log"; then
    passed "serial success marker in $log"
  fi
  probe_t=$(( remaining < 2 ? remaining : 2 ))
  if command -v ssh-keyscan >/dev/null 2>&1 &&
     ssh-keyscan -T "$probe_t" -p "$ssh_port" 127.0.0.1 >/dev/null 2>&1 &&
     [ "$SECONDS" -lt "$deadline" ]; then
    passed "SSH banner on localhost:$ssh_port"
  fi
  remaining=$((deadline - SECONDS))
  [ "$remaining" -gt 0 ] || continue
  poll=${OX_BOOT_POLL:-5}; [ "$poll" -gt "$remaining" ] && poll=$remaining
  sleep "$poll"
done

echo "boot check failed: QEMU exited before a success marker" >&2
tail -n 40 "$log" >&2 || true
exit 1
