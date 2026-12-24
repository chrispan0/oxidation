#!/bin/bash
# Unattended install proof: boot install.iso in QEMU/UEFI against an empty
# scratch disk, wait for the kickstart poweroff, then boot ONLY the installed
# disk and prove key-only SSH, systemd PID 1 and a booted image in
# `bootc status --json`. Needs no sudo and never touches a real disk: the
# target is a new file (qcow2 via qemu-img, else sparse raw).
# Scope: proves install+boot of THAT iso to a scratch disk only. It is not a
# Secure Boot test, live-GUI check, or bootc-image-builder provenance check.
# Split OVMF uses read-only CODE pflash and shares one scratch VARS copy
# across install and boot to preserve UEFI boot entries. The ISO, manifest
# and boot_tested are never modified.
# With --seed-first-boot the installed disk's FIRST boot also carries a
# NoCloud (cidata) seed: the exact shape that broke when Anaconda left
# 0-byte CA bundle / SSH host keys in /etc (cloud-init crashed importing
# requests, sshd had no host keys). That mode additionally proves
# cloud-init consumed the seed, key-only SSH, NOPASSWD sudo, SELinux
# enforcing, zero failed units, non-empty CA bundle and host keys,
# telemetry disabled, then powers off and boots again WITHOUT the seed
# to prove the hostname and host key persist.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/artifact-lib.sh
. "$PWD/scripts/artifact-lib.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/iso-install-test.sh [--dry-run] [--timeout N] [--boot-timeout N]
        [--target FILE] [--target-size-gb N] --key FILE [--user NAME]
        [--log-dir DIR] [--keep-target] [--verify-manifest] [--allow-degraded]
        [--seed-first-boot] [install.iso]
  --dry-run            Validate and print both QEMU commands; start and write nothing.
  --timeout N          Seconds to wait for the install to power off (default: 1800).
  --boot-timeout N     Seconds to wait for authenticated SSH on the installed disk (default: 300).
  --target FILE        Scratch disk to create. Must not exist, or be an empty regular file.
                       A user-supplied target is always kept.
  --target-size-gb N   Scratch disk size, 10 to 200 GiB (default: 20).
  --key FILE           Private SSH key whose public half the kickstart authorizes (required;
                       must not be group/world accessible).
  --user NAME          Login user (default: oxidation).
  --log-dir DIR        Serial logs and screendump (default: output/iso-install-test).
  --keep-target        Keep the temp scratch disk and print its path.
  --verify-manifest    Require matching sibling manifest.txt and install.iso.sha256.
  --allow-degraded     Accept systemd state "degraded" (default: require "running").
  --seed-first-boot    First boot of the installed disk carries a NoCloud seed
                       (hostname oxidation-proof, key from --key); prove cloud-init,
                       key-only SSH, NOPASSWD sudo, SELinux enforcing, 0 failed
                       units, CA bundle + host keys non-empty, telemetry off, then
                       reboot without the seed and prove persistence. Needs xorriso.
  -h, --help           Show this help.

Default ISO: output/bootiso/install.iso
Env: OX_QEMU_BIN OX_QEMU_MEMORY (4096 MiB) OX_QEMU_CPUS (2) OX_OVMF_CODE OX_OVMF_VARS_TEMPLATE
     OX_SSH_PORT (2223) OX_COCKPIT_PORT (9091) OX_ISO_POLL (5 seconds)
     OX_ISO_INSTALL_MIN_SECONDS (60: a faster QEMU exit cannot be an install)
Exit: 0 installed and booted with all probes passing; 1 failure; 2 usage error;
      3 INCONCLUSIVE (install still running at --timeout; not proof the ISO is broken).
The kickstart must power off (or reboot) when finished: QEMU runs with -no-reboot
and QEMU exiting is the install-finished signal.
USAGE
}

die() { local rc=$1; shift; echo "$*" >&2; exit "$rc"; }
warn() { echo "WARNING: $*" >&2; }
posint() { [[ "$2" =~ ^[1-9][0-9]{0,8}$ ]] || die 2 "$1 must be a positive integer: $2"; }
print_cmd() { printf '%s:' "$1"; shift; printf ' %q' "$@"; printf '\n'; }

dry_run=0 verify=0 keep_target=0 allow_degraded=0 seed_first_boot=0
iso_arg="" key="" target_arg="" user=oxidation
timeout_s=1800 boot_timeout=300 target_size=20
log_dir=output/iso-install-test
declare -A seen=()
while (( $# )); do
  case "$1" in
    --dry-run) dry_run=1; shift ;;
    --verify-manifest) verify=1; shift ;;
    --keep-target) keep_target=1; shift ;;
    --allow-degraded) allow_degraded=1; shift ;;
    --seed-first-boot) seed_first_boot=1; shift ;;
    --timeout|--boot-timeout|--target|--target-size-gb|--key|--user|--log-dir)
      [[ -z "${seen[$1]:-}" ]] || die 2 "$1 may only be given once"
      seen[$1]=1
      [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die 2 "$1 needs a value"
      case "$1" in
        --timeout) timeout_s="$2" ;;
        --boot-timeout) boot_timeout="$2" ;;
        --target) target_arg="$2" ;;
        --target-size-gb) target_size="$2" ;;
        --key) key="$2" ;;
        --user) user="$2" ;;
        --log-dir) log_dir="$2" ;;
      esac
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) die 2 "unknown option: $1" ;;
    *) [[ -z "$iso_arg" && -n "$1" ]] || die 2 "expected one ISO path"; iso_arg="$1"; shift ;;
  esac
done

ssh_port="${OX_SSH_PORT-2223}"
cockpit_port="${OX_COCKPIT_PORT-9091}"
mem="${OX_QEMU_MEMORY-4096}"
cpus="${OX_QEMU_CPUS-2}"
poll="${OX_ISO_POLL-5}"
min_install="${OX_ISO_INSTALL_MIN_SECONDS-60}"
posint --timeout "$timeout_s"
posint --boot-timeout "$boot_timeout"
posint OX_QEMU_MEMORY "$mem"
posint OX_QEMU_CPUS "$cpus"
posint OX_ISO_POLL "$poll"
[[ "$min_install" =~ ^[0-9]{1,9}$ ]] || die 2 "OX_ISO_INSTALL_MIN_SECONDS must be a non-negative integer: $min_install"
for v in "OX_SSH_PORT:$ssh_port" "OX_COCKPIT_PORT:$cockpit_port"; do
  if ! [[ "${v#*:}" =~ ^[1-9][0-9]{0,4}$ ]] || (( ${v#*:} > 65535 )); then
    die 2 "${v%%:*} must be a port in 1-65535: ${v#*:}"
  fi
done
[[ "$ssh_port" != "$cockpit_port" ]] || die 2 "OX_SSH_PORT and OX_COCKPIT_PORT must differ: $ssh_port"
if ! [[ "$target_size" =~ ^[1-9][0-9]{0,2}$ ]] || (( target_size < 10 || target_size > 200 )); then
  die 2 "--target-size-gb must be an integer in 10..200: $target_size"
fi
[[ "$user" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die 2 "--user is not a valid account name: $user"
[[ -n "$key" ]] || die 2 "--key FILE is required (private key authorized by the kickstart)"

iso="${iso_arg:-${OX_BOOT_ISO:-output/bootiso/install.iso}}"
[[ "$iso" == /* ]] || iso="$PWD/$iso"
[[ -f "$iso" && -s "$iso" ]] ||
  die 1 "missing or empty ISO: $iso. Build it with scripts/build-iso.sh (rootful Podman via sudo) or take the CI artifact."
iso_dir=$(dirname -- "$iso")
[[ -f "$key" && -r "$key" ]] || die 1 "SSH key not found or unreadable: $key"
key_mode=$(stat -Lc %a -- "$key")
if (( 8#$key_mode & 8#077 )); then
  die 1 "SSH key $key is group/world accessible (mode $key_mode); chmod 600 it"
fi
if (( verify )); then
  art_verify "$iso_dir" "$(basename -- "$iso")" 24 || die 1 "refusing install test: manifest verification failed"
fi

# Refuse paths that alias the ISO or its sidecars (canonical path and inode).
guard_alias() {
  local what=$1 file=$2 protected canonical resolved
  resolved=$(realpath -m -- "$file")
  for protected in "$iso" "$iso.sha256" "$iso_dir/manifest.txt" "$iso_dir/BUILD-INCOMPLETE.txt"; do
    canonical=$(realpath -m -- "$protected")
    if [[ "$resolved" == "$canonical" || "$file" -ef "$protected" ]]; then
      die 1 "$what $file aliases a protected artifact file: $protected"
    fi
  done
}
# Serial logs must not alias the key or target (canonical + inode).
guard_pair() { # what file protected-label protected
  if [[ "$(realpath -m -- "$2")" == "$(realpath -m -- "$4")" || "$2" -ef "$4" ]]; then
    die 1 "$1 $2 aliases $3 $4; refusing to truncate/create over it"
  fi
}
log_dir=$(realpath -m -- "$log_dir")
[[ "$log_dir" != "$iso_dir" ]] || die 1 "--log-dir must not be the ISO directory: $log_dir"
guard_alias "log dir entry" "$log_dir/serial-install.log"
guard_alias "log dir entry" "$log_dir/serial-boot.log"
guard_pair "serial log" "$log_dir/serial-install.log" "SSH key" "$key"
guard_pair "serial log" "$log_dir/serial-boot.log" "SSH key" "$key"
guard_pair "serial log" "$log_dir/serial-install.log" "serial log" "$log_dir/serial-boot.log"
if [[ -n "$target_arg" ]]; then
  [[ "$target_arg" == /* ]] || target_arg="$PWD/$target_arg"
  guard_alias "target" "$target_arg"
  if [[ -e "$target_arg" || -L "$target_arg" ]]; then
    [[ -f "$target_arg" && ! -L "$target_arg" ]] || die 1 "target exists and is not a plain file (never a device): $target_arg"
    [[ ! -s "$target_arg" ]] || die 1 "refusing existing non-empty target: $target_arg"
  fi
  [[ -d "$(dirname -- "$target_arg")" ]] || die 1 "target directory does not exist: $(dirname -- "$target_arg")"
  guard_pair "target" "$target_arg" "SSH key" "$key"
  guard_pair "target" "$target_arg" "serial log" "$log_dir/serial-install.log"
  guard_pair "target" "$target_arg" "serial log" "$log_dir/serial-boot.log"
fi

qemu_bin="${OX_QEMU_BIN:-qemu-system-x86_64}"
if ! command -v "$qemu_bin" >/dev/null 2>&1; then
  (( dry_run )) || die 1 "missing $qemu_bin; install QEMU"
  warn "missing $qemu_bin; a real run would fail"
fi
machine=(-machine "q35,accel=kvm" -cpu host)
if [[ ! -w /dev/kvm ]]; then
  warn "/dev/kvm not writable, falling back to TCG (slow; raise --timeout)"
  machine=(-machine "q35,accel=tcg" -cpu max)
fi
ovmf="${OX_OVMF_CODE:-}"
[[ -z "$ovmf" || -f "$ovmf" ]] || die 1 "OX_OVMF_CODE not found: $ovmf"
[[ -n "$ovmf" ]] || ovmf=$(art_find_ovmf)
if [[ -z "$ovmf" ]]; then
  warn "no OVMF firmware found, trying legacy BIOS boot"
fi
target_format=raw
if command -v qemu-img >/dev/null 2>&1; then target_format=qcow2; fi

net="user,id=net0,hostfwd=tcp:127.0.0.1:$ssh_port-:22,hostfwd=tcp:127.0.0.1:$cockpit_port-:9090"
seed_iso=""
# qemu_args install|seedboot|boot TARGET MONITOR SERIAL_LOG
qemu_args() {
  local phase=$1 target=$2 monitor=$3 serial=$4
  args=(-m "$mem" -smp "$cpus" "${machine[@]}" "${art_firmware_args[@]}" -no-reboot)
  if [[ "$phase" == install ]]; then
    args+=(-drive "file=${iso//,/,,},format=raw,media=cdrom,readonly=on" -boot order=d)
  elif [[ "$phase" == seedboot ]]; then
    args+=(-drive "file=${seed_iso//,/,,},format=raw,media=cdrom,readonly=on")
  fi
  args+=(-drive "file=${target//,/,,},format=$target_format,if=virtio"
    -netdev "$net" -device "virtio-net-pci,netdev=net0"
    -display none -serial "file:${serial//,/,,}"
    -monitor "unix:${monitor//,/,,},server,nowait")
}
port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

if (( dry_run )); then
  art_ovmf_firmware_args "$ovmf" '<scratch>/OVMF_VARS.run.fd' dry-run || exit 1
  t="${target_arg:-<scratch>/target.$target_format}"
  echo "Dry run: no VM started, nothing written."
  qemu_args install "$t" '<scratch>/monitor.sock' "$log_dir/serial-install.log"
  print_cmd "Phase 1 install QEMU" "$qemu_bin" "${args[@]}"
  if (( seed_first_boot )); then
    seed_iso='<scratch>/seed.iso'
    qemu_args seedboot "$t" '<scratch>/monitor.sock' "$log_dir/serial-boot.log"
    print_cmd "Phase 2 seed first-boot QEMU" "$qemu_bin" "${args[@]}"
    qemu_args boot "$t" '<scratch>/monitor.sock' "$log_dir/serial-reboot.log"
    print_cmd "Phase 3 reboot-without-seed QEMU" "$qemu_bin" "${args[@]}"
  else
    qemu_args boot "$t" '<scratch>/monitor.sock' "$log_dir/serial-boot.log"
    print_cmd "Phase 2 boot QEMU" "$qemu_bin" "${args[@]}"
  fi
  echo "Plan: create a ${target_size} GiB $target_format target ($t); install up to ${timeout_s}s until QEMU exits (min ${min_install}s);"
  echo "then boot the target alone and poll SSH as $user with $key for up to ${boot_timeout}s."
  echo "Probes: id -un == $user, PID 1 systemd, booted deployment via bootc status --json (root-only) or rpm-ostree status --json, /run/ostree-booted, getenforce, systemctl is-system-running."
  if (( seed_first_boot )); then
    echo "Seed plan: NoCloud cidata seed (instance-id oxidation-install-proof-1, hostname oxidation-proof, public half of $key);"
    echo "extra probes: cloud-init done + seed marker + hostname, sudo -n, sshd passwordauth no, SELinux Enforcing, 0 failed units,"
    echo "CA bundle and host keys non-empty, telemetry disabled; then guest poweroff and a seedless reboot proving hostname/host-key persistence."
  fi
  for p in "$ssh_port" "$cockpit_port"; do
    if port_busy "$p"; then warn "port $p already accepts connections; a real run would refuse"; fi
  done
  exit 0
fi

for p in "$ssh_port" "$cockpit_port"; do
  if port_busy "$p"; then die 1 "port $p on 127.0.0.1 already accepts connections; free it or set OX_SSH_PORT/OX_COCKPIT_PORT"; fi
done

scratch=$(realpath -- "$(mktemp -d "${TMPDIR:-/tmp}/iso-install-test.XXXXXXXX")")
if [[ -n "$target_arg" ]]; then target="$target_arg"; else target="$scratch/target.$target_format"; fi
monitor="$scratch/monitor.sock"
qpid=""
if (( seed_first_boot )); then
  command -v xorriso >/dev/null 2>&1 || die 1 "--seed-first-boot needs xorriso to build the NoCloud seed ISO"
  command -v ssh-keygen >/dev/null 2>&1 || die 1 "--seed-first-boot needs ssh-keygen to derive the public key"
  pubkey=$(ssh-keygen -y -f "$key" 2>/dev/null) ||
    die 1 "cannot derive a public key from $key (passphrase-protected keys are not supported here)"
  [[ "$pubkey" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-[A-Za-z0-9-]+)[[:space:]][A-Za-z0-9+/=]+([[:space:]][A-Za-z0-9@._-]+)?$ ]] ||
    die 1 "derived public key does not look like an OpenSSH public key"
  mkdir -p -- "$scratch/seed"
  printf 'instance-id: oxidation-install-proof-1\nlocal-hostname: oxidation-proof\n' > "$scratch/seed/meta-data"
  {
    printf '#cloud-config\nhostname: oxidation-proof\nmanage_etc_hosts: true\n'
    printf 'ssh_pwauth: false\ndisable_root: true\nssh_authorized_keys:\n  - %s\n' "$pubkey"
    printf 'write_files:\n  - path: /etc/oxidation/install-proof-seed\n    permissions: "0644"\n    content: |\n      oxidation-install-proof-1\n'
  } > "$scratch/seed/user-data"
  seed_iso="$scratch/seed.iso"
  xorriso -as mkisofs -output "$seed_iso" -volid cidata -joliet -rock "$scratch/seed" >/dev/null 2>&1 ||
    die 1 "xorriso failed to build the NoCloud seed ISO"
  [[ -s "$seed_iso" ]] || die 1 "NoCloud seed ISO is empty: $seed_iso"
fi
# shellcheck disable=SC2329 # Invoked by the EXIT trap.
cleanup() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM HUP
  if [[ -n "$qpid" ]]; then
    kill -TERM "$qpid" 2>/dev/null || true
    sleep 0.2
    kill -KILL "$qpid" 2>/dev/null || true
    wait "$qpid" 2>/dev/null || true
  fi
  if [[ -n "$target_arg" ]]; then
    [[ ! -f "$target" ]] || echo "Kept user-supplied target: $target"
    rm -rf -- "$scratch"
  elif (( keep_target )) && [[ -f "$target" ]]; then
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
  qemu-img create -f qcow2 "$target" "${target_size}G" >/dev/null
else
  truncate -s "${target_size}G" -- "$target"
fi
mkdir -p -- "$log_dir"
guard_alias "log dir entry" "$log_dir/serial-install.log"
guard_alias "log dir entry" "$log_dir/serial-boot.log"
guard_pair "serial log" "$log_dir/serial-install.log" "SSH key" "$key"
guard_pair "serial log" "$log_dir/serial-boot.log" "SSH key" "$key"
guard_pair "target" "$target" "SSH key" "$key"
guard_pair "target" "$target" "serial log" "$log_dir/serial-install.log"
guard_pair "target" "$target" "serial log" "$log_dir/serial-boot.log"
# Invalidate any earlier screendump so it cannot pass as this run's.
if [[ -e "$log_dir/screendump.ppm" || -L "$log_dir/screendump.ppm" ]]; then
  mv -fT -- "$log_dir/screendump.ppm" "$log_dir/screendump.ppm.prev-$(date -u +%Y%m%dT%H%M%SZ)"
fi
: > "$log_dir/serial-install.log"
: > "$log_dir/serial-boot.log"
if (( seed_first_boot )); then : > "$log_dir/serial-reboot.log"; fi

capture_screen() {
  local image="$scratch/screen.ppm" shot="$log_dir/screendump.ppm"
  if ! command -v python3 >/dev/null 2>&1 || ! command -v timeout >/dev/null 2>&1; then
    warn "screendump failed: python3 and timeout are required"; return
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
    if [[ -s "$image" ]] && mv -fT -- "$image" "$shot"; then echo "Screendump: $shot"; return; fi
  fi
  warn "screendump failed; no screenshot captured for this run"
}

# ---- Phase 1: install from the ISO; QEMU exit is the finished signal ----
qemu_args install "$target" "$monitor" "$log_dir/serial-install.log"
echo "Phase 1: installing $iso to $target (timeout ${timeout_s}s, serial $log_dir/serial-install.log)"
start=$SECONDS
"$qemu_bin" "${args[@]}" &
qpid=$!
deadline=$((start + timeout_s))
while kill -0 "$qpid" 2>/dev/null; do
  remaining=$((deadline - SECONDS))
  (( remaining > 0 )) || break
  sleep "$((poll < remaining ? poll : remaining))"
done
if kill -0 "$qpid" 2>/dev/null; then
  capture_screen
  die 3 "INCONCLUSIVE: installer still running after ${timeout_s}s. Not proof the ISO is broken (slow TCG, or the kickstart does not power off). Review $log_dir/serial-install.log and the screendump. Nothing was proven."
fi
qrc=0
wait "$qpid" || qrc=$?
qpid=""
install_s=$((SECONDS - start))
if (( qrc != 0 )); then
  tail -n 40 -- "$log_dir/serial-install.log" >&2 || true
  die 1 "install failed: QEMU exited with status $qrc after ${install_s}s"
fi
if (( install_s < min_install )); then
  tail -n 40 -- "$log_dir/serial-install.log" >&2 || true
  die 1 "install failed: QEMU exited after ${install_s}s (< ${min_install}s), too fast to be an install"
fi
echo "Phase 1 done: QEMU exited cleanly after ${install_s}s"

# ---- Phase 2: boot the installed disk and probe over SSH ----
# With --seed-first-boot this first boot carries the NoCloud seed; without
# it the disk boots alone.
if (( seed_first_boot )); then
  qemu_args seedboot "$target" "$monitor" "$log_dir/serial-boot.log"
  echo "Phase 2: first boot of installed disk WITH NoCloud seed (timeout ${boot_timeout}s, SSH localhost:$ssh_port as $user)"
else
  qemu_args boot "$target" "$monitor" "$log_dir/serial-boot.log"
  echo "Phase 2: booting installed disk (timeout ${boot_timeout}s, SSH localhost:$ssh_port as $user)"
fi
"$qemu_bin" "${args[@]}" &
qpid=$!
sshopts=(-F /dev/null -i "$key" -o IdentitiesOnly=yes -o IdentityAgent=none
  -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
  -o PreferredAuthentications=publickey -o NumberOfPasswordPrompts=0 -o ConnectTimeout=5
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$scratch/known_hosts"
  -o GlobalKnownHostsFile=/dev/null -p "$ssh_port" "$user@127.0.0.1")
remote=$(cat <<'REMOTE'
echo "user=$(id -un)"
echo "pid1=$(cat /proc/1/comm)"
echo "selinux=$(getenforce 2>&1)"
# bootc status is root-only and the proof user has a locked password, so
# sudo -n cannot work; rpm-ostree status is readable unprivileged and
# reports the booted deployment. Prefer bootc when it works.
if b=$(bootc status --json 2>/dev/null); then echo deployment_source=bootc; echo bootc_rc=0
elif b=$(rpm-ostree status --json 2>/dev/null); then echo deployment_source=rpm-ostree; echo bootc_rc=0
else b=; echo deployment_source=none; echo bootc_rc=1; fi
if [ -e /run/ostree-booted ]; then echo ostree_booted=yes; else echo ostree_booted=no; fi
echo "hostname=$(hostname 2>/dev/null)"
if [ -f /etc/oxidation/install-proof-seed ]; then echo seed_marker=yes; else echo seed_marker=no; fi
if sudo -n true 2>/dev/null; then echo sudo_nopasswd=yes; else echo sudo_nopasswd=no; fi
echo "sshd_passwordauth=$(sudo -n /usr/sbin/sshd -T 2>/dev/null | sed -n 's/^passwordauthentication //p' | head -n 1)"
echo "ca_bundle_bytes=$(stat -c %s /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem 2>/dev/null || echo 0)"
echo "hostkey_bytes=$(sudo -n stat -c %s /etc/ssh/ssh_host_ed25519_key 2>/dev/null || echo 0)"
echo "hostkey_fp=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $2}')"
echo "failed_units=$(systemctl --failed --no-legend --plain 2>/dev/null | wc -l | tr -d ' ')"
tel=$(oxidation-telemetry status --json 2>/dev/null || true)
case "$tel" in *'"enabled":true'*) echo telemetry_enabled=true ;;
  *'"enabled":false'*) echo telemetry_enabled=false ;;
  *) echo telemetry_enabled=unknown ;; esac
echo "state=$(timeout 90 systemctl is-system-running --wait 2>&1)"
printf 'BOOTC_BEGIN\n%s\nBOOTC_END\n' "$b"
exit 0
REMOTE
)
if (( seed_first_boot )); then
  # cloud-init must have finished consuming the seed before probes are
  # judged; prepend its wait so a slow first boot retries as one probe.
  # shellcheck disable=SC2016 # $?, $() expand in the guest, not here
  remote='timeout 180 cloud-init status --wait >/dev/null 2>&1; echo "cloud_init_rc=$?"; echo "cloud_status=$(cloud-init status --long 2>/dev/null | tr "\n" ";" | cut -c1-300)"
'"$remote"
fi
command -v timeout >/dev/null 2>&1 || die 1 "timeout(1) required to bound SSH probes"
deadline=$((SECONDS + boot_timeout))
while :; do
  remaining=$((deadline - SECONDS))
  if (( remaining <= 0 )); then
    tail -n 5 -- "$scratch/ssh.err" >&2 || true
    tail -n 20 -- "$log_dir/serial-boot.log" >&2 || true
    die 1 "boot failed: key-only SSH as $user did not succeed within ${boot_timeout}s"
  fi
  attempt=$(( remaining < 150 ? remaining : 150 ))
  if out=$(timeout --signal=TERM --kill-after=2 "${attempt}s" ssh "${sshopts[@]}" 'sh -s' <<< "$remote" 2> "$scratch/ssh.err") &&
     (( SECONDS < deadline )); then
    break
  fi
  if ! kill -0 "$qpid" 2>/dev/null; then
    tail -n 40 -- "$log_dir/serial-boot.log" >&2 || true
    die 1 "boot failed: QEMU exited before SSH succeeded"
  fi
  remaining=$((deadline - SECONDS))
  (( remaining > 0 )) || continue
  sleep "$(( poll < remaining ? poll : remaining ))"
done
field() { sed -n "s/^$1=//p" <<< "$out" | sed -n '1p'; }
fail() { tail -n 20 -- "$log_dir/serial-boot.log" >&2 || true; die 1 "probe failed: $*"; }
[[ "$(field user)" == "$user" ]] || fail "logged in as '$(field user)', not $user"
[[ "$(field pid1)" == systemd ]] || fail "PID 1 is '$(field pid1)', not systemd"
[[ "$(field bootc_rc)" == 0 ]] || fail "neither 'bootc status' nor 'rpm-ostree status' worked in the guest (not a bootc deployment?)"
[[ "$(field ostree_booted)" == yes ]] || fail "/run/ostree-booted missing in the guest (not an OSTree deployment boot)"
state=$(field state)
if [[ "$state" != running ]] && ! [[ "$state" == degraded && $allow_degraded -eq 1 ]]; then
  fail "systemd state is '$state' (need running; --allow-degraded accepts degraded)"
fi
if (( seed_first_boot )); then
  [[ "$(field cloud_init_rc)" == 0 ]] || fail "cloud-init status --wait rc='$(field cloud_init_rc)' ($(field cloud_status)), seed was not consumed cleanly"
  [[ "$(field hostname)" == oxidation-proof ]] || fail "hostname is '$(field hostname)', not oxidation-proof (seed hostname not applied)"
  [[ "$(field seed_marker)" == yes ]] || fail "seed write_files marker /etc/oxidation/install-proof-seed missing"
  [[ "$(field sudo_nopasswd)" == yes ]] || fail "sudo -n failed for $user (NOPASSWD sudo not working)"
  [[ "$(field sshd_passwordauth)" == no ]] || fail "sshd passwordauthentication is '$(field sshd_passwordauth)', not no"
  [[ "$(field selinux)" == Enforcing ]] || fail "SELinux is '$(field selinux)', not Enforcing"
  [[ "$(field failed_units)" == 0 ]] || fail "$(field failed_units) failed systemd units on first boot"
  ca_bytes=$(field ca_bundle_bytes)
  if ! [[ "$ca_bytes" =~ ^[0-9]+$ ]] || (( ca_bytes == 0 )); then
    fail "CA bundle is $ca_bytes bytes (0-byte Anaconda placeholder not repaired)"
  fi
  hk_bytes=$(field hostkey_bytes)
  if ! [[ "$hk_bytes" =~ ^[0-9]+$ ]] || (( hk_bytes == 0 )); then
    fail "SSH host key is $hk_bytes bytes (0-byte Anaconda placeholder not repaired)"
  fi
  [[ -n "$(field hostkey_fp)" ]] || fail "no SSH host key fingerprint reported"
  [[ "$(field telemetry_enabled)" == false ]] || fail "telemetry_enabled is '$(field telemetry_enabled)', not false"
fi
status=$(sed -n '/^BOOTC_BEGIN$/,/^BOOTC_END$/p' <<< "$out" | sed '1d;$d')
booted_image=$(python3 -I -c '
import json
import sys

try:
    data = json.load(sys.stdin)
    try:
        image = data["status"]["booted"]["image"]["image"]["image"]
    except (KeyError, TypeError):
        # rpm-ostree status --json fallback (bootc status is root-only).
        booted = [d for d in data["deployments"] if d.get("booted")]
        if len(booted) != 1:
            sys.exit(1)
        d = booted[0]
        image = d.get("container-image-reference") or d.get("origin") or ""
        digest = d.get("container-image-reference-digest") or d.get("checksum") or ""
        if digest:
            image = f"{image} ({digest})"
    if not isinstance(image, str) or not image.strip():
        sys.exit(1)
except (KeyError, TypeError, ValueError):
    sys.exit(1)
print(image)
' <<< "$status") || fail "bootc status did not report a booted image"
selinux=$(field selinux)
[[ -n "$selinux" ]] || selinux=unknown
first_hostkey_fp=$(field hostkey_fp)
deployment_source=$(field deployment_source)

if (( seed_first_boot )); then
  # ---- Phase 3: power off, reboot WITHOUT the seed, prove persistence ----
  echo "Phase 3: powering guest off, then rebooting without the seed"
  timeout --signal=TERM --kill-after=2 30s ssh "${sshopts[@]}" 'sudo -n systemctl poweroff' >/dev/null 2>&1 || true
  deadline=$((SECONDS + 120))
  while kill -0 "$qpid" 2>/dev/null && (( SECONDS < deadline )); do sleep "$poll"; done
  if kill -0 "$qpid" 2>/dev/null; then
    capture_screen
    die 1 "guest did not power off within 120s for the seedless reboot"
  fi
  wait "$qpid" 2>/dev/null || true
  qpid=""
  qemu_args boot "$target" "$monitor" "$log_dir/serial-reboot.log"
  "$qemu_bin" "${args[@]}" &
  qpid=$!
  remote3=$(cat <<'REMOTE3'
echo "user=$(id -un)"
echo "hostname=$(hostname 2>/dev/null)"
if [ -f /etc/oxidation/install-proof-seed ]; then echo seed_marker=yes; else echo seed_marker=no; fi
echo "hostkey_fp=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $2}')"
echo "selinux=$(getenforce 2>&1)"
echo "failed_units=$(systemctl --failed --no-legend --plain 2>/dev/null | wc -l | tr -d ' ')"
echo "state=$(timeout 90 systemctl is-system-running --wait 2>&1)"
exit 0
REMOTE3
)
  deadline=$((SECONDS + boot_timeout))
  while :; do
    remaining=$((deadline - SECONDS))
    if (( remaining <= 0 )); then
      tail -n 20 -- "$log_dir/serial-reboot.log" >&2 || true
      die 1 "seedless reboot failed: key-only SSH as $user did not succeed within ${boot_timeout}s"
    fi
    attempt=$(( remaining < 150 ? remaining : 150 ))
    if out=$(timeout --signal=TERM --kill-after=2 "${attempt}s" ssh "${sshopts[@]}" 'sh -s' <<< "$remote3" 2> "$scratch/ssh.err") &&
       (( SECONDS < deadline )); then
      break
    fi
    if ! kill -0 "$qpid" 2>/dev/null; then
      tail -n 40 -- "$log_dir/serial-reboot.log" >&2 || true
      die 1 "seedless reboot failed: QEMU exited before SSH succeeded"
    fi
    remaining=$((deadline - SECONDS))
    (( remaining > 0 )) || continue
    sleep "$(( poll < remaining ? poll : remaining ))"
  done
  fail3() { tail -n 20 -- "$log_dir/serial-reboot.log" >&2 || true; die 1 "seedless reboot probe failed: $*"; }
  [[ "$(field user)" == "$user" ]] || fail3 "logged in as '$(field user)', not $user"
  [[ "$(field hostname)" == oxidation-proof ]] || fail3 "hostname reverted to '$(field hostname)' without the seed"
  [[ "$(field seed_marker)" == yes ]] || fail3 "seed marker missing after seedless reboot"
  [[ "$(field hostkey_fp)" == "$first_hostkey_fp" ]] ||
    fail3 "host key changed across reboot ('$(field hostkey_fp)' != '$first_hostkey_fp')"
  [[ "$(field selinux)" == Enforcing ]] || fail3 "SELinux is '$(field selinux)', not Enforcing"
  [[ "$(field failed_units)" == 0 ]] || fail3 "$(field failed_units) failed systemd units after seedless reboot"
  state3=$(field state)
  [[ "$state3" == running ]] || fail3 "systemd state is '$state3', not running"
  timeout --signal=TERM --kill-after=2 30s ssh "${sshopts[@]}" 'sudo -n systemctl poweroff' >/dev/null 2>&1 || true
  deadline=$((SECONDS + 120))
  while kill -0 "$qpid" 2>/dev/null && (( SECONDS < deadline )); do sleep "$poll"; done
  if kill -0 "$qpid" 2>/dev/null; then die 1 "guest did not power off after seedless reboot probes"; fi
  wait "$qpid" 2>/dev/null || true
  qpid=""
fi

echo "ISO install test PASSED (scratch disk only; not Secure Boot, live GUI, or BIB provenance)"
echo "  iso:          $iso"
echo "  iso sha256:   $(sha256sum -- "$iso" | cut -d' ' -f1)"
echo "  install time: ${install_s}s"
echo "  ssh user:     $user (key-only, key $key)"
echo "  pid1:         systemd"
echo "  systemd:      $state"
echo "  selinux:      $selinux"
echo "  booted image: $booted_image (via $deployment_source)"
echo "  logs:         $log_dir"
if (( seed_first_boot )); then
  echo "  seed:         NoCloud cidata consumed on first boot (hostname oxidation-proof, marker present)"
  echo "  cloud-init:   done (status --wait rc 0)"
  echo "  sudo:         NOPASSWD (sudo -n true)"
  echo "  sshd:         passwordauthentication no"
  echo "  failed units: 0 (first boot and seedless reboot)"
  echo "  ca bundle:    $ca_bytes bytes"
  echo "  host key:     $hk_bytes bytes, $first_hostkey_fp (unchanged across seedless reboot)"
  echo "  telemetry:    disabled"
fi
