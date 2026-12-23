#!/bin/bash
# One-command bootc boot proof. Run from the repo root (~/Oxidation):
#   scripts/boot-proof.sh [--dry-run]          # qcow2 (default)
#   scripts/boot-proof.sh --iso [--dry-run]    # installer ISO, installer-reached only
#
# qcow2 legs: preflight, keygen (throwaway ed25519, private 0700 temp dir,
# removed on every exit), build-image, load-image (podman save | sudo
# podman load), build-qcow2 (sudo; only the PUBLIC key is embedded),
# verify (sha256, manifest, freshness, fingerprint == throwaway key),
# boot-check (boot-test.sh --check on a snapshot, manifest re-verified),
# ssh-auth (key-only SSH as oxidation: id, PID 1, bootc status, systemd
# state), record. A banner or serial marker alone is NOT proof.
# output/qcow2/boot-proof.txt is written ONLY when every leg passed.
# A failure names the leg; manifest.txt keeps boot_tested=no.
#
# Host sudo calls are listed before the run. sudo -v may prompt first.
# The guest probe can fall back to sudo -n bootc status --json (no prompt).
#
# --dry-run runs the preflight guards and prints the full plan. It does not
# call sudo, podman, QEMU, or write anything.
#
# Options: --allow-dirty (record git_dirty=yes; the image is built from the
# working tree), --allow-degraded (accept systemd "degraded"), --timeout S
# (boot wait, default 300), --ssh-wait S (default 120).
# Env: OX_SSH_PORT OX_COCKPIT_PORT OX_QEMU_BIN OX_QEMU_MEMORY OX_QEMU_CPUS
#      OX_OVMF_CODE OX_OVMF_VARS_TEMPLATE OX_BOOT_POLL (poll seconds, default 5); ISO: OX_ISO_BOOT_MARKER (required extended regex, no
#      default: set it to a line seen in a real installer serial log),
#      OX_ISO_BOOT_TIMEOUT (default 300).
# Unproven until Chris runs this for real; nothing here claims a boot passed.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
# shellcheck source=scripts/artifact-lib.sh
. "$repo/scripts/artifact-lib.sh"

IMAGE="localhost/oxidation:dev"
dry=0 iso=0 allow_dirty=0 allow_degraded=0 rootful=0 internal=""
timeout_s=300 ssh_wait=120
usage() { sed -n '2,/^set -euo pipefail/{ /^set -euo pipefail/d; s/^# \{0,1\}//; p; }' "$0"; }
need_val() { [[ "$2" =~ ^[1-9][0-9]{0,5}$ ]] || { echo "ERROR: $1 needs a positive integer, got: $2" >&2; exit 2; }; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) dry=1 ;;
    --iso) iso=1 ;;
    --allow-dirty) allow_dirty=1 ;;
    --allow-degraded) allow_degraded=1 ;;
    --rootful-image) rootful=1 ;; # CI: image already built in rootful storage; skip rootless build+save/load
    --timeout) [[ $# -ge 2 ]] || { echo "ERROR: --timeout needs a value" >&2; exit 2; }; need_val "$1" "$2"; timeout_s=$2; shift ;;
    --ssh-wait) [[ $# -ge 2 ]] || { echo "ERROR: --ssh-wait needs a value" >&2; exit 2; }; need_val "$1" "$2"; ssh_wait=$2; shift ;;
    --ssh-leg) internal=ssh ;; # internal: run by boot-test.sh --then while the VM is up
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

ssh_port=${OX_SSH_PORT:-2222}
cockpit_port=${OX_COCKPIT_PORT:-9090}
qemu_bin=${OX_QEMU_BIN:-qemu-system-x86_64}
port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# ---- internal leg: authenticated SSH while boot-test.sh holds the VM up ----
if [[ "$internal" == ssh ]]; then
  dir=${OX_PROOF_DIR:?internal use only} key=${OX_PROOF_KEY:?} want_fp=${OX_PROOF_FP:?}
  : > "$dir/ssh-leg-started"
  sshopts=(-F /dev/null -i "$key" -o IdentitiesOnly=yes -o IdentityAgent=none
    -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
    -o PreferredAuthentications=publickey -o PubkeyAuthentication=yes -o NumberOfPasswordPrompts=0 -o ConnectTimeout=5
    -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$dir/known_hosts"
    -o GlobalKnownHostsFile=/dev/null -p "$ssh_port" oxidation@127.0.0.1)
  remote=$(cat <<'REMOTE'
echo "user=$(id -un)"
echo "id=$(id)"
echo "pid1=$(cat /proc/1/comm)"
e1=$(mktemp); e2=$(mktemp)
if b=$(bootc status --json 2>"$e1"); then echo bootc_rc=0
elif b=$(sudo -n bootc status --json 2>"$e2"); then echo bootc_rc=0
else b=""; echo bootc_rc=1; fi
echo "bootc_err=$(head -n 1 "$e1")"
echo "bootc_sudo_err=$(head -n 1 "$e2")"
rm -f "$e1" "$e2"
echo "state=$(timeout 90 systemctl is-system-running --wait 2>&1)"
printf 'BOOTC_BEGIN\n%s\nBOOTC_END\n' "$b"
exit 0
REMOTE
)
  deadline=$((SECONDS + ssh_wait))
  # Bound the complete probe (incl. remote bootc status), not just connect.
  command -v timeout >/dev/null || { echo "ssh-auth: timeout(1) required to bound the SSH probe" >&2; exit 1; }
  while :; do
    remaining=$((deadline - SECONDS))
    if (( remaining <= 0 )); then
      echo "ssh-auth: key-only SSH as oxidation did not succeed within ${ssh_wait}s (client key fingerprint $want_fp); last ssh error:" >&2
      tail -n 5 "$dir/ssh.err" >&2
      exit 1
    fi
    if out=$(timeout --signal=TERM --kill-after=2 "${remaining}s" ssh "${sshopts[@]}" 'sh -s' <<< "$remote" 2> "$dir/ssh.err"); then
      break
    fi
    remaining=$((deadline - SECONDS))
    (( remaining > 0 )) || continue
    poll=${OX_BOOT_POLL:-5}; (( poll > remaining )) && poll=$remaining
    sleep "$poll"
  done
  field() { sed -n "s/^$1=//p" <<< "$out" | sed -n '1p'; }
  [[ "$(field user)" == oxidation ]] || { echo "ssh-auth: logged in as '$(field user)', not oxidation" >&2; exit 1; }
  [[ "$(field pid1)" == systemd ]] || { echo "ssh-auth: PID 1 is '$(field pid1)', not systemd" >&2; exit 1; }
  if [[ "$(field bootc_rc)" != 0 ]]; then
    echo "ssh-auth: 'bootc status' failed in the guest (not a bootc deployment?):" >&2
    echo "ssh-auth: unprivileged error: $(field bootc_err)" >&2
    echo "ssh-auth: sudo -n error: $(field bootc_sudo_err)" >&2
    sed -n '/^BOOTC_BEGIN$/,/^BOOTC_END$/p' <<< "$out" >&2
    exit 1
  fi
  state=$(field state)
  if [[ "$state" != running ]] \
     && ! [[ "$state" == degraded && $allow_degraded -eq 1 ]]; then
    echo "ssh-auth: systemd state is '$state' (need running; --allow-degraded accepts degraded)" >&2
    exit 1
  fi
  status=$(sed -n '/^BOOTC_BEGIN$/,/^BOOTC_END$/p' <<< "$out" | sed '1d;$d')
  if ! booted_image=$(python3 -I -c '
import json
import sys

try:
    image = json.load(sys.stdin)["status"]["booted"]["image"]["image"]["image"]
    if not isinstance(image, str) or not image.strip():
        sys.exit(1)
except (KeyError, TypeError, ValueError):
    sys.exit(1)
print(image)
' <<< "$status"); then
    echo "ssh-auth: bootc status did not report a booted image" >&2
    exit 1
  fi
  excerpt=$(sed -n '1,40p' <<< "$status")
  echo "ssh-auth: authenticated as oxidation with the throwaway key; PID 1 systemd; state $state"
  echo "--- guest id ---"; field id
  echo "--- bootc status ---"; printf '%s\n' "$excerpt"
  { echo "user=oxidation"; echo "pid1=systemd"; echo "state=$state"; echo "booted_image=$booted_image"; echo "BOOTC_BEGIN"; printf '%s\n' "$excerpt"; echo "BOOTC_END"; } > "$dir/ssh-result"
  exit 0
fi

# ---- plan + preflight (shared by dry-run and real run) ----
fails=0
ok()  { echo "  ok:   $*"; }
bad() { echo "  FAIL: $*"; fails=$((fails + 1)); }
warn() { echo "  WARN: $*"; }
need() { if command -v "$1" >/dev/null 2>&1; then ok "tool $1"; else bad "tool $1 not found"; fi; }

echo "Oxidation boot proof ($([[ $iso -eq 1 ]] && echo ISO || echo qcow2)$([[ $dry -eq 1 ]] && echo ', DRY RUN'))"
echo "Honest scope: this proves a bootc boot only if every leg below passes on a real run."
echo "Until then boot is unproven; manifest boot_tested stays no."
echo
echo "== preflight"
for t in git ssh ssh-keygen sha256sum df awk; do need "$t"; done
if [[ $iso -eq 1 ]]; then need qemu-img; else need ssh-keyscan; need python3; fi
need flock
need_val OX_QEMU_MEMORY "${OX_QEMU_MEMORY:-4096}"
need_val OX_QEMU_CPUS "${OX_QEMU_CPUS:-2}"
need_val OX_BOOT_POLL "${OX_BOOT_POLL:-5}"
need "$qemu_bin"
need sudo; need podman
free_kb=$(df -Pk . | awk 'NR==2 {print $4}')
if [[ -n "$free_kb" && "$free_kb" -ge 20971520 ]]; then ok "disk: $((free_kb / 1048576)) GB free (>=20)"; else bad "need >=20 GB free, have $(( ${free_kb:-0} / 1048576 )) GB"; fi
if rev=$(git rev-parse HEAD 2>/dev/null); then ok "git rev $rev"; else rev=""; bad "not a git checkout (no git rev)"; fi
dirty=no
if ! tree_status=$(git --no-optional-locks status --porcelain 2>/dev/null); then
  bad "could not determine working tree status"
elif [[ -n "$tree_status" ]]; then
  dirty=yes
  if (( allow_dirty )); then warn "working tree dirty; image is built from it, record will say git_dirty=yes"
  else bad "working tree is dirty; the image is built from the working tree, so the proof would not match git_rev. Commit/stash, or pass --allow-dirty"; fi
else ok "working tree clean"; fi
if [[ -w /dev/kvm ]]; then ok "/dev/kvm writable"; else warn "/dev/kvm not writable: TCG is slow, raise --timeout"; fi
ovmf=${OX_OVMF_CODE:-$(art_find_ovmf)}
art_firmware_args=()
if [[ -z "$ovmf" ]]; then
  warn "no OVMF firmware found; trying legacy BIOS boot (UEFI-only images will not boot)"
elif [[ ! -f "$ovmf" ]]; then
  bad "OX_OVMF_CODE not found: $ovmf"
elif art_ovmf_firmware_args "$ovmf" '<tempdir>/OVMF_VARS.run.fd' dry-run; then
  ok "OVMF $ovmf"
else
  bad "OVMF firmware preparation failed"
fi
if [[ $iso -eq 1 ]]; then
  iso_marker=${OX_ISO_BOOT_MARKER:-}
  iso_timeout=${OX_ISO_BOOT_TIMEOUT:-300}
  need_val OX_ISO_BOOT_TIMEOUT "$iso_timeout"
  if [[ -z "$iso_marker" ]]; then
    bad "OX_ISO_BOOT_MARKER is not set. There is no reliable default installer marker: boot the ISO once by hand (see the QEMU line below), note a line the installer prints on the serial console, and set it. Failing closed."
  elif [[ "$iso_marker" == *$'\n'* || "$iso_marker" == *$'\r'* ]]; then
    bad "OX_ISO_BOOT_MARKER must be a single-line regular expression"
  else
    rc=0; grep -Eiq -- "$iso_marker" /dev/null 2>/dev/null || rc=$?
    if (( rc > 1 )); then bad "OX_ISO_BOOT_MARKER is not a valid extended regex"
    elif grep -Eiq -- "$iso_marker" <<< ""; then bad "OX_ISO_BOOT_MARKER matches an empty line"
    else ok "ISO marker regex: $iso_marker"; fi
  fi
else
  need_val OX_SSH_PORT "$ssh_port"; need_val OX_COCKPIT_PORT "$cockpit_port"
  if (( ssh_port > 65535 || cockpit_port > 65535 )); then bad "ports must be <= 65535"
  elif [[ "$ssh_port" == "$cockpit_port" ]]; then bad "OX_SSH_PORT and OX_COCKPIT_PORT must differ"
  else
    for p in "$ssh_port" "$cockpit_port"; do
      if port_busy "$p"; then bad "port $p on 127.0.0.1 already accepts connections (a stale VM or service would false-pass the SSH probe)"; else ok "port $p free"; fi
    done
  fi
fi

echo
echo "== host sudo calls (sudo -v may prompt first; later calls usually use cached credentials)"
echo "  sudo -v    (preflight)"
if [[ $iso -eq 1 ]]; then
  echo "  sudo podman image inspect $IMAGE --format '{{.Id}}'    (build-iso)"
  echo "  sudo scripts/build-iso.sh $IMAGE    (build-iso)"
elif (( rootful )); then
  echo "  sudo podman image inspect $IMAGE --format '{{.Id}}'    (build-image)"
  echo "  sudo env OX_QCOW2_SSH_PUBKEY_FILE=<tempdir>/id_ed25519.pub scripts/build-qcow2.sh --dry-run $IMAGE    (build-qcow2 guards, rootful storage)"
  echo "  sudo env OX_QCOW2_SSH_PUBKEY_FILE=<tempdir>/id_ed25519.pub scripts/build-qcow2.sh $IMAGE    (build-qcow2)"
else
  echo "  sudo podman load    (load-image)"
  echo "  sudo podman image inspect $IMAGE --format '{{.Id}}'    (load-image)"
  echo "  sudo env OX_QCOW2_SSH_PUBKEY_FILE=<tempdir>/id_ed25519.pub scripts/build-qcow2.sh $IMAGE    (build-qcow2)"
  echo "Guest fallback during ssh-auth: sudo -n bootc status --json (non-interactive)."
fi

legn=0 cur_leg=preflight
leg() { legn=$((legn + 1)); cur_leg=$1; echo; echo "== leg $legn: $1"; shift; for l in "$@"; do echo "   $l"; done; }

qcow=output/qcow2/disk.qcow2
if [[ $iso -eq 1 ]]; then
  isodir=output/bootiso
  leg build-iso "sudo scripts/build-iso.sh $IMAGE   # image must already be fresh in rootful storage (build-image + load first)"
  leg verify "hash, size, manifest fields, built_utc fresh (<=2h, not future) for $isodir/install.iso" "git_rev and image_id must match this checkout"
  leg boot-iso "scratch disk in a private temp dir ONLY (host disks never attached); ISO read-only"
  printf '   %s' "$qemu_bin"; printf ' %s' -m "${OX_QEMU_MEMORY:-4096}" -smp "${OX_QEMU_CPUS:-2}" -machine q35 "${art_firmware_args[@]}" -nic none -display none \
    -serial 'file:<tempdir>/iso-serial.log' -monitor none -drive 'file=<tempdir>/scratch.qcow2,format=qcow2,if=virtio' \
    -cdrom "$isodir/install.iso" -boot d; echo
  echo "   success = marker /${OX_ISO_BOOT_MARKER:-<unset>}/ in the serial log within ${OX_ISO_BOOT_TIMEOUT:-300}s; the run stops at the marker"
  leg record "write $isodir/boot-proof-iso.txt only on success; result=installer-reached-only (no install, no booted-installed-system claim)"
else
  leg keygen "ssh-keygen -q -t ed25519 -N '' -f <private 0700 mktemp dir>/id_ed25519   # throwaway; private key never printed" \
    "temp dir removed on EXIT/INT/TERM/HUP; fingerprint printed; no ~/.ssh key or agent is used"
  if (( rootful )); then
    leg build-image "sudo podman image inspect $IMAGE   # caller already built it in rootful storage; no rootless build or save/load"
    dry_line="sudo env OX_QCOW2_SSH_PUBKEY_FILE=<tempdir>/id_ed25519.pub scripts/build-qcow2.sh --dry-run $IMAGE   # guards against rootful storage"
  else
    leg build-image "scripts/build-image.sh   # podman build from this working tree (no sudo)"
    leg load-image "podman save $IMAGE | sudo podman load" \
      "then rootless and rootful image ids must match"
    dry_line="OX_QCOW2_SSH_PUBKEY_FILE=<tempdir>/id_ed25519.pub scripts/build-qcow2.sh --dry-run $IMAGE   # guards, no sudo"
  fi
  leg build-qcow2 "$dry_line" \
    "sudo env OX_QCOW2_SSH_PUBKEY_FILE=<tempdir>/id_ed25519.pub scripts/build-qcow2.sh   # public key only" \
    "an older output/qcow2/boot-proof.txt is renamed aside, never deleted"
  leg verify "hash, size, manifest fields, built_utc fresh (<=2h, not future) for $qcow" \
    "embedded key fingerprint must equal the throwaway key; git_rev and image_id must match this run"
  leg boot-check "scripts/boot-test.sh --check --verify-manifest --max-age-hours 2 --expect-fingerprint <fp> --timeout $timeout_s $qcow --then <ssh-auth>" \
    "drive is snapshot=on; disk and manifest checksums must still match afterwards" \
    "serial marker or banner only gets the VM to the next leg"
  leg ssh-auth "ssh -i <throwaway key> -o IdentitiesOnly=yes -o BatchMode=yes -o PasswordAuthentication=no -o UserKnownHostsFile=<tempdir>/known_hosts oxidation@127.0.0.1 -p $ssh_port" \
    "remote: id, cat /proc/1/comm (must be systemd), bootc status --json (must report a booted image), systemctl is-system-running (must be running)"
  leg record "write output/qcow2/boot-proof.txt (git rev, image id, sha256, fingerprint, timestamps, bootc excerpt, result) ONLY if every leg passed" \
    "cleanup: remove the temp key dir"
fi

if (( fails )); then
  echo; echo "preflight: $fails FAIL(s); refusing to continue. Nothing was built, loaded, booted or written." >&2
  exit 2
fi
if (( dry )); then
  echo; echo "Dry run: preflight passed. Nothing was keygen'd, built, loaded, booted or written (no sudo, podman or QEMU invoked)."
  exit 0
fi

# ---- real run ----
tmpd=""
child_pid=""
poll_pid=""
rec_tmp=""
success=0
cleanup() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM HUP
  if [[ -n "$poll_pid" ]]; then kill -TERM "$poll_pid" 2>/dev/null || true; wait "$poll_pid" 2>/dev/null || true; fi
  stop_child
  if [[ -n "$rec_tmp" ]]; then rm -f -- "$rec_tmp" || true; fi
  if [[ -n "$tmpd" && -d "$tmpd" ]]; then rm -rf -- "$tmpd" || true; fi
  if (( success == 0 )); then
    echo >&2
    echo "BOOT PROOF FAILED at leg: $cur_leg (exit $rc). No proof record was written; manifest boot_tested=no is unchanged." >&2
  fi
  exit "$rc"
}
stop_child() {
  if [[ -n "$child_pid" ]]; then
    kill -TERM "$child_pid" 2>/dev/null || true
    wait "$child_pid" 2>/dev/null || true
    child_pid=""
  fi
}
proof_lock_fd=""
acquire_proof_lock() { # same output-dir lock the builders hold
  [[ -z "$proof_lock_fd" ]] || return 0
  exec {proof_lock_fd}<output
  flock --nonblock "$proof_lock_fd" || { echo "another build is using output; refusing to publish proof beside a changing artifact" >&2; exit 1; }
}
archive_record() {
  local old=$1 backup
  if [[ -f "$old" ]]; then
    backup=$(mktemp -- "$old.prev-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
    mv -fT -- "$old" "$backup"
    echo "Moved the previous $old to $backup"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

echo; echo "Starting. Requesting sudo up front so the first prompt is not missed:"
sudo -v || { echo "ERROR: sudo authentication failed" >&2; exit 2; }
proof_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)

if [[ $iso -eq 1 ]]; then
  cur_leg=build-iso
  root_id=$(sudo podman image inspect "$IMAGE" --format '{{.Id}}')
  [[ -n "$root_id" ]] || { echo "No image ID in rootful storage for $IMAGE" >&2; exit 1; }
  archive_record "$isodir/boot-proof-iso.txt"
  sudo "$repo/scripts/build-iso.sh" "$IMAGE"
  cur_leg=verify
  art_verify "$isodir" install.iso 2 || exit 1
  man=$isodir/manifest.txt
  [[ "$(art_field "$man" git_rev)" == "$rev" ]] || { echo "manifest git_rev does not match this checkout" >&2; exit 1; }
  [[ "$(art_field "$man" image)" == "$IMAGE" && "$(art_field "$man" image_id)" == "$root_id" ]] ||
    { echo "manifest image does not match rootful Podman" >&2; exit 1; }
  [[ "$(art_field "$man" boot_tested)" == no && "$(art_field "$man" mode)" == default-user ]] ||
    { echo "expected a default-user ISO with boot_tested=no" >&2; exit 1; }
  [[ "$(art_field "$man" arch)" == amd64 || "$(art_field "$man" arch)" == x86_64 ]] ||
    { echo "ISO proof requires an x86_64 ISO" >&2; exit 1; }
  iso_sha=$(art_field "$man" sha256)
  cur_leg=boot-iso
  tmpd=$(mktemp -d "${TMPDIR:-/tmp}/ox-boot-proof.XXXXXX")
  [[ "$(stat -c '%a %u' "$tmpd")" == "700 $(id -u)" ]] || { echo "temp dir $tmpd is not private (0700, owned by you)" >&2; exit 1; }
  art_ovmf_firmware_args "$ovmf" "$tmpd/OVMF_VARS.run.fd" || exit 1
  qemu-img create -q -f qcow2 "$tmpd/scratch.qcow2" 20G
  qargs=(-m "${OX_QEMU_MEMORY:-4096}" -smp "${OX_QEMU_CPUS:-2}" -nic none -display none
    "${art_firmware_args[@]}"
    -serial "file:$tmpd/iso-serial.log" -monitor none
    -drive "file=${tmpd//,/,,}/scratch.qcow2,format=qcow2,if=virtio" -cdrom "$isodir/install.iso" -boot d)
  if [[ -w /dev/kvm ]]; then qargs+=(-machine "q35,accel=kvm" -cpu host); else qargs+=(-machine "q35,accel=tcg" -cpu max); fi
  : > "$tmpd/iso-serial.log"
  "$qemu_bin" "${qargs[@]}" &
  child_pid=$!
  deadline=$((SECONDS + iso_timeout))
  while kill -0 "$child_pid" 2>/dev/null; do
    if grep -Eiq -- "$iso_marker" "$tmpd/iso-serial.log"; then
      break
    fi
    if (( SECONDS >= deadline )); then
      echo "installer marker /$iso_marker/ not seen within ${iso_timeout}s; serial tail:" >&2
      tail -n 20 "$tmpd/iso-serial.log" >&2
      exit 1
    fi
    remaining=$((deadline - SECONDS))
    poll=${OX_BOOT_POLL:-5}
    if (( poll > remaining )); then poll=$remaining; fi
    if (( poll > 0 )); then
      sleep "$poll" &
      poll_pid=$!
      wait "$poll_pid"
      poll_pid=""
    fi
  done
  if ! kill -0 "$child_pid" 2>/dev/null; then
    qemu_rc=0
    wait "$child_pid" || qemu_rc=$?
    child_pid=""
    echo "QEMU exited before installer proof completed (exit $qemu_rc); serial tail:" >&2
    tail -n 20 "$tmpd/iso-serial.log" >&2
    exit 1
  fi
  stop_child
  acquire_proof_lock
  cur_leg=verify
  art_verify "$isodir" install.iso 2 || exit 1
  [[ "$(art_field "$man" sha256)" == "$iso_sha" ]] || { echo "install.iso changed during the boot test" >&2; exit 1; }
  cur_leg=record
  rec=$isodir/boot-proof-iso.txt
  rec_tmp=$(mktemp -- "$rec.XXXXXX")
  {
    echo "result=installer-reached-only"
    echo "note=ISO booted in QEMU and the installer marker appeared. The run stopped at the marker. Installation completion was not verified."
    echo "git_rev=$rev"
    echo "git_dirty=$dirty"
    echo "iso_sha256=$iso_sha"
    echo "image_id=$root_id"
    echo "marker=$iso_marker"
    echo "proof_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$rec_tmp"
  mv -fT -- "$rec_tmp" "$rec"
  rec_tmp=""
  success=1
  echo; echo "ISO PROOF (installer reached only): wrote $rec"
  exit 0
fi

cur_leg=keygen
tmpd=$(mktemp -d "${TMPDIR:-/tmp}/ox-boot-proof.XXXXXX")
[[ "$(stat -c '%a %u' "$tmpd")" == "700 $(id -u)" ]] || { echo "key dir $tmpd is not private (0700, owned by you); refusing" >&2; exit 1; }
key=$tmpd/id_ed25519
ssh-keygen -q -t ed25519 -N '' -C ox-boot-proof-throwaway -f "$key" > /dev/null
[[ "$(stat -c %a "$key")" == 600 ]] || { echo "private key permissions are not 0600; refusing" >&2; exit 1; }
read -r pub_type _ < "$key.pub"
if [[ "$pub_type" != ssh-ed25519 ]] || grep -q 'PRIVATE KEY' "$key.pub"; then
  echo "$key.pub is not an ed25519 public key; refusing" >&2; exit 1
fi
read -r _ fp _ < <(ssh-keygen -l -E sha256 -f "$key.pub")
[[ "$fp" =~ ^SHA256:[A-Za-z0-9+/]+$ ]] || { echo "could not read the throwaway key fingerprint" >&2; exit 1; }
echo; echo "Throwaway key fingerprint: $fp (private key stays in a 0700 temp dir, removed on exit)"

if (( rootful )); then
  cur_leg=build-image
  echo "rootful-image mode: using $IMAGE already in rootful storage (built by caller, e.g. CI sudo podman build)"
  root_id=$(sudo podman image inspect "$IMAGE" --format '{{.Id}}')
  [[ -n "$root_id" ]] || { echo "No image ID in rootful storage for $IMAGE" >&2; exit 1; }
  user_id=$root_id
else
  cur_leg=build-image
  scripts/build-image.sh
  cur_leg=load-image
  podman save "$IMAGE" | sudo podman load
  user_id=$(podman image inspect "$IMAGE" --format '{{.Id}}')
  root_id=$(sudo podman image inspect "$IMAGE" --format '{{.Id}}')
  [[ -n "$user_id" && "$user_id" == "$root_id" ]] || { echo "rootless image id '$user_id' != rootful '$root_id'" >&2; exit 1; }
fi
cur_leg=build-qcow2
if (( rootful )); then
  # The image exists only in rootful storage in this mode, so the guard
  # dry-run must query rootful storage too. Unprivileged it checks the
  # caller's rootless storage and refuses a present image (CI run
  # 51201741417: "not in current-user podman storage", exit 2).
  sudo env OX_QCOW2_SSH_PUBKEY_FILE="$key.pub" "$repo/scripts/build-qcow2.sh" --dry-run "$IMAGE"
else
  OX_QCOW2_SSH_PUBKEY_FILE="$key.pub" scripts/build-qcow2.sh --dry-run "$IMAGE"
fi
archive_record output/qcow2/boot-proof.txt
sudo env OX_QCOW2_SSH_PUBKEY_FILE="$key.pub" "$repo/scripts/build-qcow2.sh" "$IMAGE"

cur_leg=verify
man=output/qcow2/manifest.txt
art_verify output/qcow2 disk.qcow2 2 "$fp" || exit 1
manifest_before=$(sha256sum < "$man")
[[ "$(art_field "$man" git_rev)" == "$rev" ]] || { echo "manifest git_rev '$(art_field "$man" git_rev)' != $rev" >&2; exit 1; }
[[ "$(art_field "$man" image)" == "$IMAGE" && "$(art_field "$man" image_id)" == "$user_id" ]] || { echo "manifest image_id does not match the image this run built" >&2; exit 1; }
[[ "$(art_field "$man" boot_tested)" == no ]] || { echo "manifest boot_tested is not 'no' before the boot test" >&2; exit 1; }
disk_sha=$(art_field "$man" sha256)
disk_size=$(art_field "$man" size_bytes)
disk_built=$(art_field "$man" built_utc)

cur_leg=boot-check
export OX_PROOF_DIR=$tmpd OX_PROOF_KEY=$key OX_PROOF_FP=$fp
ssh_args=(--ssh-leg --ssh-wait "$ssh_wait")
(( allow_degraded )) && ssh_args+=(--allow-degraded)
boot_rc=0
scripts/boot-test.sh --check --verify-manifest --max-age-hours 2 --expect-fingerprint "$fp" \
  --timeout "$timeout_s" "$qcow" --then "$repo/scripts/boot-proof.sh" "${ssh_args[@]}" &
child_pid=$!
wait "$child_pid" || boot_rc=$?
child_pid=""
if (( boot_rc != 0 )); then
  # boot-test.sh only runs the ssh leg after the boot check passed.
  [[ -e "$tmpd/ssh-leg-started" ]] && cur_leg=ssh-auth
  exit "$boot_rc"
fi
[[ -s "$tmpd/ssh-result" ]] || { cur_leg=ssh-auth; echo "no ssh-auth result was recorded" >&2; exit 1; }

acquire_proof_lock
cur_leg=verify
art_verify output/qcow2 disk.qcow2 2 "$fp" || exit 1
[[ "$(art_field "$man" sha256)" == "$disk_sha" ]] || { echo "disk.qcow2 changed during the boot test (snapshot did not protect it)" >&2; exit 1; }
manifest_after=$(sha256sum < "$man")
[[ "$manifest_after" == "$manifest_before" ]] || { echo "manifest.txt changed during the boot test" >&2; exit 1; }

cur_leg=record
rec=output/qcow2/boot-proof.txt
rec_tmp=$(mktemp -- "$rec.XXXXXX")
{
  echo "result=pass"
  echo "scope=throwaway-key authenticated SSH as oxidation reached a guest with systemd PID 1, a booted image reported by 'bootc status --json', and systemd state in the 'state' field, on a snapshot boot of the artifact below. Not a statement about other hardware, upgrades, or Secure Boot."
  echo "git_rev=$rev"
  echo "git_dirty=$dirty"
  echo "image=$IMAGE"
  echo "image_id=$user_id"
  echo "disk_sha256=$disk_sha"
  echo "disk_size_bytes=$disk_size"
  echo "disk_built_utc=$disk_built"
  echo "ssh_key_fingerprint=$fp"
  echo "proof_started_utc=$proof_utc"
  echo "proof_finished_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "note=manifest.txt is not modified and still says boot_tested=no; this file is the evidence."
  cat "$tmpd/ssh-result"
} > "$rec_tmp"
mv -fT -- "$rec_tmp" "$rec"
rec_tmp=""
success=1
echo
echo "BOOT PROOF PASSED. Record: $rec (private key dir removed on exit)"
