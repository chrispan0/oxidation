#!/usr/bin/env bash
# mokmanager-qemu-rehearsal.sh -- interactive MokManager enrollment
# rehearsal in QEMU/OVMF with a throwaway key.
#
# What it proves (recorded run: docs/secure-boot.md, 2026-12-25):
#   a. shim rejects a throwaway-signed UKI before enrollment
#      ("Verification failed: (0x1A) Security Violation")
#   b. a guest mokutil --import stages MokNew + password hash
#   c. MokManager (mmx64.efi) enrolls it through its real UI,
#      driven by QEMU monitor sendkey with a screendump per screen
#   d. after reboot the signed UKI boots via shim, SecureBoot
#      efivar is 1, and mokutil --list-enrolled shows the cert
#   e. an unsigned UKI is still rejected after enrollment
#
# Hard limits:
#   * Throwaway key only, generated per run, shredded on exit even
#     with --keep-artifacts. Operator key/cert/enroll flags refused.
#     The Oxidation production key is never touched.
#   * The staging guest (b) is unsigned, so SecureBootEnable is
#     toggled off in the throwaway VARS copy for that one boot and
#     back on before MokManager. On real hardware mokutil runs in
#     the installed OS under the vendor shim chain instead; the
#     MokNew/MokPW variables and the MokManager UI are the real
#     ones either way. MokManager only gets one shot per staging:
#     measured 2026-12-25, letting the 10 s prompt expire (or
#     entering the menu after expiry) consumes MokNew and the
#     "Enroll MOK" entry disappears; re-stage and retry.
#   * QEMU/OVMF + the shim build on this host only. Physical
#     firmware, a signed Oxidation artifact, and the production
#     cert remain unproven by this script.
#
# Tools: qemu-system-x86_64, ukify, sbsign/sbverify, virt-fw-vars,
# openssl, mokutil, static busybox, systemd stub, shimx64.efi +
# mmx64.efi. Point --tools-dir at an extracted-RPM root
# (usr/bin, boot/efi/EFI/fedora, usr/lib/systemd/boot/efi) when
# they are not installed, or set OX_UKIFY/OX_SBVERIFY/OX_SBSIGN/
# OX_VIRT_FW_VARS/OX_SHIM/OX_MOKMANAGER/OX_BUSYBOX/OX_STUB.
#
# Dry-run by default. Exit: 0 all cases pass, 1 a case failed,
# 2 usage/guard refusal, 4 missing prerequisite.
set -euo pipefail
export LC_ALL=C

prog="${0##*/}"
run=0 keep_artifacts=0 log_dir="" tools_dir=""
kernel="" stub="" busybox="" shim="" mokmanager=""
ovmf_code="${OX_OVMF_CODE:-}" ovmf_vars_template="${OX_OVMF_VARS_TEMPLATE:-}"
timeout_s=90 memory_mib=2048 cpus=2
password="${OX_MOK_REHEARSAL_PASSWORD:-ox-mok-2026}"
marker=OX_MOK_SIGNED_BOOT_OK

usage() {
    cat <<HELP
Usage: $prog [--run | --dry-run] [options]

Dry-run by default: print the plan, check prerequisites, write
nothing. --run generates a throwaway key and enrolls it through
the real MokManager UI in QEMU (monitor sendkey + screendumps).

  --tools-dir DIR     Extracted-RPM root with the signing/shim tools
  --kernel FILE       Default /boot/vmlinuz-\$(uname -r)
  --stub FILE         systemd-boot linuxx64.efi.stub
  --busybox FILE      Static BusyBox for the guest initrds
  --shim FILE         Microsoft-signed shimx64.efi
  --mokmanager FILE   mmx64.efi from the same shim package
  --ovmf-code FILE    Secboot OVMF CODE (env OX_OVMF_CODE)
  --ovmf-vars-template FILE
                      Secboot OVMF VARS template (env OX_OVMF_VARS_TEMPLATE)
  --timeout SECONDS   Per boot phase, 30..600 (default 90)
  --memory MIB        512..65536 (default 2048)
  --cpus N            1..64 (default 2)
  --log-dir DIR       Copy serial logs, screendumps, summary.txt
  --keep-artifacts    Keep the work dir (private key still shredded)
  -h, --help          This help

The one-time MOK password is a throwaway (env
OX_MOK_REHEARSAL_PASSWORD, [a-z0-9-] only so sendkey can type it).
Operator key, certificate, and enrollment flags are refused.
HELP
}

die_guard() { printf '%s: REFUSED: %s\n' "$prog" "$*" >&2; exit 2; }
note() { printf '%s: %s\n' "$prog" "$*"; }

declare -A seen=()
while [ "$#" -gt 0 ]; do
    option="$1"
    case "$option" in
        -h|--help) usage; exit 0 ;;
        --key|--key=*|--cert|--cert=*|--keep-key|--keep-key=*|--enroll*|--mok*)
            die_guard "'$option' is unsupported; only the throwaway key may be used" ;;
    esac
    [[ ! ${seen[$option]+set} ]] || die_guard "duplicate option: $option"
    seen[$option]=1
    case "$option" in
        --run) run=1; shift; continue ;;
        --dry-run) shift; continue ;;
        --keep-artifacts) keep_artifacts=1; shift; continue ;;
        --tools-dir) target=tools_dir ;;
        --kernel) target=kernel ;;
        --stub) target=stub ;;
        --busybox) target=busybox ;;
        --shim) target=shim ;;
        --mokmanager) target=mokmanager ;;
        --ovmf-code) target=ovmf_code ;;
        --ovmf-vars-template) target=ovmf_vars_template ;;
        --timeout) target=timeout_s ;;
        --memory) target=memory_mib ;;
        --cpus) target=cpus ;;
        --log-dir) target=log_dir ;;
        *) die_guard "unknown argument '$option' (see --help)" ;;
    esac
    [[ -n ${2:-} && $2 != -* ]] || die_guard "$option requires a value that does not look like a flag"
    printf -v "$target" '%s' "$2"
    shift 2
done
[[ ! ${seen[--run]+set} || ! ${seen[--dry-run]+set} ]] ||
    die_guard "--run and --dry-run conflict"
[[ $password =~ ^[a-z0-9-]{4,32}$ ]] ||
    die_guard "rehearsal password must match [a-z0-9-]{4,32} (sendkey typing)"

check_range() {
    local label="$1" value="$2" min="$3" max="$4"
    if ! [[ $value =~ ^[0-9]{1,5}$ ]] || ! (( 10#$value >= min && 10#$value <= max )); then
        die_guard "$label must be an integer in $min..$max"
    fi
}
check_range --timeout "$timeout_s" 30 600
check_range --memory "$memory_mib" 512 65536
check_range --cpus "$cpus" 1 64
timeout_s=$((10#$timeout_s)); memory_mib=$((10#$memory_mib)); cpus=$((10#$cpus))

if [[ -n $tools_dir ]]; then
    [[ -d $tools_dir ]] || die_guard "--tools-dir $tools_dir is not a directory"
    tools_dir="$(realpath -ms -- "$tools_dir")"
    export PATH="$tools_dir/usr/bin:$PATH"
    export PYTHONPATH="$tools_dir/usr/lib/python3.13/site-packages:$tools_dir/usr/lib64/python3.13/site-packages${PYTHONPATH:+:$PYTHONPATH}"
    stub="${stub:-$tools_dir/usr/lib/systemd/boot/efi/linuxx64.efi.stub}"
    busybox="${busybox:-$tools_dir/usr/bin/busybox}"
    shim="${shim:-$tools_dir/boot/efi/EFI/fedora/shimx64.efi}"
    mokmanager="${mokmanager:-$tools_dir/boot/efi/EFI/fedora/mmx64.efi}"
fi

discover_file() {
    local candidate
    for candidate in "$@"; do
        if [[ -f $candidate && -r $candidate ]]; then
            printf '%s\n' "$candidate"; return
        fi
    done
}
kernel="${kernel:-/boot/vmlinuz-$(uname -r)}"
stub="${stub:-$(discover_file /usr/lib/systemd/boot/efi/linuxx64.efi.stub)}"
busybox="${busybox:-$(command -v busybox.static || command -v busybox || true)}"
shim="${shim:-${OX_SHIM:-$(discover_file /boot/efi/EFI/fedora/shimx64.efi /usr/lib/shim/shimx64.efi)}}"
mokmanager="${mokmanager:-${OX_MOKMANAGER:-$(discover_file /boot/efi/EFI/fedora/mmx64.efi /usr/lib/shim/mmx64.efi)}}"
ovmf_code="${ovmf_code:-$(discover_file \
    /usr/share/edk2/ovmf/OVMF_CODE.secboot.fd \
    /usr/share/OVMF/OVMF_CODE.secboot.fd \
    /usr/share/OVMF/OVMF_CODE_4M.secboot.fd)}"
ovmf_vars_template="${ovmf_vars_template:-$(discover_file \
    /usr/share/edk2/ovmf/OVMF_VARS.secboot.fd \
    /usr/share/OVMF/OVMF_VARS.secboot.fd \
    /usr/share/OVMF/OVMF_VARS_4M.ms.fd)}"
case "$ovmf_code" in *secboot*) ;; "")
    ;; *) die_guard "OVMF CODE must be a secboot build: $ovmf_code" ;; esac

missing=()
for tool in qemu-system-x86_64 openssl mokutil python3 cpio gzip sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
for pair in "ukify:${OX_UKIFY:-ukify}" "sbverify:${OX_SBVERIFY:-sbverify}" \
            "sbsign:${OX_SBSIGN:-sbsign}" "virt-fw-vars:${OX_VIRT_FW_VARS:-virt-fw-vars}"; do
    command -v "${pair#*:}" >/dev/null 2>&1 || missing+=("${pair%%:*} (${pair#*:})")
done
for pair in "kernel:$kernel" "stub:$stub" "busybox:$busybox" "shim:$shim" \
            "mokmanager:$mokmanager" "OVMF CODE:$ovmf_code" \
            "OVMF VARS template:$ovmf_vars_template"; do
    label="${pair%%:*}"; path="${pair#*:}"
    note "$label: ${path:-<not found>}"
    [[ -n $path && -f $path && -r $path ]] || missing+=("$label (${path:-not found})")
done
if (( ${#missing[@]} )); then
    if (( run )); then
        printf '%s: MISSING: %s\n' "$prog" "${missing[@]}" >&2
        exit 4
    fi
    printf 'warning: missing prerequisite: %s\n' "${missing[@]}" >&2
fi

note "plan: throwaway key -> signed/unsigned UKIs -> shim rejection ->"
note "      guest mokutil staging -> MokManager UI enrollment (sendkey) ->"
note "      signed boot marker -> unsigned rejection; VARS is a copy,"
note "      template checksum verified unchanged at the end"
if (( ! run )); then
    note "dry-run only: nothing written, no key generated, QEMU not started"
    exit 0
fi

for input in kernel stub busybox shim mokmanager ovmf_code ovmf_vars_template log_dir; do
    if [[ -n ${!input} ]]; then
        printf -v "$input" '%s' "$(realpath -ms -- "${!input}")"
    fi
done
template_sha="$(sha256sum -- "$ovmf_vars_template" | awk '{print $1}')"

umask 077
work="$(mktemp -d "${TMPDIR:-/tmp}/oxidation-mok-rehearsal.XXXXXX")"
chmod 0700 "$work"
qemu_pid=""
# shellcheck disable=SC2317,SC2329 # Invoked by the EXIT trap.
cleanup() {
    local status=$?
    if [[ -n $qemu_pid ]] && kill -0 "$qemu_pid" 2>/dev/null; then
        kill "$qemu_pid" 2>/dev/null || true
    fi
    if [[ -f $work/test.key ]]; then
        shred -u -- "$work/test.key" 2>/dev/null || rm -f -- "$work/test.key"
    fi
    rm -f -- "$work/mok.hash"
    if (( keep_artifacts )); then
        note "artifacts kept at $work (private key shredded)"
    else
        rm -rf -- "$work"
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cd "$work"
mkdir -p esp/EFI/BOOT logs

# --- throwaway key + UKIs -------------------------------------------------
openssl req -newkey rsa:2048 -nodes -keyout test.key -new -x509 \
    -sha256 -days 2 \
    -subj "/CN=Oxidation MokManager Rehearsal Throwaway - DO NOT TRUST/" \
    -out test.crt 2>/dev/null
openssl x509 -in test.crt -outform DER -out test.der
mokutil --generate-hash="$password" > mok.hash
chmod 600 test.key mok.hash

make_initrd() {
    local dir="initrd-$1" mode="$1"
    mkdir -p "$dir"/{bin,dev,proc,sys}
    cp -- "$busybox" "$dir/bin/busybox"
    cp -- "$(command -v mokutil)" "$dir/bin/mokutil"
    # mokutil's shared libraries + loader, so the guest can run it.
    ldd "$(command -v mokutil)" | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' |
    while read -r lib; do
        mkdir -p "$dir$(dirname -- "$lib")"
        cp -- "$lib" "$dir$lib"
    done
    cp -- test.der "$dir/cert.der"
    cp -- mok.hash "$dir/mok.hash"
    cat > "$dir/init" <<INIT
#!/bin/busybox sh
export PATH=/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
echo "SecureBoot efivar bytes: \$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null)"
if [ "$mode" = stage ]; then
  /bin/mokutil --import /cert.der --hash-file /mok.hash \\
    && echo OX_MOK_STAGE_OK || echo OX_MOK_STAGE_FAIL
  /bin/mokutil --list-new
else
  /bin/mokutil --sb-state || true
  /bin/mokutil --list-enrolled || true
  echo $marker
fi
poweroff -f
INIT
    chmod +x "$dir/init"
    (cd "$dir" && find . -print0 | cpio --null -o -H newc --quiet | gzip -9) \
        > "initrd-$mode.img"
}
make_initrd stage
make_initrd boot
printf '%s\n' 'console=ttyS0,115200 earlyprintk=serial loglevel=7' > cmdline.txt
printf '%s\n' 'ID=oxidation-mok-rehearsal' \
    'NAME="Oxidation MokManager Rehearsal"' > os-release
ukify_args=(--config=/dev/null build "--linux=$kernel"
    --cmdline=@cmdline.txt --os-release=@os-release "--stub=$stub")
"${OX_UKIFY:-ukify}" "${ukify_args[@]}" --initrd=initrd-stage.img --output=stage.efi
"${OX_UKIFY:-ukify}" "${ukify_args[@]}" --initrd=initrd-boot.img --output=unsigned.efi
"${OX_UKIFY:-ukify}" "${ukify_args[@]}" --initrd=initrd-boot.img \
    --secureboot-private-key=test.key --secureboot-certificate=test.crt \
    --output=signed.efi
"${OX_SBVERIFY:-sbverify}" --cert test.crt signed.efi >/dev/null
if "${OX_SBVERIFY:-sbverify}" --cert test.crt unsigned.efi >/dev/null 2>&1; then
    note "ERROR: unsigned UKI unexpectedly verifies"; exit 1
fi
cp -- "$shim" shimx64.efi
cp -- "$mokmanager" mmx64.efi
cp -- "$ovmf_vars_template" vars.fd
chmod 600 vars.fd
openssl x509 -in test.crt -noout -fingerprint -sha256 > logs/cert.txt
sha256sum -- signed.efi unsigned.efi stage.efi shimx64.efi mmx64.efi \
    "$kernel" "$ovmf_code" "$ovmf_vars_template" > logs/artifacts.sha256
note "throwaway cert: $(cat logs/cert.txt)"

# --- QEMU driver ----------------------------------------------------------
cat > drive.py <<'PY'
#!/usr/bin/env python3
"""Drive one QEMU boot: wait on serial markers, sendkey, screendump.

Tokens: wait:PATTERN:SECONDS  key:NAME  type:TEXT  sleep:SECONDS
        shot:PATH  quit
Exit 0 when every wait matched, 1 on a wait timeout.
"""
import socket, sys, time

serial_path, monitor_path = sys.argv[1], sys.argv[2]
tokens = sys.argv[3:]
mon = None
for _ in range(50):
    try:
        mon = socket.socket(socket.AF_UNIX)
        mon.connect(monitor_path)
        break
    except OSError:
        time.sleep(0.2)
if mon is None:
    print("driver: cannot connect to monitor", file=sys.stderr)
    sys.exit(1)
mon.settimeout(0.3)

def drain():
    try:
        while mon.recv(65536):
            pass
    except OSError:
        pass

def cmd(text):
    mon.sendall((text + "\n").encode())
    time.sleep(0.25)
    drain()

drain()
for token in tokens:
    kind, _, rest = token.partition(":")
    if kind == "wait":
        pattern, _, secs = rest.rpartition(":")
        deadline = time.time() + float(secs)
        while time.time() < deadline:
            try:
                with open(serial_path, "rb") as fh:
                    if pattern.encode() in fh.read():
                        break
            except OSError:
                pass
            time.sleep(0.2)
        else:
            print(f"driver: timeout waiting for {pattern!r}", file=sys.stderr)
            sys.exit(1)
    elif kind == "key":
        cmd(f"sendkey {rest}")
    elif kind == "type":
        for ch in rest:
            cmd(f"sendkey {'minus' if ch == '-' else ch}")
            time.sleep(0.1)
    elif kind == "sleep":
        time.sleep(float(rest))
    elif kind == "shot":
        cmd(f"screendump {rest}")
    elif kind == "quit":
        cmd("quit")
    else:
        print(f"driver: unknown token {token}", file=sys.stderr)
        sys.exit(2)
PY

accel=tcg
[[ -w /dev/kvm ]] && accel=kvm
note "accelerator: $accel"

start_qemu() {
    local serial="$1"
    rm -f monitor.sock "$serial"
    qemu-system-x86_64 \
        -machine "q35,smm=on,accel=$accel" \
        -global driver=cfi.pflash01,property=secure,value=on \
        -drive "if=pflash,format=raw,unit=0,readonly=on,file=$ovmf_code" \
        -drive "if=pflash,format=raw,unit=1,file=$work/vars.fd" \
        -drive "file=fat:rw:$work/esp,format=raw,if=virtio" \
        -m "$memory_mib" -smp "$cpus" -nic none -vga std -display none \
        -serial "file:$serial" \
        -monitor "unix:$work/monitor.sock,server,nowait" \
        > qemu.out 2>&1 &
    qemu_pid=$!
}
stop_qemu() {
    python3 drive.py /dev/null "$work/monitor.sock" quit >/dev/null 2>&1 || true
    sleep 1
    if [[ -n $qemu_pid ]] && kill -0 "$qemu_pid" 2>/dev/null; then
        kill "$qemu_pid" 2>/dev/null || true
    fi
    wait "$qemu_pid" 2>/dev/null || true
    qemu_pid=""
}
set_esp_shim() {  # $1 = grubx64.efi payload
    rm -rf esp && mkdir -p esp/EFI/BOOT
    cp -- shimx64.efi esp/EFI/BOOT/BOOTX64.EFI
    cp -- mmx64.efi esp/EFI/BOOT/mmx64.efi
    cp -- "$1" esp/EFI/BOOT/grubx64.efi
}
set_sb() {  # $1 = true|false, on the VARS copy only
    "${OX_VIRT_FW_VARS:-virt-fw-vars}" -i vars.fd "--set-$1" SecureBootEnable \
        -o vars-next.fd >/dev/null
    mv vars-next.fd vars.fd
}

failed=0
summary=logs/summary.txt
: > "$summary"
record() {  # $1 label, $2 = 0 pass
    if [[ $2 = 0 ]]; then
        printf '%-52s PASS\n' "$1" | tee -a "$summary"
    else
        printf '%-52s FAIL\n' "$1" | tee -a "$summary"
        failed=1
    fi
}

# a. Signed UKI before enrollment: shim must reject it.
set_esp_shim signed.efi
start_qemu "$work/logs/serial-pre.log"
rc=0
python3 drive.py logs/serial-pre.log "$work/monitor.sock" \
    "wait:Verification failed:$timeout_s" "shot:$work/logs/shot-pre.ppm" \
    || rc=1
grep -q "$marker" logs/serial-pre.log && rc=1
stop_qemu
record "a signed UKI rejected before enrollment" "$rc"

# b. Stage MokNew from a guest mokutil (SB off for this boot only).
set_sb false
rm -rf esp && mkdir -p esp/EFI/BOOT
cp -- stage.efi esp/EFI/BOOT/BOOTX64.EFI
start_qemu "$work/logs/serial-stage.log"
rc=0
python3 drive.py logs/serial-stage.log "$work/monitor.sock" \
    "wait:OX_MOK_STAGE_OK:$timeout_s" || rc=1
stop_qemu
set_sb true
record "b guest mokutil --import staged MokNew" "$rc"

# c+d. MokManager enrollment, then reboot into the signed UKI.
# Menu (shim 15.8, measured): Continue boot / Enroll MOK /
# Enroll key from disk / Enroll hash from disk; then View key 0 /
# Continue; then Enroll the key(s)? No / Yes; password; Reboot.
set_esp_shim signed.efi
start_qemu "$work/logs/serial-enroll.log"
rc=0
python3 drive.py logs/serial-enroll.log "$work/monitor.sock" \
    "wait:Press any key to perform MOK management:$timeout_s" \
    "key:ret" "sleep:2" "shot:$work/logs/shot-menu.ppm" \
    "key:down" "sleep:1" "key:ret" "sleep:2" \
    "shot:$work/logs/shot-enroll.ppm" \
    "key:down" "sleep:1" "key:ret" "sleep:2" \
    "shot:$work/logs/shot-confirm.ppm" \
    "key:down" "sleep:1" "key:ret" "sleep:2" \
    "shot:$work/logs/shot-password.ppm" \
    "type:$password" "sleep:1" "key:ret" "sleep:3" \
    "shot:$work/logs/shot-reboot.ppm" \
    "key:ret" "wait:$marker:$timeout_s" || rc=1
grep -Eq 'SecureBoot efivar bytes:([[:blank:]]+[0-9]+){4}[[:blank:]]+1[[:space:]]*$' \
    logs/serial-enroll.log || rc=1
grep -q "SecureBoot enabled" logs/serial-enroll.log || rc=1
grep -q "MokManager Rehearsal Throwaway" logs/serial-enroll.log || rc=1
stop_qemu
record "c+d MokManager enroll + signed UKI boots (SB on)" "$rc"

# e. Unsigned UKI after enrollment: still rejected.
set_esp_shim unsigned.efi
start_qemu "$work/logs/serial-unsigned.log"
rc=0
python3 drive.py logs/serial-unsigned.log "$work/monitor.sock" \
    "wait:Verification failed:$timeout_s" \
    "shot:$work/logs/shot-unsigned.ppm" || rc=1
grep -q "$marker" logs/serial-unsigned.log && rc=1
stop_qemu
record "e unsigned UKI rejected after enrollment" "$rc"

now_sha="$(sha256sum -- "$ovmf_vars_template" | awk '{print $1}')"
if [[ $now_sha = "$template_sha" ]]; then
    record "VARS template unchanged" 0
else
    record "VARS template unchanged" 1
fi

cat "$summary"
if [[ -n $log_dir ]]; then
    mkdir -p -- "$log_dir"
    cp -- logs/* "$log_dir"/
    note "logs copied to $log_dir"
fi
exit "$failed"
