#!/usr/bin/env bash
# secure-boot-signed-uki-test.sh -- disposable signed UKI boot test.
#
# Hard limits (see docs/secure-boot.md):
#   * The disposable test key is NOT an Oxidation production key (none
#     exists). Its certificate is enrolled only into a throwaway OVMF
#     VARS copy. The private key is removed even with --keep-artifacts.
#   * Results cover chain mechanics on this host and firmware only.
#     The shim path still requires MOK enrollment for a real Oxidation UKI.
#   * Dry-run writes nothing. Real work requires --run.
#
# Exit codes: 0 all checks passed (or dry-run), 1 test failure (including
# an unexpected boot timeout), 2 usage/guard refusal, 4 missing prerequisite.
# Harness exit 3 (timeout) is reported in the table; case e can accept it.
set -euo pipefail
export LC_ALL=C

prog="${0##*/}"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/.." && pwd -P)"
harness="$script_dir/secure-boot-qemu-test.sh"

run=0 keep_artifacts=0
kernel="" stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub busybox=""
ovmf_code="${OX_OVMF_CODE:-}" ovmf_vars_template="${OX_OVMF_VARS_TEMPLATE:-}"
shim="" grub="" log_dir=""
timeout_s=90 memory_mib=2048 cpus=2
marker=OXIDATION_SB_UKI_BOOT_OK

usage() {
    cat <<HELP
Usage: $prog [--run | --dry-run] [options]

Dry-run by default. Print the disposable signing and boot test plan,
check prerequisites, and write nothing. --run generates its own key
and enrolls its public certificate only in a temporary OVMF VARS copy.

  --kernel FILE              Default /boot/vmlinuz-\$(uname -r)
  --stub FILE                Default $stub
  --busybox FILE             Static BusyBox (default: busybox.static,
                             busybox.musl.static, or busybox from PATH)
  --ovmf-code FILE           Override harness discovery (env OX_OVMF_CODE)
  --ovmf-vars-template FILE  Override VARS discovery (env OX_OVMF_VARS_TEMPLATE)
  --shim FILE [--grub FILE]  Test shim rejection and, with GRUB, vendor boot
  --timeout SECONDS          Per case, 10..600 (default 90)
  --memory MIB               512..65536 (default 2048)
  --cpus N                   1..64 (default 2)
  --log-dir DIR              Copy serial logs and summary.txt only
  --keep-artifacts           Keep the private temp directory, with the key removed
  -h, --help                 This help

Tool overrides: OX_UKIFY, OX_SBVERIFY, OX_VIRT_FW_VARS, OX_OPENSSL.
OX_SBSIGN prepends its directory to PATH for ukify's sbsign lookup.
Operator key, certificate, enrollment, and MOK flags are refused.
HELP
}

die_guard() { printf '%s: REFUSED: %s\n' "$prog" "$*" >&2; exit 2; }
die_failure() { printf '%s: ERROR: %s\n' "$prog" "$*" >&2; exit 1; }
note() { printf '%s: %s\n' "$prog" "$*"; }

declare -A seen=()
while [ "$#" -gt 0 ]; do
    option="$1"
    case "$option" in
        -h|--help) usage; exit 0 ;;
        --key|--key=*|--cert|--cert=*|--keep-key|--keep-key=*|--enroll*|--mok*)
            die_guard "'$option' is unsupported; only the disposable key and certificate may be used"
            ;;
    esac
    [[ ! ${seen[$option]+set} ]] || die_guard "duplicate option: $option"
    seen[$option]=1
    case "$option" in
        --run) run=1; shift; continue ;;
        --dry-run) shift; continue ;;
        --keep-artifacts) keep_artifacts=1; shift; continue ;;
        --kernel) target=kernel ;;
        --stub) target=stub ;;
        --busybox) target=busybox ;;
        --ovmf-code) target=ovmf_code ;;
        --ovmf-vars-template) target=ovmf_vars_template ;;
        --shim) target=shim ;;
        --grub) target=grub ;;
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
[[ -z $grub || -n $shim ]] || die_guard "--grub requires --shim"

check_range() {
    local label="$1" value="$2" min="$3" max="$4"
    # Limit length before arithmetic to avoid overflow.
    if ! [[ $value =~ ^[0-9]{1,5}$ ]] || ! (( 10#$value >= min && 10#$value <= max )); then
        die_guard "$label must be an integer in $min..$max"
    fi
}
check_range --timeout "$timeout_s" 10 600
check_range --memory "$memory_mib" 512 65536
check_range --cpus "$cpus" 1 64
timeout_s=$((10#$timeout_s))
memory_mib=$((10#$memory_mib))
cpus=$((10#$cpus))

# Resolve symlinks before checking the worktree boundary.
tmp_base="$(realpath -m -- "${TMPDIR:-/tmp}")" || die_guard "cannot resolve TMPDIR"
case "$tmp_base" in
    "$repo_root"|"$repo_root"/*) die_guard "TMPDIR resolves inside the repo worktree: $tmp_base" ;;
esac

discover_file() {
    local candidate
    for candidate in "$@"; do
        if [[ -f $candidate && -r $candidate ]]; then
            printf '%s\n' "$candidate"
            return
        fi
    done
}
discover_command() {
    local candidate resolved
    for candidate in "$@"; do
        if resolved="$(type -P -- "$candidate")" && [[ -f $resolved && -x $resolved ]]; then
            printf '%s\n' "$resolved"
            return
        fi
    done
}

kernel="${kernel:-/boot/vmlinuz-$(uname -r)}"
busybox="${busybox:-$(discover_command busybox.static busybox.musl.static busybox)}"
ovmf_vars_template="${ovmf_vars_template:-$(discover_file \
    /usr/share/edk2/ovmf/OVMF_VARS.secboot.fd \
    /usr/share/edk2/x64/OVMF_VARS.4m.fd \
    /usr/share/OVMF/OVMF_VARS_4M.ms.fd)}"
# Check the same discovery candidates as the sibling harness. Leave
# actual CODE discovery to the harness when no override was supplied.
code_check="${ovmf_code:-$(discover_file \
    /usr/share/edk2/ovmf/OVMF_CODE.secboot.fd \
    /usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd \
    /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    /usr/share/OVMF/OVMF_CODE.secboot.fd \
    /usr/share/qemu-kvm/OVMF_CODE.secboot.fd \
    /usr/share/edk2/ovmf/OVMF_CODE.fd \
    /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/OVMF/OVMF_CODE.fd)}"

# Keep relative tool paths usable after entering the private directory.
export PATH
path_entries=()
IFS=: read -r -a path_entries <<< "${PATH}:"
for i in "${!path_entries[@]}"; do
    case "${path_entries[$i]}" in
        /*) ;;
        *) path_entries[i]="$PWD/${path_entries[$i]}" ;;
    esac
done
PATH="$(IFS=:; printf '%s' "${path_entries[*]}")"
if [[ -n ${OX_SBSIGN:-} ]]; then
    PATH="$(realpath -m -- "$(dirname -- "$OX_SBSIGN")"):$PATH"
fi

missing=()
ukify="" sbverify="" virt_fw_vars="" openssl="" qemu=""
resolve_tool() {
    local target="$1" label="$2" resolved
    shift 2
    resolved="$(discover_command "$@")"
    if [[ -z $resolved ]]; then
        missing+=("$label ($*)")
        return
    fi
    printf -v "$target" '%s' "$(realpath -ms -- "$resolved")"
}
if [[ -n ${OX_UKIFY:-} ]]; then
    resolve_tool ukify ukify "$OX_UKIFY"
else
    resolve_tool ukify ukify ukify systemd-ukify /usr/lib/systemd/ukify
fi
resolve_tool sbverify sbverify "${OX_SBVERIFY:-sbverify}"
resolve_tool virt_fw_vars virt-fw-vars "${OX_VIRT_FW_VARS:-virt-fw-vars}"
resolve_tool openssl openssl "${OX_OPENSSL:-openssl}"
resolve_tool qemu QEMU "${OX_QEMU_BIN:-qemu-system-x86_64}"
if [[ -n ${OX_SBSIGN:-} && ! -x $OX_SBSIGN ]]; then
    missing+=("sbsign override ($OX_SBSIGN)")
fi
for tool in sbsign bash awk cat chmod cp cpio date dd find grep gzip head mkdir mktemp od readelf readlink rm sed sha256sum sleep stat tail tr; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
[[ -x $harness ]] || missing+=("sibling harness ($harness)")
[[ -d $tmp_base && -w $tmp_base ]] || missing+=("writable TMPDIR ($tmp_base)")
[[ -r /proc/sys/kernel/random/uuid ]] || missing+=("/proc/sys/kernel/random/uuid")

check_input() {
    local label="$1" path="$2"
    note "$label: ${path:-<not found>}"
    [[ -n $path && -f $path && -r $path ]] || missing+=("$label (${path:-not found})")
}
check_input kernel "$kernel"
check_input stub "$stub"
check_input BusyBox "$busybox"
check_input "OVMF CODE" "$code_check"
check_input "OVMF VARS template" "$ovmf_vars_template"
if [[ -n $shim ]]; then check_input shim "$shim"; fi
if [[ -n $grub ]]; then check_input GRUB "$grub"; fi

if (( ${#missing[@]} )); then
    if (( run )); then
        for prerequisite in "${missing[@]}"; do
            printf '%s: MISSING: %s\n' "$prog" "$prerequisite" >&2
        done
        exit 4
    fi
    printf 'warning: missing prerequisite: %s\n' "${missing[@]}" >&2
fi

denied='Access Denied'
shim_failure='Verification failed'
case_a='a  Signed UKI / enrolled VARS / SB on'
case_b='b  Unsigned UKI / enrolled VARS / SB on'
case_c='c  Signed UKI / stock VARS / SB on'
case_d='d  Unsigned UKI / SB-off VARS / SB off'
case_e='e  Shim + GRUB / stock VARS'
case_f='f  Shim + disposable-signed UKI / stock VARS'
note "plan: build and verify UKIs with a disposable key and use only temporary VARS copies"
note "boot settings: ${timeout_s}s per case, ${memory_mib} MiB, $cpus CPUs"
printf '  %s\n' "$case_a" "$case_b" "$case_c" "$case_d"
if [[ -n $grub ]]; then printf '  %s\n' "$case_e"; fi
if [[ -n $shim ]]; then printf '  %s\n' "$case_f"; fi
if [[ -n $log_dir ]]; then note "serial logs and summary destination: $log_dir"; fi
if (( keep_artifacts )); then note "artifacts will be kept after the private key is removed"; fi
if (( ! run )); then
    note "dry-run only: nothing written, no key generated, QEMU not started"
    exit 0
fi

# Keep input paths meaningful after cd. Preserve firmware filenames for
# the sibling harness's secboot filename guard.
for input in kernel stub busybox ovmf_code code_check ovmf_vars_template shim grub log_dir; do
    if [[ -n ${!input} ]]; then
        printf -v "$input" '%s' "$(realpath -ms -- "${!input}")"
    fi
done

# Check that BusyBox can run without an ELF interpreter before building.
busybox_headers="$(readelf -l -- "$busybox" 2>/dev/null)" || busybox_headers=""
if [[ -z $busybox_headers || $busybox_headers == *INTERP* || ! -x $busybox ]]; then
    printf '%s: MISSING: executable static BusyBox (%s)\n' "$prog" "$busybox" >&2
    exit 4
fi

log_names=(a.log b.log c.log d.log summary.txt)
if [[ -n $grub ]]; then log_names+=(e.log); fi
if [[ -n $shim ]]; then log_names+=(f.log); fi
if [[ -n $log_dir ]]; then
    for name in "${log_names[@]}"; do
        if [[ -e $log_dir/$name || -L $log_dir/$name ]]; then
            die_guard "log destination already exists: $log_dir/$name"
        fi
    done
fi

# ---- --run from here ----
umask 077
work=""
# shellcheck disable=SC2317,SC2329 # Invoked by the EXIT trap.
cleanup() {
    local status=$? key key_cleanup_failed=0
    [[ -n $work ]] || return "$status"
    for key in "$work"/*.key; do
        [[ -f $key ]] || continue
        if ! { command -v shred >/dev/null 2>&1 && shred -u -- "$key"; }; then
            rm -f -- "$key" || key_cleanup_failed=1
        fi
    done
    if (( keep_artifacts )); then
        if (( key_cleanup_failed )); then
            printf '%s: ERROR: private key cleanup failed in %s\n' "$prog" "$work" >&2
            status=1
        else
            note "artifacts kept at $work (private key removed)"
        fi
    else
        cd -- "$tmp_base" || status=1
        rm -rf -- "$work" || status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
trap 'die_failure "setup or artifact handling failed at line $LINENO"' ERR

work="$(mktemp -d -- "$tmp_base/oxidation-signed-uki.XXXXXX")"
chmod 0700 "$work"
export TMPDIR="$work"
cd -- "$work"

mkdir -p initrd/{bin,dev,proc,sys}
cp -- "$busybox" initrd/bin/busybox
chmod 0700 initrd/bin/busybox
cat > initrd/init <<'INIT'
#!/bin/busybox sh
export PATH=/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t efivarfs efivarfs /sys/firmware/efi/efivars
# The harness can stop QEMU as soon as it sees the marker.
printf 'SecureBoot efivar bytes: %s\n' "$(od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-*)"
echo OXIDATION_SB_UKI_BOOT_OK
poweroff -f
INIT
chmod +x initrd/init
( cd initrd && find . -print0 | cpio --null -o -H newc --quiet | gzip -9 ) > initrd.img ||
    die_failure "could not build initrd"
printf '%s\n' 'console=ttyS0,115200 earlyprintk=serial loglevel=7' > cmdline.txt
printf '%s\n' 'ID=oxidation-sb-test' 'NAME="Oxidation Secure Boot Test"' > os-release

"$openssl" req -newkey rsa:2048 -nodes -keyout test.key -new -x509 -sha256 -days 2 \
    -subj "/CN=Oxidation Disposable Secure Boot Test - DO NOT TRUST/" -out test.crt ||
    die_failure "disposable certificate generation failed"
"$openssl" x509 -in test.crt -outform DER -out test.der || die_failure "DER conversion failed"

uki_args=(--config=/dev/null build "--linux=$kernel" --initrd=initrd.img --cmdline=@cmdline.txt
    --os-release=@os-release "--stub=$stub")
"$ukify" "${uki_args[@]}" --output=uki-unsigned.efi || die_failure "unsigned UKI build failed"
"$ukify" "${uki_args[@]}" --secureboot-private-key=test.key --secureboot-certificate=test.crt \
    --output=uki-signed.efi || die_failure "signed UKI build failed"
"$sbverify" --cert test.crt uki-signed.efi || die_failure "signed UKI verification failed"

# Flip one byte in the PE DOS header. Offset 2 is outside the MZ magic
# and PE header pointer, and covered by the Authenticode hash.
cp uki-signed.efi uki-tampered.efi
original_byte="$(od -An -tu1 -j 2 -N 1 uki-tampered.efi)"
printf '%b' "\\$(printf '%03o' "$((original_byte ^ 1))")" |
    dd of=uki-tampered.efi bs=1 seek=2 conv=notrunc status=none ||
    die_failure "could not tamper with the signed UKI"
for artifact in uki-unsigned.efi uki-tampered.efi; do
    if "$sbverify" --cert test.crt "$artifact"; then
        die_failure "$artifact unexpectedly passed signature verification"
    fi
done

cp -- "$ovmf_vars_template" vars-enrolled.fd
read -r db_guid < /proc/sys/kernel/random/uuid
# Explicitly enable Secure Boot on the positive control; do not inherit
# whatever SecureBootEnable the template happens to carry.
"$virt_fw_vars" -i vars-enrolled.fd --set-true SecureBootEnable --enroll-cert test.der \
    --microsoft-kek none --microsoft-db none --no-microsoft \
    -d db --add-db "$db_guid" test.der -o vars-out.fd ||
    die_failure "disposable certificate enrollment failed"
enrolled_vars="$work/vars-out.fd"
mkdir sb-off
cp -- "$ovmf_vars_template" sb-off/vars-sboff.fd
( cd sb-off && "$virt_fw_vars" -i vars-sboff.fd --set-false SecureBootEnable -o vars-out.fd ) ||
    die_failure "could not disable Secure Boot in the negative-control copy"
off_vars="$work/sb-off/vars-out.fd"

{
    "$openssl" x509 -in test.crt -noout -sha256 -fingerprint
    printf '\nArtifact SHA-256 sums\n'
    sha256sum -- initrd.img uki-{unsigned,signed,tampered}.efi vars-out.fd sb-off/vars-out.fd
    sha256sum -- "$kernel" "$stub" "$busybox" "$code_check" "$ovmf_vars_template"
    if [[ -n $shim ]]; then sha256sum -- "$shim"; fi
    if [[ -n $grub ]]; then sha256sum -- "$grub"; fi
    printf '\n%-48s %-7s %s\n' 'Case' 'Result' 'Harness exit'
} > summary.txt

boot_args=(--qemu-bin "$qemu" --memory "$memory_mib" --cpus "$cpus" --timeout "$timeout_s" --run)
if [[ -n $ovmf_code ]]; then boot_args+=(--ovmf-code "$ovmf_code"); fi
failed=0
boot() {
    local id="$1" vars="$2" state="$3" success="$4" failure="$5"
    shift 5
    serial_log="$work/$id.log"
    boot_rc=0
    "$harness" "${boot_args[@]}" --ovmf-vars-template "$vars" \
        --secure-boot "$state" --vars-out "$work/$id/vars.fd" --workdir "$work/$id" \
        --log "$serial_log" --success-regex "$success" --failure-regex "$failure" \
        "$@" || boot_rc=$?
}
# shellcheck disable=SC2317,SC2329 # Invoked indirectly via record().
log_has() {
    [[ -f $serial_log ]] && grep -Eiq -- "$1" "$serial_log"
}
# shellcheck disable=SC2317,SC2329 # Invoked indirectly via record().
guest_state() {
    local value="$1"
    [[ $boot_rc == 0 ]] && log_has "$marker" &&
        log_has "SecureBoot efivar bytes:([[:blank:]]+[0-9]{1,3}){4}[[:blank:]]+${value}[[:space:]]*$"
}
record() {
    local label="$1" result=FAIL
    shift
    if "$@"; then result=PASS; else failed=1; fi
    printf '%-48s %-7s %s\n' "$label" "$result" "$boot_rc" >> summary.txt
}
# shellcheck disable=SC2317,SC2329 # Invoked indirectly via record().
rejected() {
    [[ $boot_rc == 1 ]] && log_has "$1" && ! log_has "$marker"
}
# shellcheck disable=SC2317,SC2329 # Invoked indirectly via record().
shim_started() {
    [[ $boot_rc == 0 || $boot_rc == 3 ]] &&
        log_has 'GRUB version|BdsDxe:.*starting' && ! log_has "$shim_failure"
}

boot a "$enrolled_vars" on "$marker" "$denied" --uki "$work/uki-signed.efi"
record "$case_a" guest_state 1
boot b "$enrolled_vars" on "$marker" "$denied" --uki "$work/uki-unsigned.efi"
record "$case_b" rejected "$denied"
boot c "$ovmf_vars_template" on "$marker" "$denied" --uki "$work/uki-signed.efi"
record "$case_c" rejected "$denied"
boot d "$off_vars" off "$marker" "$denied" --uki "$work/uki-unsigned.efi"
record "$case_d" guest_state 0
if [[ -n $grub ]]; then
    boot e "$ovmf_vars_template" on 'GRUB version' "$shim_failure" --shim "$shim" --grub "$grub"
    record "$case_e" shim_started
fi
if [[ -n $shim ]]; then
    boot f "$ovmf_vars_template" on "$marker" "$shim_failure" --shim "$shim" --grub "$work/uki-signed.efi"
    record "$case_f" rejected "$shim_failure"
fi

printf '\nResults cover chain mechanics on this host and firmware only.\n' >> summary.txt
cat summary.txt
if [[ -n $log_dir ]]; then
    mkdir -p -- "$log_dir" || die_failure "could not create log directory"
    for name in "${log_names[@]}"; do
        [[ -f $name ]] || continue
        ( set -o noclobber; cat -- "$name" > "$log_dir/$name" ) ||
            die_failure "could not copy $name to $log_dir"
    done
fi
exit "$failed"
