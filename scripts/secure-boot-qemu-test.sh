#!/usr/bin/env bash
# secure-boot-qemu-test.sh -- QEMU/OVMF Secure Boot boot test (guarded).
#
# Boots a disk image, an ESP directory, a UKI, or a shim (+ optional GRUB)
# under OVMF with Secure Boot firmware settings, watches the serial log
# for a success/failure marker, and stops at a timeout. Dry-run by
# default: it prints the exact QEMU command and writes nothing.
#
# Hard limits, by design (see docs/secure-boot.md):
#   * No signing, no key handling, no MOK enrollment, no ESP writes.
#     Private-key-looking inputs and signing flags are refused.
#   * The OVMF VARS template is never mutated. Each run copies it to a
#     per-run file and verifies the template checksum afterwards.
#   * A success marker proves the guest reached that marker under this
#     firmware. It does NOT prove Secure Boot was enforced in-guest;
#     confirm with mokutil --sb-state inside the guest.
#   * No Oxidation Secure Boot key exists yet. A UKI/shim that boots
#     here boots because the VARS copy trusts its signer (stock db/MOK),
#     not because Oxidation signed it.
#
# Exit codes: 0 success marker (or dry-run OK), 1 failure marker or
# QEMU exited early, 2 usage/guard refusal, 3 timeout, 4 missing
# prerequisite in --run mode.
set -euo pipefail

prog="$(basename "$0")"

mode=""                 # disk | esp | uki | shim
disk="" esp_dir="" uki="" shim="" grub=""
disk_format=""
disk_writable=0
sb_note=""              # why a success would NOT prove Secure Boot enforcement
declare -A seen=()
run=0
secure_boot=1
allow_non_secboot_code=0
keep_vars=1
force_vars_overwrite=0
ovmf_code="${OX_OVMF_CODE:-}"
ovmf_vars_template="${OX_OVMF_VARS_TEMPLATE:-}"
vars_out=""
workdir="output/secure-boot-qemu"
serial_log="${OX_SB_LOG:-}"
timeout_s="${OX_SB_TIMEOUT:-180}"
memory_mib="${OX_SB_MEMORY:-4096}"
cpus="${OX_SB_CPUS:-2}"
qemu_bin="${OX_QEMU_BIN:-qemu-system-x86_64}"
success_regex="${OX_SB_SUCCESS_REGEX:-login:|multi-user\.target|Reached target.*Multi-User}"
failure_regex="${OX_SB_FAILURE_REGEX:-Secure Boot.*(fail|denied|violation)|Access Denied|Security Violation|BdsDxe: failed|no bootable device|Boot failed}"

usage() {
    cat <<EOF
Usage: $prog (--disk IMG | --esp-dir DIR | --uki FILE.efi |
              --shim FILE.efi [--grub FILE.efi]) [options]

Dry-run by default: prints the plan and the exact QEMU command, writes
nothing. Pass --run to actually boot. Nothing is ever signed and no key
material is accepted.

Inputs (exactly one):
  --disk IMG            Disk image (qcow2 by extension, else raw;
                        override with --disk-format qcow2|raw). Attached
                        with snapshot=on: guest writes are discarded and
                        IMG is not modified unless --disk-writable.
  --esp-dir DIR         ESP directory, exposed read-only via vvfat.
                        Needs EFI/BOOT/BOOTX64.EFI (fallback) or a
                        shimx64.efi; fallback name is what firmware
                        auto-boots without an NVRAM entry.
  --disk-writable       With --disk only: attach IMG writable (guest
                        writes persist in IMG). Opt-in; prints a loud
                        warning. Use on a copy, never an image you need.
  --uki FILE.efi        Unified Kernel Image; copied (renamed only,
                        signature unchanged) to EFI/BOOT/BOOTX64.EFI
                        in a temporary ESP.
  --shim FILE.efi       shim binary, same temporary-ESP treatment.
  --grub FILE.efi       With --shim: placed beside shim as
                        grubx64.efi, where shim looks for it.

Firmware:
  --ovmf-code PATH      OVMF CODE pflash (env OX_OVMF_CODE). With
                        Secure Boot on, the name must contain
                        "secboot" unless --allow-non-secboot-code.
  --ovmf-vars-template PATH
                        OVMF VARS template (env OX_OVMF_VARS_TEMPLATE).
                        Copied per run; never written to.
  --vars-out PATH       Per-run VARS copy destination
                        (default: <workdir>/OVMF_VARS.run.fd).
                        Refuses to overwrite an existing file unless
                        --force-vars-overwrite; refuses outright to
                        equal the template path.
  --secure-boot on|off  Default on: q35 + SMM + secure pflash, which
                        secboot OVMF requires. "off" is a negative
                        control only; it proves nothing about
                        Secure Boot.
  --allow-non-secboot-code
                        Run even if the CODE filename lacks "secboot"
                        (downgrades any Secure Boot claim).

Run control:
  --run                 Actually boot (default is dry-run).
  --dry-run             Explicit dry-run.
  --timeout SECONDS     2..3600, default 180 (env OX_SB_TIMEOUT).
  --log PATH            Serial log (env OX_SB_LOG;
                        default <workdir>/serial.log).
  --workdir DIR         Default output/secure-boot-qemu.
  --memory MIB          Default 4096 (env OX_SB_MEMORY).
  --cpus N              Default 2 (env OX_SB_CPUS).
  --qemu-bin PATH       Default qemu-system-x86_64 (env OX_QEMU_BIN).
  --success-regex RE    Serial-log success marker (case-insensitive
                        grep -E; env OX_SB_SUCCESS_REGEX).
  --failure-regex RE    Serial-log failure marker (env
                        OX_SB_FAILURE_REGEX).
  -h, --help            This help.

Every option may be given at most once; --run and --dry-run conflict.

Refused always: --sign/--key/--cert/--mok* flags and any input ending
.key/.pem/.p12/.pfx/.der. Enrollment and signing are separate,
deliberate steps (docs/secure-boot.md), never this script.
EOF
}

die_guard() { printf '%s: REFUSED: %s\n' "$prog" "$*" >&2; exit 2; }
die_missing() { printf '%s: MISSING: %s\n' "$prog" "$*" >&2; exit 4; }
warn() { printf '%s: warning: %s\n' "$prog" "$*" >&2; }
note() { printf '%s: %s\n' "$prog" "$*"; }

refuse_key_like() {
    # $1 = label, $2 = path
    case "$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')" in
        *.key|*.pem|*.p12|*.pfx|*.der)
            die_guard "$1 '$2' looks like key/certificate material. This script never signs, enrolls, or reads keys (docs/secure-boot.md)."
            ;;
    esac
}

set_mode() {
    if [ -n "$mode" ]; then
        die_guard "exactly one input mode allowed (already have --$mode, got --$1)"
    fi
    mode="$1"
}

once() { [ -z "${seen[$1]:-}" ] || die_guard "duplicate option: $1"; seen[$1]=1; }

while [ $# -gt 0 ]; do
    case "$1" in --*) once "$1" ;; esac
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --run) run=1; shift ;;
        --dry-run) run=0; shift ;;
        --disk) [ $# -ge 2 ] || die_guard "--disk needs a path"; set_mode disk; disk="$2"; shift 2 ;;
        --esp-dir) [ $# -ge 2 ] || die_guard "--esp-dir needs a path"; set_mode esp; esp_dir="$2"; shift 2 ;;
        --uki) [ $# -ge 2 ] || die_guard "--uki needs a path"; set_mode uki; uki="$2"; shift 2 ;;
        --shim) [ $# -ge 2 ] || die_guard "--shim needs a path"; set_mode shim; shim="$2"; shift 2 ;;
        --grub) [ $# -ge 2 ] || die_guard "--grub needs a path"; grub="$2"; shift 2 ;;
        --disk-format) [ $# -ge 2 ] || die_guard "--disk-format needs qcow2|raw"; disk_format="$2"; shift 2 ;;
        --ovmf-code) [ $# -ge 2 ] || die_guard "--ovmf-code needs a path"; ovmf_code="$2"; shift 2 ;;
        --ovmf-vars-template) [ $# -ge 2 ] || die_guard "--ovmf-vars-template needs a path"; ovmf_vars_template="$2"; shift 2 ;;
        --vars-out) [ $# -ge 2 ] || die_guard "--vars-out needs a path"; vars_out="$2"; shift 2 ;;
        --workdir) [ $# -ge 2 ] || die_guard "--workdir needs a path"; workdir="$2"; shift 2 ;;
        --log) [ $# -ge 2 ] || die_guard "--log needs a path"; serial_log="$2"; shift 2 ;;
        --timeout) [ $# -ge 2 ] || die_guard "--timeout needs seconds"; timeout_s="$2"; shift 2 ;;
        --memory) [ $# -ge 2 ] || die_guard "--memory needs MiB"; memory_mib="$2"; shift 2 ;;
        --cpus) [ $# -ge 2 ] || die_guard "--cpus needs a count"; cpus="$2"; shift 2 ;;
        --qemu-bin) [ $# -ge 2 ] || die_guard "--qemu-bin needs a path"; qemu_bin="$2"; shift 2 ;;
        --success-regex) [ $# -ge 2 ] || die_guard "--success-regex needs a regex"; success_regex="$2"; shift 2 ;;
        --failure-regex) [ $# -ge 2 ] || die_guard "--failure-regex needs a regex"; failure_regex="$2"; shift 2 ;;
        --secure-boot)
            [ $# -ge 2 ] || die_guard "--secure-boot needs on|off"
            case "$2" in
                on) secure_boot=1 ;;
                off) secure_boot=0 ;;
                *) die_guard "--secure-boot must be on or off, got '$2'" ;;
            esac
            shift 2 ;;
        --allow-non-secboot-code) allow_non_secboot_code=1; shift ;;
        --disk-writable) disk_writable=1; shift ;;
        --force-vars-overwrite) force_vars_overwrite=1; shift ;;
        --sign|--sign=*|--key|--key=*|--cert|--cert=*|--mok|--mok=*|--mokutil*|--enroll*)
            die_guard "'$1' is not supported: this script never signs or enrolls keys. See docs/secure-boot.md."
            ;;
        *) die_guard "unknown argument '$1' (see --help)" ;;
    esac
done

[ -z "${seen[--run]:-}" ] || [ -z "${seen[--dry-run]:-}" ] || die_guard "--run and --dry-run conflict"
[ "$disk_writable" -eq 0 ] || [ "$mode" = disk ] || die_guard "--disk-writable is only valid with --disk"
[ -n "$mode" ] || die_guard "no input given: pass one of --disk, --esp-dir, --uki, --shim (see --help)"
if [ -n "$grub" ] && [ "$mode" != "shim" ]; then
    die_guard "--grub is only valid together with --shim"
fi

# Numeric guards (apply in dry-run too: a bad plan is a bad plan).
case "$timeout_s" in ''|*[!0-9]*) die_guard "--timeout must be an integer, got '$timeout_s'" ;; esac
timeout_s=$((10#$timeout_s))
if [ "$timeout_s" -lt 2 ] || [ "$timeout_s" -gt 3600 ]; then
    die_guard "--timeout must be 2..3600 seconds, got $timeout_s"
fi
case "$memory_mib" in ''|*[!0-9]*) die_guard "--memory must be an integer MiB, got '$memory_mib'" ;; esac
memory_mib=$((10#$memory_mib))
[ "$memory_mib" -ge 512 ] || die_guard "--memory must be at least 512 MiB, got $memory_mib"
case "$cpus" in ''|*[!0-9]*) die_guard "--cpus must be an integer, got '$cpus'" ;; esac
cpus=$((10#$cpus))
if [ "$cpus" -lt 1 ] || [ "$cpus" -gt 64 ]; then
    die_guard "--cpus must be 1..64, got $cpus"
fi
case "$disk_format" in ''|qcow2|raw) ;; *) die_guard "--disk-format must be qcow2 or raw, got '$disk_format'" ;; esac

# Marker regexes must compile (and be non-empty) up front: an invalid
# regex makes grep exit 2, which the watch loop would read as "no
# match" and burn the whole timeout instead of refusing the bad plan.
for _re_label in success failure; do
    if [ "$_re_label" = success ]; then _re="$success_regex"; else _re="$failure_regex"; fi
    [ -n "$_re" ] || die_guard "--$_re_label-regex must not be empty"
    _re_rc=0
    grep -Eiq -- "$_re" </dev/null || _re_rc=$?
    [ "$_re_rc" -le 1 ] || die_guard "--$_re_label-regex is not a valid grep -E regex: $_re"
done

# Key-material refusal for every path we were handed.
for pair in "disk:$disk" "esp-dir:$esp_dir" "uki:$uki" "shim:$shim" "grub:$grub" \
            "ovmf-code:$ovmf_code" "ovmf-vars-template:$ovmf_vars_template" "vars-out:$vars_out"; do
    label="${pair%%:*}"; path="${pair#*:}"
    [ -n "$path" ] && refuse_key_like "$label" "$path"
done

# OVMF auto-discovery (only fills blanks; explicit paths always win).
discover() {
    # $@ = candidate paths; prints first existing, or nothing.
    local candidate
    for candidate in "$@"; do
        if [ -f "$candidate" ]; then printf '%s\n' "$candidate"; return 0; fi
    done
    return 0
}
if [ -z "$ovmf_code" ]; then
    ovmf_code="$(discover \
        /usr/share/edk2/ovmf/OVMF_CODE.secboot.fd \
        /usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd \
        /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
        /usr/share/OVMF/OVMF_CODE.secboot.fd \
        /usr/share/qemu-kvm/OVMF_CODE.secboot.fd \
        /usr/share/edk2/ovmf/OVMF_CODE.fd \
        /usr/share/OVMF/OVMF_CODE_4M.fd \
        /usr/share/OVMF/OVMF_CODE.fd)"
fi
if [ -z "$ovmf_vars_template" ]; then
    ovmf_vars_template="$(discover \
        /usr/share/edk2/ovmf/OVMF_VARS.secboot.fd \
        /usr/share/edk2/x64/OVMF_VARS.4m.fd \
        /usr/share/OVMF/OVMF_VARS_4M.ms.fd \
        /usr/share/OVMF/OVMF_VARS_4M.fd \
        /usr/share/OVMF/OVMF_VARS.fd \
        /usr/share/edk2/ovmf/OVMF_VARS.fd)"
fi

[ -n "$vars_out" ] || vars_out="$workdir/OVMF_VARS.run.fd"
[ -n "$serial_log" ] || serial_log="$workdir/serial.log"
# The log destinations are written/truncated, so they get the same
# key-material refusal as inputs (a --log x.pem must not truncate it).
refuse_key_like "log" "$serial_log"
refuse_key_like "workdir" "$workdir/qemu-stderr.log"

# The one unforgivable mistake: writing firmware variables back into the
# shared template (or into the CODE image). Compare canonical paths.
canon() {
    # Print an absolute, symlink-resolved path even if it does not exist.
    # The final component matters: cp and ": > file" follow a symlink at
    # the destination, so a vars-out/log symlink to the template or an
    # input must compare equal to its target, not to its link name.
    local p="$1" dir base resolved
    case "$p" in /*) ;; *) p="$PWD/$p" ;; esac
    if resolved="$(readlink -f "$p" 2>/dev/null)" && [ -n "$resolved" ]; then
        printf '%s\n' "$resolved"; return 0
    fi
    dir="$(dirname "$p")"; base="$(basename "$p")"
    if [ -d "$dir" ]; then
        printf '%s/%s\n' "$(cd "$dir" && pwd -P)" "$base"
    else
        printf '%s\n' "$p"
    fi
}
if [ -n "$ovmf_vars_template" ] && [ "$(canon "$vars_out")" = "$(canon "$ovmf_vars_template")" ]; then
    die_guard "--vars-out equals the OVMF VARS template ('$ovmf_vars_template'). The template is never mutated; pick a per-run copy path."
fi
if [ -n "$ovmf_code" ] && [ "$(canon "$vars_out")" = "$(canon "$ovmf_code")" ]; then
    die_guard "--vars-out equals the OVMF CODE image ('$ovmf_code'). Refusing."
fi
# Every file this script writes (per-run VARS copy, serial log, QEMU
# stderr log) must not alias a protected input: cp would overwrite the
# shim/disk/template, and truncating the serial log would destroy the
# input it points at. Outputs must not alias each other either.
stderr_log="$workdir/qemu-stderr.log"
_out_labels=(--vars-out --log qemu-stderr-log)
_out_paths=("$vars_out" "$serial_log" "$stderr_log")
_in_labels=(disk uki shim grub ovmf-code ovmf-vars-template)
_in_paths=("$disk" "$uki" "$shim" "$grub" "$ovmf_code" "$ovmf_vars_template")
for _oi in "${!_out_paths[@]}"; do
    _out_canon="$(canon "${_out_paths[$_oi]}")"
    for _ii in "${!_in_paths[@]}"; do
        [ -n "${_in_paths[$_ii]}" ] || continue
        if [ "$_out_canon" = "$(canon "${_in_paths[$_ii]}")" ] || \
           { [ -e "${_out_paths[$_oi]}" ] && [ -e "${_in_paths[$_ii]}" ] && \
             [ "${_out_paths[$_oi]}" -ef "${_in_paths[$_ii]}" ]; }; then
            die_guard "${_out_labels[$_oi]} '${_out_paths[$_oi]}' aliases the ${_in_labels[$_ii]} input '${_in_paths[$_ii]}'. Refusing to overwrite/truncate an input."
        fi
    done
    for _oj in "${!_out_paths[@]}"; do
        [ "$_oj" -gt "$_oi" ] || continue
        if [ "$_out_canon" = "$(canon "${_out_paths[$_oj]}")" ] || \
           { [ -e "${_out_paths[$_oi]}" ] && [ -e "${_out_paths[$_oj]}" ] && \
             [ "${_out_paths[$_oi]}" -ef "${_out_paths[$_oj]}" ]; }; then
            die_guard "${_out_labels[$_oi]} and ${_out_labels[$_oj]} point at the same file '${_out_paths[$_oi]}'. Refusing."
        fi
    done
    # Writing inside the source ESP would mutate the (supposedly
    # read-only) input tree even though vvfat itself is read-only.
    if [ -n "$esp_dir" ]; then
        case "$_out_canon" in
            "$(canon "$esp_dir")"/*)
                die_guard "${_out_labels[$_oi]} '${_out_paths[$_oi]}' is inside the ESP source directory '$esp_dir'. Refusing to write into the input ESP." ;;
        esac
        if [ -e "${_out_paths[$_oi]}" ] && [ -d "$esp_dir" ]; then
            while IFS= read -r -d '' _esp_file; do
                if [ "${_out_paths[$_oi]}" -ef "$_esp_file" ]; then
                    die_guard "${_out_labels[$_oi]} '${_out_paths[$_oi]}' aliases ESP file '$_esp_file'. Refusing to overwrite/truncate an input."
                fi
            done < <(find "$esp_dir" -type f -print0 2>/dev/null)
        fi
    fi
done

case "$(printf '%s' "$ovmf_code" | tr '[:upper:]' '[:lower:]')" in
    *.qcow2) die_guard "OVMF CODE '$ovmf_code' is qcow2; this script wires raw pflash only. Use the .fd build." ;;
esac
case "$(printf '%s' "$ovmf_vars_template" | tr '[:upper:]' '[:lower:]')" in
    *.qcow2) die_guard "OVMF VARS template '$ovmf_vars_template' is qcow2; this script copies raw pflash only. Use the .fd build." ;;
esac

# Input existence / shape. Dry-run warns and still prints the plan (CI
# exercises it with placeholder paths); --run fails closed.
missing=0
check_file() { # label path
    if [ ! -f "$2" ]; then
        if [ "$run" -eq 1 ]; then die_missing "$1 not found: $2"; fi
        warn "$1 not found (dry-run continues): $2"; missing=1
    fi
}
check_pe() { # label path -- MZ header is the cheapest PE sanity check
    local magic
    [ -f "$2" ] || return 0
    magic="$(head -c 2 "$2" 2>/dev/null || true)"
    if [ "$magic" != "MZ" ]; then
        if [ "$run" -eq 1 ]; then die_guard "$1 '$2' does not start with MZ; not a PE/EFI binary."; fi
        warn "$1 '$2' does not start with MZ; not a PE/EFI binary."
    fi
}

esp_boot_entry=""
case "$mode" in
    disk)
        check_file "disk image" "$disk"
        if [ -z "$disk_format" ]; then
            case "$(printf '%s' "$disk" | tr '[:upper:]' '[:lower:]')" in
                *.qcow2) disk_format="qcow2" ;;
                *) disk_format="raw" ;;
            esac
        fi
        ;;
    esp)
        if [ ! -d "$esp_dir" ]; then
            if [ "$run" -eq 1 ]; then die_missing "ESP directory not found: $esp_dir"; fi
            warn "ESP directory not found (dry-run continues): $esp_dir"; missing=1
        else
            # Firmware auto-boots the fallback path without an NVRAM
            # entry; a vendor-dir shim alone may sit unbooted.
            found_fallback="$(find "$esp_dir" -ipath '*/EFI/BOOT/BOOTX64.EFI' -print -quit 2>/dev/null || true)"
            found_shim="$(find "$esp_dir" -iname 'shimx64.efi' -print -quit 2>/dev/null || true)"
            if [ -n "$found_fallback" ]; then
                esp_boot_entry="$found_fallback"
            elif [ -n "$found_shim" ]; then
                esp_boot_entry="$found_shim"
                warn "ESP has shimx64.efi but no EFI/BOOT/BOOTX64.EFI fallback; firmware may not auto-boot it without an NVRAM entry."
            else
                if [ "$run" -eq 1 ]; then
                    die_guard "ESP directory '$esp_dir' contains neither EFI/BOOT/BOOTX64.EFI nor shimx64.efi; nothing for firmware to boot."
                fi
                warn "ESP directory '$esp_dir' contains neither EFI/BOOT/BOOTX64.EFI nor shimx64.efi."
            fi
        fi
        ;;
    uki)
        check_file "UKI" "$uki"; check_pe "UKI" "$uki"
        ;;
    shim)
        check_file "shim" "$shim"; check_pe "shim" "$shim"
        if [ -n "$grub" ]; then check_file "grub" "$grub"; check_pe "grub" "$grub"; fi
        ;;
esac

if [ -z "$ovmf_code" ]; then
    if [ "$run" -eq 1 ]; then die_missing "no OVMF CODE found; pass --ovmf-code (install edk2-ovmf / ovmf package)"; fi
    warn "no OVMF CODE found (dry-run continues); pass --ovmf-code"
    ovmf_code="<OVMF_CODE.secboot.fd>"
    missing=1
else
    check_file "OVMF CODE" "$ovmf_code"
fi
if [ -z "$ovmf_vars_template" ]; then
    if [ "$run" -eq 1 ]; then die_missing "no OVMF VARS template found; pass --ovmf-vars-template"; fi
    warn "no OVMF VARS template found (dry-run continues); pass --ovmf-vars-template"
    ovmf_vars_template="<OVMF_VARS.fd>"
    missing=1
else
    check_file "OVMF VARS template" "$ovmf_vars_template"
fi

# Secure Boot firmware-name guard: a non-secboot CODE build cannot
# enforce Secure Boot no matter what the VARS contain.
if [ "$secure_boot" -eq 1 ]; then
    case "$(printf '%s' "$ovmf_code" | tr '[:upper:]' '[:lower:]')" in
        *secboot*) ;;
        *)
            if [ "$run" -eq 1 ] && [ "$allow_non_secboot_code" -eq 0 ]; then
                die_guard "OVMF CODE '$ovmf_code' does not look like a secboot build (no 'secboot' in the name). It cannot enforce Secure Boot. Pass a secboot CODE image, or --allow-non-secboot-code to downgrade the claim."
            fi
            sb_note="OVMF CODE '$ovmf_code' is not a secboot build"
            warn "$sb_note; Secure Boot enforcement is NOT proven by this run."
            ;;
    esac
else
    sb_note="--secure-boot off (negative control)"
    warn "$sb_note; this run proves nothing about Secure Boot."
fi

if [ "$run" -eq 1 ]; then
    command -v "$qemu_bin" >/dev/null 2>&1 || die_missing "QEMU binary not found: $qemu_bin"
    if [ -e "$vars_out" ] && [ "$force_vars_overwrite" -eq 0 ]; then
        die_guard "VARS copy destination already exists: $vars_out (refusing to clobber; delete it or pass --force-vars-overwrite)"
    fi
    # The template-unchanged check is fail-closed: no checksum tool, no run.
    command -v sha256sum >/dev/null 2>&1 \
        || die_missing "sha256sum not found; cannot verify the OVMF VARS template stays unchanged"
    # Note: CODE and VARS pflash sizes legitimately differ on Fedora
    # (e.g. ~1.9 MiB code, 128 KiB vars); do not demand equality.
    vars_bytes="$(stat -c %s "$ovmf_vars_template" 2>/dev/null || stat -f %z "$ovmf_vars_template")"
    [ "$vars_bytes" -ge 65536 ] || die_guard "OVMF VARS template '$ovmf_vars_template' is only $vars_bytes bytes; that is not a firmware variable store."
fi

# Build the QEMU argv. ESP for uki/shim modes is materialized in --run;
# in dry-run we name the path it would use.
tmp_esp=""
qemu_pid=""
# Invoked via the EXIT trap below, not called directly.
# shellcheck disable=SC2317,SC2329
cleanup() {
    if [ -n "$qemu_pid" ] && kill -0 "$qemu_pid" 2>/dev/null; then
        kill -TERM "$qemu_pid" 2>/dev/null || true
        for _ in 1 2 3 4 5; do kill -0 "$qemu_pid" 2>/dev/null || break; sleep 1; done
        kill -KILL "$qemu_pid" 2>/dev/null || true
        wait "$qemu_pid" 2>/dev/null || true
qemu_pid=""
    fi
    if [ -n "$tmp_esp" ] && [ -d "$tmp_esp" ]; then rm -rf "$tmp_esp"; fi
}
trap cleanup EXIT

esp_for_qemu=""
case "$mode" in
    esp) esp_for_qemu="$esp_dir" ;;
    uki|shim) esp_for_qemu="<tmp-esp>/ (EFI/BOOT/BOOTX64.EFI)" ;;
esac

qemu_args=(
    "$qemu_bin"
    -machine "q35,smm=on"
    -m "$memory_mib"
    -smp "$cpus"
    -drive "if=pflash,format=raw,readonly=on,file=$ovmf_code"
    -drive "if=pflash,format=raw,file=$vars_out"
    -display none
    -monitor none
    -serial "file:$serial_log"
    -nic none
    -no-reboot
    -boot "menu=off"
)
if [ "$secure_boot" -eq 1 ]; then
    # Required for secboot OVMF: variable store lives in SMM and the
    # pflash device must be marked secure, or firmware cannot protect
    # PK/KEK/db and Secure Boot silently does not enforce.
    qemu_args+=(-global "driver=cfi.pflash01,property=secure,value=on")
fi
if [ -w /dev/kvm ]; then
    qemu_args+=(-enable-kvm -cpu host)
    accel="kvm"
else
    qemu_args+=(-cpu qemu64)
    accel="tcg (no /dev/kvm; slow, raise --timeout)"
fi
case "$mode" in
    disk)
        disk_drive="file=$disk,format=$disk_format,if=virtio"
        # snapshot=on keeps guest writes in a temp overlay, not in the image.
        [ "$disk_writable" -eq 1 ] || disk_drive+=",snapshot=on"
        qemu_args+=(-drive "$disk_drive")
        ;;
    esp|uki|shim)
        # vvfat read-only over virtio-blk: firmware sees a FAT ESP;
        # guest cannot write back into the source directory.
        # (IDE vvfat is rejected by QEMU as a read-only block node.)
        qemu_args+=(-drive "file=fat:ro:$esp_for_qemu,format=raw,if=virtio,readonly=on")
        ;;
esac

print_plan() {
    note "mode: $mode  secure-boot: $([ "$secure_boot" -eq 1 ] && echo on || echo off)  accel: $accel"
    case "$mode" in
        disk)
            note "disk: $disk (format=$disk_format)"
            if [ "$disk_writable" -eq 1 ]; then
                note "disk mode: WRITABLE (--disk-writable): guest writes PERSIST in $disk"
            else
                note "disk mode: snapshot=on: guest writes are discarded; $disk is not modified"
            fi
            ;;
        esp) note "esp-dir: $esp_dir (boot entry: ${esp_boot_entry:-unknown})" ;;
        uki) note "uki: $uki -> temporary ESP EFI/BOOT/BOOTX64.EFI (copy/rename only, signature unchanged)" ;;
        shim)
            note "shim: $shim -> temporary ESP EFI/BOOT/BOOTX64.EFI (copy/rename only, signature unchanged)"
            [ -n "$grub" ] && note "grub: $grub -> temporary ESP EFI/BOOT/grubx64.efi"
            ;;
    esac
    note "ovmf-code: $ovmf_code (pflash unit 0, read-only)"
    note "ovmf-vars-template: $ovmf_vars_template (never mutated)"
    note "vars copy (per-run): $vars_out"
    note "serial log: $serial_log"
    note "qemu stderr log: $stderr_log"
    note "timeout: ${timeout_s}s  success-regex: $success_regex"
    note "failure-regex: $failure_regex"
    [ -z "$sb_note" ] || note "Secure Boot enforcement NOT proven by this run: $sb_note"
    note "signing/keys/enrollment: none. No Oxidation key exists yet; trust comes only from the VARS copy's db/MOK."
    printf '%s: qemu command:' "$prog"
    local arg
    for arg in "${qemu_args[@]}"; do
        case "$arg" in
            *[!A-Za-z0-9_@%+=:,./-]*)
                printf " '%s'" "$(printf '%s' "$arg" | sed "s/'/'\\\\''/g")"
                ;;
            *) printf ' %s' "$arg" ;;
        esac
    done
    printf '\n'
}

if [ "$run" -eq 0 ]; then
    print_plan
    if [ "$missing" -eq 1 ]; then
        note "dry-run only: some inputs are missing (see warnings); nothing written, QEMU not started."
    else
        note "dry-run only: nothing written, QEMU not started. Re-run with --run to boot."
    fi
    exit 0
fi

# ---- --run from here ----
mkdir -p "$workdir" "$(dirname "$serial_log")" "$(dirname "$vars_out")"
if [ "$mode" = disk ] && [ "$disk_writable" -eq 1 ]; then
    warn "--disk-writable: the guest can modify and corrupt '$disk'. Use a disposable copy."
fi

template_sum_before=""
if command -v sha256sum >/dev/null 2>&1; then
    template_sum_before="$(sha256sum "$ovmf_vars_template" | awk '{print $1}')"
fi

# Per-run VARS copy. cp, never a symlink/hardlink: firmware writes must
# land in the copy only.
(umask 077; cp "$ovmf_vars_template" "$vars_out")
chmod 600 "$vars_out"
note "copied VARS template -> $vars_out"

if [ "$mode" = "uki" ] || [ "$mode" = "shim" ]; then
    tmp_esp="$(mktemp -d "${TMPDIR:-/tmp}/oxidation-sb-esp.XXXXXX")"
    mkdir -p "$tmp_esp/EFI/BOOT"
    if [ "$mode" = "uki" ]; then
        cp "$uki" "$tmp_esp/EFI/BOOT/BOOTX64.EFI"
    else
        cp "$shim" "$tmp_esp/EFI/BOOT/BOOTX64.EFI"
        if [ -n "$grub" ]; then cp "$grub" "$tmp_esp/EFI/BOOT/grubx64.efi"; fi
    fi
    # Swap the placeholder ESP path for the real temporary one.
    for i in "${!qemu_args[@]}"; do
        case "${qemu_args[$i]}" in
            *"<tmp-esp>"*) qemu_args[i]="file=fat:ro:$tmp_esp,format=raw,if=virtio,readonly=on" ;;
        esac
    done
fi

print_plan
: > "$serial_log"
: > "$stderr_log"

"$qemu_bin" "${qemu_args[@]:1}" 2>>"$stderr_log" &
qemu_pid=$!
note "QEMU started (pid $qemu_pid); watching $serial_log for up to ${timeout_s}s"

result=3 result_text="timeout after ${timeout_s}s with no success/failure marker"
deadline=$(( $(date +%s) + timeout_s ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    snapshot=$(cat "$serial_log" 2>/dev/null || true)
    if grep -Eiq -- "$failure_regex" <<<"$snapshot"; then
        result=1; result_text="failure marker matched in serial log"; break
    fi
    if grep -Eiq -- "$success_regex" <<<"$snapshot"; then
        result=0; result_text="success marker matched in serial log"; break
    fi
    if ! kill -0 "$qemu_pid" 2>/dev/null; then
        # Final scan: markers may have landed just before exit.
        # Failure wins over success, same precedence as the loop above:
        # a guest that printed both must not be reported as a pass.
        snapshot=$(cat "$serial_log" 2>/dev/null || true)
        if grep -Eiq -- "$failure_regex" <<<"$snapshot"; then
            result=1; result_text="failure marker matched; QEMU exited"
        elif grep -Eiq -- "$success_regex" <<<"$snapshot"; then
            result=0; result_text="success marker matched; QEMU exited"
        else
            result=1; result_text="QEMU exited early with no success marker"
        fi
        break
    fi
    sleep 2
done

if kill -0 "$qemu_pid" 2>/dev/null; then
    kill -TERM "$qemu_pid" 2>/dev/null || true
    for _ in 1 2 3 4 5; do
        kill -0 "$qemu_pid" 2>/dev/null || break
        sleep 1
    done
    kill -KILL "$qemu_pid" 2>/dev/null || true
fi
wait "$qemu_pid" 2>/dev/null || true

if [ -n "$template_sum_before" ]; then
    template_sum_after="$(sha256sum "$ovmf_vars_template" | awk '{print $1}')"
    if [ "$template_sum_before" != "$template_sum_after" ]; then
        printf '%s: ERROR: OVMF VARS template changed during the run (%s). Investigate before trusting anything.\n' \
            "$prog" "$ovmf_vars_template" >&2
        exit 1
    fi
    note "VARS template checksum unchanged."
fi
[ "$keep_vars" -eq 1 ] && note "per-run VARS kept at $vars_out (delete it to reset firmware state)"

note "result: $result_text"
note "serial log tail ($serial_log):"
tail -n 30 "$serial_log" 2>/dev/null | sed 's/^/  | /' || true
if [ -s "$stderr_log" ]; then
    note "qemu stderr tail ($workdir/qemu-stderr.log):"
    tail -n 20 "$stderr_log" | sed 's/^/  | /' || true
fi
if [ "$result" -eq 0 ]; then
    [ -z "$sb_note" ] || note "Secure Boot enforcement NOT proven: $sb_note. The marker only shows the guest booted."
    note "claim limit: marker reached under this firmware/VARS only. Confirm in-guest with: mokutil --sb-state"
fi
exit "$result"
