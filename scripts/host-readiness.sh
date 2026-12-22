#!/usr/bin/env bash
# Read-only Linux host preflight for the Oxidation UEFI install path.
set -uo pipefail
export LC_ALL=C

usage() {
    printf '%s\n' 'Usage: scripts/host-readiness.sh [--json] [--disk-path DIR]' \
        'Reports host readiness without installing or changing anything.' \
        'Exit codes: 0 checks pass, 1 blocked, 2 inconclusive, 64 invalid arguments.'
}

json=false
disk_path=/
while (($#)); do
    case "$1" in
        --json) json=true; shift ;;
        --disk-path)
            if (($# < 2)) || [[ -z "$2" || "$2" == --* ]]; then
                usage >&2
                exit 64
            fi
            disk_path=$2
            shift 2
            ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 64 ;;
    esac
done

min_disk_kib=$((10 * 1024 * 1024))
min_ram_kib=$((2 * 1024 * 1024))
firmware_dir=${OX_HOST_FIRMWARE_DIR-/sys/firmware}
meminfo=${OX_HOST_MEMINFO-/proc/meminfo}
cpuinfo=${OX_HOST_CPUINFO-/proc/cpuinfo}
blockers=()
unknowns=()

# Canonical decimal values within Bash's signed integer range.
valid_kib() { [[ "$1" =~ ^(0|[1-9][0-9]{0,17})$ ]]; }

if [[ -v OX_HOST_ARCH ]]; then
    machine=$OX_HOST_ARCH
else
    machine=$(uname -m 2>/dev/null) || machine=
fi
case "$machine" in
    x86_64|aarch64) arch=$machine ;;
    '') arch=unknown; unknowns+=(architecture_unknown) ;;
    *) arch=unsupported; blockers+=(architecture_unsupported) ;;
esac

firmware=unknown
secure_boot=unknown
if [[ -d "$firmware_dir" && -r "$firmware_dir" && -x "$firmware_dir" ]]; then
    if [[ -d "$firmware_dir/efi" ]]; then
        firmware=uefi
        # EFI_GLOBAL_VARIABLE: four attribute bytes followed by one value byte.
        efivar=$firmware_dir/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
        if [[ -f "$efivar" ]] && bytes=$(od -An -v -tu1 -N6 -- "$efivar" 2>/dev/null); then
            read -r -a efivar_bytes <<< "$bytes"
            if ((${#efivar_bytes[@]} == 5)); then
                case "${efivar_bytes[4]}" in
                    0) secure_boot=disabled ;;
                    1) secure_boot=enabled ;;
                esac
            fi
        fi
    elif [[ ! -e "$firmware_dir/efi" && ! -L "$firmware_dir/efi" ]]; then
        # A container can mask /sys/firmware with a non-sysfs mount.
        if [[ -v OX_HOST_FIRMWARE_DIR ]] ||
            [[ $(stat -f -c %T -- "$firmware_dir" 2>/dev/null) == sysfs ]]; then
            firmware=bios
            secure_boot=not_applicable
        fi
    fi
fi
case "$firmware/$secure_boot" in
    bios/*) blockers+=(uefi_required) ;;
    unknown/*) unknowns+=(firmware_unknown) ;;
    uefi/enabled) unknowns+=(secure_boot_compatibility_unverified) ;;
    uefi/unknown) unknowns+=(secure_boot_unknown) ;;
esac

ram_kib=$(awk '
    $1 == "MemTotal:" { count++; if (NF == 3 && $3 == "kB") value = $2 }
    END { if (count == 1) print value }
' 2>/dev/null < "$meminfo") || ram_kib=
if ! valid_kib "$ram_kib" || [[ "$ram_kib" == 0 ]]; then
    ram_kib=null
    unknowns+=(ram_unknown)
elif ((ram_kib < min_ram_kib)); then
    blockers+=(ram_below_threshold)
fi

disk_kib=
if [[ -d "$disk_path" ]]; then
    if [[ -v OX_HOST_DISK_FREE_KIB ]]; then
        disk_kib=$OX_HOST_DISK_FREE_KIB
    else
        disk_kib=$(df -k --output=avail -- "$disk_path" 2>/dev/null | awk '
            NR == 2 && NF == 1 { value = $1 }
            END { if (NR == 2) print value }
        ') || disk_kib=
    fi
fi
if ! valid_kib "$disk_kib"; then
    disk_kib=null
    unknowns+=(disk_space_unknown)
elif ((disk_kib < min_disk_kib)); then
    blockers+=(disk_space_below_threshold)
fi

virtualization=unknown
hypervisor=unknown
el10_cpu_flags=not_applicable
if [[ "$arch" == x86_64 ]]; then
    # Screen the same EL10 flags as oxidation-installer --check. A VM can
    # expose different flags per CPU. Check the baseline on every flags row.
    cpu_summary=$(awk '
        /^flags[[:space:]]*:/ {
            sub(/^[^:]*:/, "")
            if (NF == 0) next
            rows++
            avx2 = bmi2 = fma = movbe = popcnt = 0
            for (i = 1; i <= NF; i++) {
                if ($i == "vmx") vmx = 1
                if ($i == "svm") svm = 1
                if ($i == "hypervisor") hypervisor = 1
                if ($i == "avx2") avx2 = 1
                if ($i == "bmi2") bmi2 = 1
                if ($i == "fma") fma = 1
                if ($i == "movbe") movbe = 1
                if ($i == "popcnt") popcnt = 1
            }
            if (!(avx2 && bmi2 && fma && movbe && popcnt)) missing = 1
        }
        END {
            if (!rows) exit 1
            print (vmx ? (svm ? "vmx,svm" : "vmx") : (svm ? "svm" : "none")), \
                  (hypervisor ? "present" : "absent"), (missing ? "missing" : "present")
        }
    ' 2>/dev/null < "$cpuinfo") || cpu_summary='unknown unknown unknown'
    read -r virtualization hypervisor el10_cpu_flags <<< "$cpu_summary"
    case "$el10_cpu_flags" in
        missing) blockers+=(el10_cpu_flags_missing) ;;
        unknown) unknowns+=(el10_cpu_flags_unknown) ;;
    esac
elif [[ "$arch" == aarch64 ]]; then
    virtualization=not_reported
    hypervisor=not_reported
fi

status=ready
exit_code=0
if ((${#blockers[@]})); then
    status=blocked
    exit_code=1
elif ((${#unknowns[@]})); then
    status=inconclusive
    exit_code=2
fi

# JSON strings here are fixed tokens, never raw probe data or paths.
json_array() {
    local item separator=
    printf '['
    for item in "$@"; do
        printf '%s"%s"' "$separator" "$item"
        separator=,
    done
    printf ']'
}

if $json; then
    printf '{"schema":1,"status":"%s","arch":"%s","firmware":"%s","secure_boot":"%s",' \
        "$status" "$arch" "$firmware" "$secure_boot" || exit 2
    printf '"disk_free_kib":%s,"min_disk_free_kib":%s,"ram_total_kib":%s,"min_ram_total_kib":%s,' \
        "$disk_kib" "$min_disk_kib" "$ram_kib" "$min_ram_kib" || exit 2
    printf '"virtualization_flags":"%s","hypervisor_flag":"%s","el10_cpu_flags":"%s","blockers":%s,"unknowns":%s}\n' \
        "$virtualization" "$hypervisor" "$el10_cpu_flags" \
        "$(json_array "${blockers[@]}")" "$(json_array "${unknowns[@]}")" || exit 2
else
    printf 'Oxidation host preflight: %s\nArchitecture: %s\nFirmware: %s\nSecure Boot: %s\n' \
        "$status" "$arch" "$firmware" "$secure_boot" || exit 2
    printf 'Free space at %q: %s KiB (threshold %s KiB)\nTotal RAM: %s KiB (threshold %s KiB)\n' \
        "$disk_path" "${disk_kib/null/unknown}" "$min_disk_kib" "${ram_kib/null/unknown}" "$min_ram_kib" || exit 2
    printf 'Virtualization flags: %s\nHypervisor flag: %s\nEL10 CPU flags: %s\n' \
        "$virtualization" "$hypervisor" "$el10_cpu_flags" || exit 2
    for reason in "${blockers[@]}"; do printf 'Blocker: %s\n' "$reason" || exit 2; done
    for reason in "${unknowns[@]}"; do printf 'Uncertain: %s\n' "$reason" || exit 2; done
fi
exit "$exit_code"
