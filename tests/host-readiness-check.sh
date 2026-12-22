#!/usr/bin/env bash
# Offline fixture coverage for scripts/host-readiness.sh.
set -euo pipefail
script=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/scripts/host-readiness.sh
fixtures=$(mktemp -d)
trap 'rm -rf -- "$fixtures"' EXIT
efivars=$fixtures/firmware/efi/efivars
efivar=$efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
mkdir -p -- "$efivars" "$fixtures/bios" "$fixtures/staging space" "$fixtures/bin"
printf '\007\000\000\000\000' > "$efivar"
printf 'MemTotal:       2097152 kB\nMemAvailable:   1024 kB\n' > "$fixtures/meminfo"
printf 'MemTotal:       2097151 kB\n' > "$fixtures/low-ram"
printf 'MemTotal:       2097152 MB\n' > "$fixtures/bad-ram"
printf 'MemTotal: 2097152 kB\nMemTotal: 2097152 kB\n' > "$fixtures/duplicate-ram"
printf 'MemTotal: 9999999999999999999999 kB\n' > "$fixtures/overflow-ram"
baseline='avx2 bmi2 fma movbe popcnt'
printf 'flags\t\t: %s vmx hypervisor\n' "$baseline" > "$fixtures/cpuinfo"
printf 'flags: %s svm\n' "$baseline" > "$fixtures/amd"
printf 'flags: %s novmx svm_extra hypervisorish\n' "$baseline" > "$fixtures/no-virt"
printf 'flags: %s vmx\nflags: vmx\n' "$baseline" > "$fixtures/mixed-cpu"
printf 'model name : vmx avx2\n' > "$fixtures/no-flags"

export OX_HOST_ARCH=x86_64 OX_HOST_FIRMWARE_DIR="$fixtures/firmware"
export OX_HOST_MEMINFO="$fixtures/meminfo" OX_HOST_CPUINFO="$fixtures/cpuinfo"
export OX_HOST_DISK_FREE_KIB=10485760
pass=0
fail=0

record() {
    if [[ "$1" == pass ]]; then
        printf 'PASS: %s\n' "$2"
        pass=$((pass + 1))
    else
        printf 'FAIL: %s\n' "$2" >&2
        fail=$((fail + 1))
    fi
}

check_json() {
    local name=$1 expected_rc=$2 expected=$3 output rc=0
    shift 3
    output=$("$@" "$script" --json --disk-path "$fixtures/staging space" 2> "$fixtures/stderr") || rc=$?
    if [[ "$rc" == "$expected_rc" && ! -s "$fixtures/stderr" ]] &&
        python3 - "$expected" "$output" <<'PY'
import json
import sys

expected, actual = map(json.loads, sys.argv[1:])
assert actual["schema"] == 1, actual
for key, value in expected.items():
    assert actual[key] == value, (key, value, actual)
PY
    then
        record pass "$name"
    else
        record fail "$name (exit $rc, expected $expected_rc)"
        printf '%s\n' "$output" >&2
        cat -- "$fixtures/stderr" >&2
    fi
}

check_json 'UEFI, Secure Boot disabled and exact disk and RAM thresholds' 0 \
    '{"status":"ready","arch":"x86_64","firmware":"uefi","secure_boot":"disabled","disk_free_kib":10485760,"min_disk_free_kib":10485760,"ram_total_kib":2097152,"min_ram_total_kib":2097152,"virtualization_flags":"vmx","hypervisor_flag":"present","el10_cpu_flags":"present","blockers":[],"unknowns":[]}' env
check_json 'AMD virtualization flag' 0 '{"virtualization_flags":"svm","hypervisor_flag":"absent"}' \
    env OX_HOST_CPUINFO="$fixtures/amd"
check_json 'Virtualization flags are advisory and matched as whole tokens' 0 \
    '{"virtualization_flags":"none","hypervisor_flag":"absent"}' env OX_HOST_CPUINFO="$fixtures/no-virt"
check_json 'ARM64 does not use x86 flags' 0 \
    '{"arch":"aarch64","virtualization_flags":"not_reported","el10_cpu_flags":"not_applicable"}' \
    env OX_HOST_ARCH=aarch64 OX_HOST_CPUINFO="$fixtures/missing"
check_json 'Unsupported architecture' 1 '{"arch":"unsupported","blockers":["architecture_unsupported"]}' \
    env OX_HOST_ARCH=riscv64
check_json 'Unavailable architecture' 2 '{"arch":"unknown","unknowns":["architecture_unknown"]}' \
    env OX_HOST_ARCH=
check_json 'Legacy BIOS blocks the UEFI path' 1 \
    '{"status":"blocked","firmware":"bios","secure_boot":"not_applicable","blockers":["uefi_required"]}' \
    env OX_HOST_FIRMWARE_DIR="$fixtures/bios"
check_json 'Missing firmware view is inconclusive' 2 \
    '{"status":"inconclusive","firmware":"unknown","secure_boot":"unknown","unknowns":["firmware_unknown"]}' \
    env OX_HOST_FIRMWARE_DIR="$fixtures/missing"
check_json 'Insufficient disk and RAM report both blockers' 1 \
    '{"blockers":["ram_below_threshold","disk_space_below_threshold"]}' \
    env OX_HOST_MEMINFO="$fixtures/low-ram" OX_HOST_DISK_FREE_KIB=10485759
check_json 'Zero disk space is known and insufficient' 1 \
    '{"disk_free_kib":0,"blockers":["disk_space_below_threshold"]}' env OX_HOST_DISK_FREE_KIB=0
check_json 'Malformed disk reading is inconclusive' 2 \
    '{"disk_free_kib":null,"unknowns":["disk_space_unknown"]}' env OX_HOST_DISK_FREE_KIB=012345678
for meminfo in missing bad-ram duplicate-ram overflow-ram; do
    check_json "Invalid RAM fixture ($meminfo) is inconclusive" 2 \
        '{"ram_total_kib":null,"unknowns":["ram_unknown"]}' env OX_HOST_MEMINFO="$fixtures/$meminfo"
done
check_json 'Missing EL10 flag on a reported CPU blocks' 1 \
    '{"el10_cpu_flags":"missing","blockers":["el10_cpu_flags_missing"]}' env OX_HOST_CPUINFO="$fixtures/mixed-cpu"
check_json 'Unavailable CPU flags are inconclusive' 2 \
    '{"el10_cpu_flags":"unknown","virtualization_flags":"unknown","unknowns":["el10_cpu_flags_unknown"]}' \
    env OX_HOST_CPUINFO="$fixtures/no-flags"

printf '\007\000\000\000\001' > "$efivar"
check_json 'Secure Boot enabled leaves artifact trust unverified' 2 \
    '{"secure_boot":"enabled","unknowns":["secure_boot_compatibility_unverified"]}' env
check_json 'Known blocker takes precedence over an uncertain probe' 1 \
    '{"blockers":["disk_space_below_threshold"],"unknowns":["secure_boot_compatibility_unverified"]}' \
    env OX_HOST_DISK_FREE_KIB=0
for bytes in '\007\000\000\000' '\007\000\000\000\002' '\007\000\000\000\000\000'; do
    printf '%b' "$bytes" > "$efivar"
    check_json "Malformed Secure Boot efivar ($bytes)" 2 \
        '{"secure_boot":"unknown","unknowns":["secure_boot_unknown"]}' env
done
mv -- "$efivar" "$efivars/SecureBoot-other-guid"
check_json 'Wrong efivar GUID does not supply Secure Boot state' 2 \
    '{"secure_boot":"unknown","unknowns":["secure_boot_unknown"]}' env
printf '\007\000\000\000\000' > "$efivar"

cat > "$fixtures/bin/df" <<'SH'
#!/usr/bin/env bash
[[ $# == 4 && "$1" == -k && "$2" == --output=avail && "$3" == -- && "$4" == *'/staging space' ]] || exit 1
printf '    Avail\n 10485760\n'
exit "${FIXTURE_DF_EXIT:-0}"
SH
chmod +x "$fixtures/bin/df"
check_json 'Disk probe passes the selected directory directly to df' 0 '{"disk_free_kib":10485760}' \
    env -u OX_HOST_DISK_FREE_KIB PATH="$fixtures/bin:$PATH"
check_json 'Failed df with plausible output is inconclusive' 2 \
    '{"disk_free_kib":null,"unknowns":["disk_space_unknown"]}' \
    env -u OX_HOST_DISK_FREE_KIB PATH="$fixtures/bin:$PATH" FIXTURE_DF_EXIT=1

rc=0
output=$("$script" --disk-path "$fixtures/missing") || rc=$?
if [[ "$rc" == 2 && "$output" == *'Oxidation host preflight: inconclusive'* &&
      "$output" == *'Uncertain: disk_space_unknown'* ]]; then
    record pass 'Text report flags an invalid disk path despite the fixture override'
else
    record fail 'Text report flags an invalid disk path despite the fixture override'
fi
for flag in --bogus --disk-path; do
    rc=0
    output=$("$script" "$flag" 2> "$fixtures/stderr") || rc=$?
    if [[ "$rc" == 64 && -z "$output" ]] && [[ $(< "$fixtures/stderr") == Usage:* ]]; then
        record pass "Invalid arguments ($flag)"
    else
        record fail "Invalid arguments ($flag)"
    fi
done
if output=$("$script" --help) && [[ "$output" == Usage:* ]]; then
    record pass 'Help prints usage'
else
    record fail 'Help prints usage'
fi

printf 'host-readiness: %s passed, %s failed\n' "$pass" "$fail"
((fail == 0))
