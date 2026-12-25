#!/usr/bin/env bash
# Guard and dry-run checks for the hardware-proof prep scripts.
# No QEMU, no radio, no key generation, nothing connected.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
wifi="$repo_root/scripts/intel-wifi-hardware-proof.sh"
mok="$repo_root/scripts/mokmanager-qemu-rehearsal.sh"
for script in "$wifi" "$mok"; do
    [[ -x $script ]] || { printf 'FAIL: %s is not executable\n' "$script" >&2; exit 1; }
    bash -n "$script"
done

tmp="$(mktemp -d /tmp/oxidation-hardware-prep-check.XXXXXX)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/cwd"
cd -- "$tmp/cwd"

pass=0 fail=0
ok()  { pass=$((pass + 1)); printf 'ok %d - %s\n' "$pass" "$1"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$1" >&2; }
expect_exit() {
    local want="$1" label="$2" got=0
    shift 2
    "$@" >"$tmp/out.txt" 2>"$tmp/err.txt" || got=$?
    if [[ $got == "$want" ]]; then
        ok "$label (exit $got)"
    else
        bad "$label: want exit $want, got $got"
        sed 's/^/    stdout: /' "$tmp/out.txt" >&2
        sed 's/^/    stderr: /' "$tmp/err.txt" >&2
    fi
}
expect_grep() {
    if grep -Eq -- "$1" "$3"; then ok "$2"; else bad "$2 (pattern '$1' absent)"; fi
}

# Wi-Fi harness: dry-run writes nothing, passphrase never via argv.
expect_exit 0 "wifi --help" "$wifi" --help
expect_exit 0 "wifi --dry-run" "$wifi" --dry-run --ssid LabNet
expect_grep 'wrong-PSK' "wifi plan includes wrong-PSK probe" "$tmp/out.txt"
expect_exit 2 "wifi passphrase via argv refused" \
    "$wifi" --ssid LabNet --passphrase hunter2
expect_grep 'never argv|refused' "wifi argv refusal explains itself" "$tmp/err.txt"
expect_exit 2 "wifi missing ssid refused" "$wifi" --passphrase-file /dev/null
expect_exit 2 "wifi unknown flag refused" "$wifi" --bogus
printf 'lab passphrase\n' > "$tmp/psk-open"
chmod 644 "$tmp/psk-open"
# Root check fires after the permission check on non-root CI; either
# guard (exit 2) proves the run was refused before connecting.
expect_exit 2 "wifi world-readable passphrase file refused" \
    "$wifi" --ssid LabNet --passphrase-file "$tmp/psk-open" --check-only
if [[ -z $(find "$tmp/cwd" -mindepth 1 -print -quit) ]]; then
    ok "wifi dry-run/guards left the working directory empty"
else
    bad "wifi dry-run/guards wrote files"
fi

# MokManager rehearsal: dry-run default, operator keys refused.
expect_exit 0 "mok --help" "$mok" --help
expect_exit 0 "mok default dry-run" "$mok"
expect_grep 'dry-run only' "mok plan identifies dry-run" "$tmp/out.txt"
expect_grep 'MokManager' "mok plan names MokManager" "$tmp/out.txt"
expect_exit 2 "mok operator key refused" "$mok" --key /tmp/prod.key
expect_exit 2 "mok operator cert refused" "$mok" --cert /tmp/prod.der
expect_exit 2 "mok enroll flag refused" "$mok" --enroll-mok
expect_exit 2 "mok duplicate flag refused" "$mok" --run --run
expect_exit 2 "mok bad timeout refused" "$mok" --timeout 5
if [[ -z $(find "$tmp/cwd" -mindepth 1 -print -quit) ]]; then
    ok "mok dry-run/guards left the working directory empty"
else
    bad "mok dry-run/guards wrote files"
fi

printf 'hardware-prep-check: %d pass, %d fail\n' "$pass" "$fail"
[[ $fail = 0 ]]
