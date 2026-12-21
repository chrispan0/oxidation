#!/usr/bin/env bash
# Guard and dry-run checks only. No QEMU, firmware, or key generation.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
script="$repo_root/scripts/secure-boot-signed-uki-test.sh"
[[ -x $script ]] || { printf 'FAIL: %s is not executable\n' "$script" >&2; exit 1; }

tmp="$(mktemp -d /tmp/oxidation-signed-uki-check.XXXXXX)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/cwd" "$tmp/scratch"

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

cd -- "$tmp/cwd"
export TMPDIR="$tmp/scratch"
expect_exit 0 "--help" "$script" --help
expect_exit 0 "default dry-run" "$script"
expect_grep 'disposable' "plan describes disposable signing" "$tmp/out.txt"
expect_grep 'dry-run' "plan identifies dry-run" "$tmp/out.txt"
if [[ -z $(find "$tmp/cwd" "$TMPDIR" -mindepth 1 -print -quit) ]]; then
    ok "dry-run left the working and temporary directories empty"
else
    bad "dry-run wrote files"
fi
expect_exit 0 "explicit dry-run with log directory" "$script" --dry-run --log-dir "$tmp/logs"
if [[ ! -e $tmp/logs ]]; then ok "dry-run did not create log directory"; else bad "dry-run created log directory"; fi

for flag in --key --cert --keep-key --mok-import --enroll-cert; do
    expect_exit 2 "$flag refused" "$script" "$flag"
    expect_grep 'REFUSED.*disposable' "$flag reports the disposable key rule" "$tmp/err.txt"
done
expect_exit 2 "duplicate option refused" "$script" --timeout 90 --timeout 91
expect_exit 2 "conflicting modes refused" "$script" --run --dry-run
expect_exit 2 "flag-like value refused" "$script" --kernel --run
expect_exit 2 "unknown argument refused" "$script" --frobnicate
expect_exit 2 "low timeout refused" "$script" --timeout 9
expect_exit 2 "high timeout refused" "$script" --timeout 601
expect_exit 2 "non-numeric timeout refused" "$script" --timeout soon
expect_exit 2 "GRUB without shim refused" "$script" --grub grubx64.efi

expect_exit 4 "run with missing tools" env OX_UKIFY="$tmp/missing-ukify" \
    OX_SBVERIFY="$tmp/missing-sbverify" OX_OPENSSL="$tmp/missing-openssl" \
    OX_VIRT_FW_VARS="$tmp/missing-virt-fw-vars" "$script" --run
for tool in ukify sbverify openssl virt-fw-vars; do
    expect_grep "missing-$tool" "reported missing $tool" "$tmp/err.txt"
done
ln -s -- "$repo_root/scripts" "$tmp/repo-tmp"
expect_exit 2 "repo TMPDIR refused" env TMPDIR="$repo_root/scripts" "$script" --run
expect_grep 'REFUSED.*TMPDIR.*inside the repo' "reported unsafe TMPDIR" "$tmp/err.txt"
expect_exit 2 "symlink into repo TMPDIR refused" env TMPDIR="$tmp/repo-tmp" "$script" --run

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[[ $fail == 0 ]]
