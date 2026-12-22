#!/usr/bin/env bash
# secure-boot-qemu-test-check.sh -- guard/dry-run/fake-QEMU tests for
# scripts/secure-boot-qemu-test.sh. No real firmware, no signing, no
# keys: OVMF files are zero-filled stand-ins and QEMU is a fake that
# writes a marker to the serial-log path it is handed. A green run
# proves the script's guards and plumbing, NOT that any real
# shim/UKI boots under Secure Boot (that needs a --run on a host with
# edk2-ovmf + qemu, see docs/secure-boot-qemu-test.md).
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
script="$repo_root/scripts/secure-boot-qemu-test.sh"
[ -x "$script" ] || { echo "FAIL: $script not executable" >&2; exit 1; }

tmp="$(mktemp -d "${TMPDIR:-/tmp}/oxidation-sb-check.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

pass=0 fail=0
ok()   { pass=$((pass + 1)); printf 'ok %d - %s\n' "$pass" "$1"; }
bad()  { fail=$((fail + 1)); printf 'FAIL - %s\n' "$1" >&2; }

# expect_exit <want> <label> <cmd...>
expect_exit() {
    local want="$1" label="$2"; shift 2
    local got=0
    "$@" >"$tmp/out.txt" 2>"$tmp/err.txt" || got=$?
    if [ "$got" -eq "$want" ]; then ok "$label (exit $got)"; else
        bad "$label: want exit $want, got $got"
        sed 's/^/    stdout: /' "$tmp/out.txt" >&2 || true
        sed 's/^/    stderr: /' "$tmp/err.txt" >&2 || true
    fi
}
expect_grep() { # pattern label file
    if grep -Eq "$1" "$3"; then ok "$2"; else bad "$2 (pattern '$1' not in $3)"; fi
}

# ---- fixtures ----
mkdir -p "$tmp/fw" "$tmp/esp/EFI/BOOT" "$tmp/esp-shimonly/EFI/fedora" "$tmp/empty-esp"
# Fedora-shaped sizes: CODE and VARS legitimately differ.
head -c 1966080 /dev/zero > "$tmp/fw/OVMF_CODE.secboot.fd"
head -c 131072 /dev/zero > "$tmp/fw/OVMF_VARS.secboot.fd"
head -c 1966080 /dev/zero > "$tmp/fw/OVMF_CODE.fd"
printf 'MZ fake shim' > "$tmp/esp/EFI/BOOT/BOOTX64.EFI"
printf 'MZ fake shim' > "$tmp/esp-shimonly/EFI/fedora/shimx64.efi"
printf 'MZ fake uki' > "$tmp/oxidation.efi"
printf 'MZ fake shim' > "$tmp/shimx64.efi"
printf 'MZ fake grub' > "$tmp/grubx64.efi"
printf 'not a PE binary' > "$tmp/notpe.efi"
head -c 1048576 /dev/zero > "$tmp/disk.qcow2"

code="$tmp/fw/OVMF_CODE.secboot.fd"
vars="$tmp/fw/OVMF_VARS.secboot.fd"
base=(--ovmf-code "$code" --ovmf-vars-template "$vars" --workdir "$tmp/work")

# Fake QEMU: finds "-serial file:PATH", writes $FAKE_QEMU_MARKER there,
# then sleeps $FAKE_QEMU_SLEEP (default 30) unless marker is empty.
cat > "$tmp/fake-qemu" <<'FAKE'
#!/usr/bin/env bash
log=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "-serial" ]; then
        case "$arg" in file:*) log="${arg#file:}" ;; esac
    fi
    prev="$arg"
done
printf '%s\n' "$@" > "${FAKE_QEMU_ARGV:-/dev/null}"
if [ -n "${FAKE_QEMU_MARKER:-}" ] && [ -n "$log" ]; then
    printf '%s\n' "$FAKE_QEMU_MARKER" >> "$log"
fi
sleep "${FAKE_QEMU_SLEEP:-30}"
FAKE
chmod +x "$tmp/fake-qemu"

# ---- help / usage guards ----
expect_exit 0 "--help" "$script" --help
expect_exit 2 "no input refused" "$script" "${base[@]}"
expect_exit 2 "two input modes refused" "$script" "${base[@]}" --disk "$tmp/disk.qcow2" --uki "$tmp/oxidation.efi"
expect_exit 2 "unknown argument refused" "$script" "${base[@]}" --uki "$tmp/oxidation.efi" --frobnicate
expect_exit 2 "--grub without --shim refused" "$script" "${base[@]}" --uki "$tmp/oxidation.efi" --grub "$tmp/grubx64.efi"
expect_exit 2 "bad timeout refused" "$script" "${base[@]}" --uki "$tmp/oxidation.efi" --timeout 1
expect_exit 2 "non-numeric timeout refused" "$script" "${base[@]}" --uki "$tmp/oxidation.efi" --timeout soon
expect_exit 2 "bad disk-format refused" "$script" "${base[@]}" --disk "$tmp/disk.qcow2" --disk-format vmdk

# ---- no keys / no signing, ever ----
expect_exit 2 "--sign refused" "$script" "${base[@]}" --uki "$tmp/oxidation.efi" --sign
expect_exit 2 "--key refused" "$script" "${base[@]}" --uki "$tmp/oxidation.efi" --key /tmp/x.key
expect_exit 2 "--mok refused" "$script" "${base[@]}" --uki "$tmp/oxidation.efi" --mok /tmp/x.der
expect_exit 2 "private-key input refused" "$script" "${base[@]}" --uki "$tmp/oxidation.key"
expect_exit 2 "certificate input refused" "$script" "${base[@]}" --shim "$tmp/shim.der"
expect_grep "never signs" "refusal explains no-signing rule" "$tmp/err.txt"

# ---- VARS template protection ----
expect_exit 2 "vars-out == template refused" "$script" \
    --ovmf-code "$code" --ovmf-vars-template "$vars" --vars-out "$vars" --uki "$tmp/oxidation.efi"
expect_exit 2 "vars-out == code refused" "$script" \
    --ovmf-code "$code" --ovmf-vars-template "$vars" --vars-out "$code" --uki "$tmp/oxidation.efi"
expect_exit 2 "qcow2 OVMF refused" "$script" \
    --ovmf-code "$tmp/fw/OVMF_CODE.secboot.qcow2" --ovmf-vars-template "$vars" --uki "$tmp/oxidation.efi"

# ---- output paths must not alias inputs (cp/truncate would destroy) ----
expect_exit 2 "vars-out == shim refused" "$script" "${base[@]}" \
    --shim "$tmp/shimx64.efi" --vars-out "$tmp/shimx64.efi"
expect_exit 2 "log == shim refused" "$script" "${base[@]}" \
    --shim "$tmp/shimx64.efi" --log "$tmp/shimx64.efi"
expect_exit 2 "log == vars template refused" "$script" "${base[@]}" \
    --uki "$tmp/oxidation.efi" --log "$vars"
expect_exit 2 "log == vars-out refused" "$script" "${base[@]}" \
    --uki "$tmp/oxidation.efi" --vars-out "$tmp/work/v.fd" --log "$tmp/work/v.fd"
ln -s "$vars" "$tmp/vars-link.fd"
expect_exit 2 "vars-out symlink to template refused" "$script" "${base[@]}" \
    --uki "$tmp/oxidation.efi" --vars-out "$tmp/vars-link.fd"
ln -s "$tmp/shimx64.efi" "$tmp/log-link.txt"
expect_exit 2 "log symlink to shim refused" "$script" "${base[@]}" \
    --shim "$tmp/shimx64.efi" --log "$tmp/log-link.txt"
expect_exit 2 "log inside ESP source refused" "$script" "${base[@]}" \
    --esp-dir "$tmp/esp" --log "$tmp/esp/serial.log"
expect_exit 2 "invalid success regex refused" "$script" "${base[@]}" \
    --uki "$tmp/oxidation.efi" --success-regex '['
expect_exit 2 "empty failure regex refused" "$script" "${base[@]}" \
    --uki "$tmp/oxidation.efi" --failure-regex ''
ln "$vars" "$tmp/log-hardlink.txt"
expect_exit 2 "log hard-linked to template refused" "$script" "${base[@]}" \
    --uki "$tmp/oxidation.efi" --log "$tmp/log-hardlink.txt"
expect_exit 2 "key-like log path refused" "$script" "${base[@]}" \
    --uki "$tmp/oxidation.efi" --log "$tmp/serial.pem"
expect_exit 0 "dash-leading success regex accepted as regex" "$script" \
    "${base[@]}" --uki "$tmp/oxidation.efi" --success-regex '-login:'

# ---- dry-run: plan printed, nothing written ----
rm -rf "$tmp/work"
expect_exit 0 "dry-run UKI plan" "$script" "${base[@]}" --uki "$tmp/oxidation.efi"
expect_grep "smm=on" "dry-run shows SMM machine" "$tmp/out.txt"
expect_grep "cfi.pflash01,property=secure,value=on" "dry-run shows secure pflash" "$tmp/out.txt"
expect_grep "readonly=on,file=.*OVMF_CODE.secboot.fd" "dry-run CODE pflash read-only" "$tmp/out.txt"
expect_grep "never mutated" "dry-run states template protection" "$tmp/out.txt"
expect_grep "signing/keys/enrollment: none" "dry-run states no signing" "$tmp/out.txt"
if [ -e "$tmp/work" ]; then bad "dry-run wrote to workdir"; else ok "dry-run wrote nothing"; fi

expect_exit 0 "dry-run disk plan" "$script" "${base[@]}" --disk "$tmp/disk.qcow2"
expect_grep "format=qcow2" "disk format inferred qcow2" "$tmp/out.txt"
expect_exit 0 "dry-run ESP plan" "$script" "${base[@]}" --esp-dir "$tmp/esp"
expect_exit 0 "dry-run shim+grub plan" "$script" "${base[@]}" --shim "$tmp/shimx64.efi" --grub "$tmp/grubx64.efi"
expect_grep "grubx64.efi" "shim plan places grub beside shim" "$tmp/out.txt"

# --disk is attached snapshot=on unless --disk-writable is given.
expect_exit 0 "dry-run disk plan (snapshot)" "$script" "${base[@]}" --disk "$tmp/disk.qcow2"
expect_grep "disk mode: snapshot=on" "dry-run disk plan states discard mode" "$tmp/out.txt"
expect_grep "format=qcow2,if=virtio,snapshot=on" "dry-run disk drive has snapshot=on" "$tmp/out.txt"
expect_exit 0 "dry-run --disk-writable plan" "$script" "${base[@]}" --disk "$tmp/disk.qcow2" --disk-writable
expect_grep "disk mode: WRITABLE.*PERSIST" "dry-run writable plan is loud" "$tmp/out.txt"
if grep -q "snapshot=on" "$tmp/out.txt"; then bad "writable plan still has snapshot=on"; else ok "writable plan has no snapshot=on"; fi
expect_exit 2 "--disk-writable without --disk refused" "$script" "${base[@]}" --uki "$tmp/oxidation.efi" --disk-writable

# Duplicate options and run-mode conflicts are refused, not last-wins.
u=(--uki "$tmp/oxidation.efi")
expect_exit 2 "duplicate --timeout refused" "$script" "${base[@]}" "${u[@]}" --timeout 30 --timeout 40
expect_grep "duplicate option: --timeout" "duplicate diagnostic names the option" "$tmp/err.txt"
expect_exit 2 "duplicate --ovmf-code refused" "$script" "${base[@]}" "${u[@]}" --ovmf-code "$code"
expect_exit 2 "duplicate --ovmf-vars-template refused" "$script" "${base[@]}" "${u[@]}" --ovmf-vars-template "$vars"
expect_exit 2 "duplicate --vars-out refused" "$script" "${base[@]}" "${u[@]}" --vars-out "$tmp/a.fd" --vars-out "$tmp/b.fd"
expect_exit 2 "duplicate --workdir refused" "$script" "${base[@]}" "${u[@]}" --workdir "$tmp/w2"
expect_exit 2 "duplicate --log refused" "$script" "${base[@]}" "${u[@]}" --log "$tmp/a.log" --log "$tmp/b.log"
expect_exit 2 "duplicate --secure-boot refused" "$script" "${base[@]}" "${u[@]}" --secure-boot on --secure-boot off
expect_exit 2 "duplicate --qemu-bin refused" "$script" "${base[@]}" "${u[@]}" --qemu-bin a --qemu-bin b
expect_exit 2 "duplicate --run refused" "$script" "${base[@]}" "${u[@]}" --run --run
expect_exit 2 "duplicate --dry-run refused" "$script" "${base[@]}" "${u[@]}" --dry-run --dry-run
expect_exit 2 "--run then --dry-run conflicts" "$script" "${base[@]}" "${u[@]}" --run --dry-run
expect_exit 2 "--dry-run then --run conflicts" "$script" "${base[@]}" "${u[@]}" --dry-run --run
expect_grep "conflict" "run/dry-run conflict diagnostic" "$tmp/err.txt"

# Secure Boot off: the plan says enforcement is not proven.
expect_exit 0 "dry-run --secure-boot off" "$script" "${base[@]}" "${u[@]}" --secure-boot off
expect_grep "Secure Boot enforcement NOT proven.*secure-boot off" "off plan says enforcement not proven" "$tmp/out.txt"

# Missing inputs: dry-run warns + exits 0 (CI placeholders), run fails.
expect_exit 0 "dry-run missing UKI warns, exits 0" "$script" "${base[@]}" --uki "$tmp/nope.efi"
expect_grep "not found" "missing input warning printed" "$tmp/err.txt"
expect_exit 4 "run missing UKI exits 4" "$script" "${base[@]}" --uki "$tmp/nope.efi" --run
expect_exit 0 "dry-run non-PE UKI warns" "$script" "${base[@]}" --uki "$tmp/notpe.efi"
expect_exit 2 "run non-PE UKI refused" "$script" "${base[@]}" --uki "$tmp/notpe.efi" --run
expect_exit 0 "dry-run empty ESP warns" "$script" "${base[@]}" --esp-dir "$tmp/empty-esp"
expect_exit 2 "run empty ESP refused" "$script" "${base[@]}" --esp-dir "$tmp/empty-esp" --run
expect_exit 0 "dry-run shim-only ESP warns about fallback" "$script" "${base[@]}" --esp-dir "$tmp/esp-shimonly"
expect_grep "BOOTX64.EFI fallback" "shim-only ESP fallback warning" "$tmp/err.txt"

# Non-secboot CODE: dry-run warns, run refuses without explicit downgrade.
expect_exit 0 "dry-run non-secboot CODE warns" "$script" \
    --ovmf-code "$tmp/fw/OVMF_CODE.fd" --ovmf-vars-template "$vars" --workdir "$tmp/work" --uki "$tmp/oxidation.efi"
expect_exit 2 "run non-secboot CODE refused" "$script" \
    --ovmf-code "$tmp/fw/OVMF_CODE.fd" --ovmf-vars-template "$vars" --workdir "$tmp/work" \
    --qemu-bin "$tmp/fake-qemu" --uki "$tmp/oxidation.efi" --run

# ---- --run with fake QEMU ----
template_sum_before="$(sha256sum "$vars" | awk '{print $1}')"

rm -rf "$tmp/work"
FAKE_QEMU_MARKER="oxidation login:" FAKE_QEMU_SLEEP=30 FAKE_QEMU_ARGV="$tmp/argv.txt" \
    expect_exit 0 "run success marker" "$script" "${base[@]}" \
    --qemu-bin "$tmp/fake-qemu" --uki "$tmp/oxidation.efi" --timeout 20 --run
expect_grep "success marker" "success reported" "$tmp/out.txt"
expect_grep "mokutil --sb-state" "claim limit printed on success" "$tmp/out.txt"
if grep -q "enforcement NOT proven" "$tmp/out.txt"; then bad "secboot run wrongly flagged NOT proven"; else ok "secboot run has no downgrade note"; fi
if [ "$(stat -c %a "$tmp/work/OVMF_VARS.run.fd")" = 600 ]; then ok "per-run VARS copy is mode 0600"; else bad "per-run VARS copy not 0600"; fi
if [ -f "$tmp/work/OVMF_VARS.run.fd" ]; then ok "per-run VARS copy created"; else bad "per-run VARS copy missing"; fi
if cmp -s "$vars" "$tmp/work/OVMF_VARS.run.fd"; then ok "VARS copy matches template"; else bad "VARS copy differs from template"; fi
expect_grep "fat:ro:" "fake QEMU got vvfat ESP drive" "$tmp/argv.txt"
expect_grep "serial" "fake QEMU got serial log arg" "$tmp/argv.txt"

# Existing VARS copy is not clobbered without the explicit flag.
FAKE_QEMU_MARKER="login:" expect_exit 2 "run refuses to clobber existing VARS copy" \
    "$script" "${base[@]}" --qemu-bin "$tmp/fake-qemu" --uki "$tmp/oxidation.efi" --timeout 20 --run
FAKE_QEMU_MARKER="login:" FAKE_QEMU_SLEEP=30 expect_exit 0 "force-vars-overwrite allows rerun" \
    "$script" "${base[@]}" --qemu-bin "$tmp/fake-qemu" --uki "$tmp/oxidation.efi" \
    --timeout 20 --force-vars-overwrite --run

rm -rf "$tmp/work"
FAKE_QEMU_MARKER="Access Denied" FAKE_QEMU_SLEEP=30 \
    expect_exit 1 "run failure marker exits 1" "$script" "${base[@]}" \
    --qemu-bin "$tmp/fake-qemu" --shim "$tmp/shimx64.efi" --grub "$tmp/grubx64.efi" --timeout 20 --run

rm -rf "$tmp/work"
FAKE_QEMU_MARKER="" FAKE_QEMU_SLEEP=30 \
    expect_exit 3 "run timeout exits 3" "$script" "${base[@]}" \
    --qemu-bin "$tmp/fake-qemu" --esp-dir "$tmp/esp" --timeout 3 --run

rm -rf "$tmp/work"
FAKE_QEMU_MARKER="" FAKE_QEMU_SLEEP=0 \
    expect_exit 1 "run early QEMU exit exits 1" "$script" "${base[@]}" \
    --qemu-bin "$tmp/fake-qemu" --disk "$tmp/disk.qcow2" --timeout 20 --run

# Both markers + QEMU already exited: failure must win (not a pass).
rm -rf "$tmp/work"
FAKE_QEMU_MARKER="$(printf 'login:\nAccess Denied')" FAKE_QEMU_SLEEP=0 \
    expect_exit 1 "failure marker beats success marker on early exit" \
    "$script" "${base[@]}" --qemu-bin "$tmp/fake-qemu" \
    --shim "$tmp/shimx64.efi" --timeout 20 --run

# --disk in --run: snapshot=on by default, writable only on request.
rm -rf "$tmp/work"
FAKE_QEMU_MARKER="login:" FAKE_QEMU_SLEEP=30 FAKE_QEMU_ARGV="$tmp/argv-disk.txt" \
    expect_exit 0 "run --disk success" "$script" "${base[@]}" \
    --qemu-bin "$tmp/fake-qemu" --disk "$tmp/disk.qcow2" --timeout 20 --run
expect_grep "snapshot=on" "fake QEMU got snapshot=on for --disk" "$tmp/argv-disk.txt"
rm -rf "$tmp/work"
FAKE_QEMU_MARKER="login:" FAKE_QEMU_SLEEP=30 FAKE_QEMU_ARGV="$tmp/argv-disk.txt" \
    expect_exit 0 "run --disk-writable success" "$script" "${base[@]}" \
    --qemu-bin "$tmp/fake-qemu" --disk "$tmp/disk.qcow2" --disk-writable --timeout 20 --run
expect_grep "disk-writable" "writable run warns loudly" "$tmp/err.txt"
if grep -q "snapshot=on" "$tmp/argv-disk.txt"; then bad "writable run still snapshot=on"; else ok "writable run drops snapshot=on"; fi

# Success under --secure-boot off / non-secboot CODE must say SB is NOT proven.
rm -rf "$tmp/work"
FAKE_QEMU_MARKER="login:" FAKE_QEMU_SLEEP=30 expect_exit 0 "run --secure-boot off success" \
    "$script" "${base[@]}" --qemu-bin "$tmp/fake-qemu" "${u[@]}" --secure-boot off --timeout 20 --run
expect_grep "Secure Boot enforcement NOT proven: --secure-boot off" "off success says not proven" "$tmp/out.txt"
rm -rf "$tmp/work"
FAKE_QEMU_MARKER="login:" FAKE_QEMU_SLEEP=30 expect_exit 0 "run allow-non-secboot-code success" \
    "$script" --ovmf-code "$tmp/fw/OVMF_CODE.fd" --ovmf-vars-template "$vars" --workdir "$tmp/work" \
    --qemu-bin "$tmp/fake-qemu" "${u[@]}" --allow-non-secboot-code --timeout 20 --run
expect_grep "Secure Boot enforcement NOT proven: OVMF CODE" "non-secboot success says not proven" "$tmp/out.txt"

# Template checksum is fail-closed: --run without sha256sum is refused.
mkdir "$tmp/nosha"
for t in bash env tr head readlink dirname basename grep stat sed; do ln -s "$(command -v "$t")" "$tmp/nosha/$t"; done
rm -rf "$tmp/work"
PATH="$tmp/nosha" expect_exit 4 "run without sha256sum refused" "$script" "${base[@]}" \
    --qemu-bin "$tmp/fake-qemu" "${u[@]}" --timeout 20 --run
expect_grep "sha256sum" "missing sha256sum diagnostic" "$tmp/err.txt"
if [ -e "$tmp/work" ]; then bad "sha256sum refusal still wrote workdir/VARS copy"; else ok "sha256sum refusal wrote nothing"; fi

template_sum_after="$(sha256sum "$vars" | awk '{print $1}')"
if [ "$template_sum_before" = "$template_sum_after" ]; then
    ok "VARS template checksum unchanged across runs"
else
    bad "VARS template changed during tests"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
