#!/bin/bash
# Exercise ISO layout and boot checks with text fixtures and fake tools.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
listener=""
cleanup() {
  if [[ -n "$listener" ]]; then
    kill "$listener" 2>/dev/null || true
    wait "$listener" 2>/dev/null || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/bin" "$tmp/scratch"
pass=0 fail=0

# t <label> <want-rc> <grep-pattern-or-empty> -- command...
t() {
  local label=$1 want=$2 pat=$3; shift 4
  local rc=0
  "$@" > "$tmp/out" 2>&1 || rc=$?
  if [[ "$rc" -ne "$want" ]]; then
    echo "FAIL $label: rc=$rc want $want"; sed 's/^/  /' "$tmp/out"; fail=$((fail + 1))
  elif [[ -n "$pat" ]] && ! grep -Eq -- "$pat" "$tmp/out"; then
    echo "FAIL $label: output lacks /$pat/"; sed 's/^/  /' "$tmp/out"; fail=$((fail + 1))
  else
    echo "ok   $label"; pass=$((pass + 1))
  fi
}
chk() {
  local label=$1; shift
  if "$@"; then echo "ok   $label"; pass=$((pass + 1)); else echo "FAIL $label"; fail=$((fail + 1)); fi
}
chk_not() {
  local label=$1; shift
  if "$@"; then echo "FAIL $label"; fail=$((fail + 1)); else echo "ok   $label"; pass=$((pass + 1)); fi
}

cat > "$tmp/bin/fake-xorriso" <<'FAKE'
#!/bin/bash
set -euo pipefail
case " $* " in
  *' -report_el_torito plain '*)
    echo 'El Torito boot img :   1  BIOS  y   none  0x0000  0x00      4         123'
    if [[ "${FAKE_NO_UEFI:-0}" == 0 ]]; then
      echo 'El Torito boot img :   2  UEFI  y   none  0x0000  0x00  20480         456'
    fi ;;
  *' -find / -type f '*)
    if [[ "${FAKE_NO_EFI:-0}" == 0 ]]; then printf "'/efi/boot/bootx64.efi'\n"; fi
    printf "'/efi/boot/Grub.cfg'\n"
    if [[ "${FAKE_DISCINFO_ONLY:-0}" == 1 ]]; then printf "'/.discinfo'\n"; elif [[ "${FAKE_NO_TREEINFO:-0}" == 0 ]]; then printf "'/.treeinfo'\n"; fi
    if [[ "${FAKE_NO_INSTALL_IMG:-0}" == 0 ]]; then printf "'/images/install.img'\n"; fi ;;
  *) exit 99 ;;
esac
FAKE

cat > "$tmp/bin/fake-qemu" <<'FAKE'
#!/bin/bash
set -euo pipefail
printf '%s\n' "$$" > "$FAKE_QEMU_ARGS.pid"
printf '%s\n' "$@" > "$FAKE_QEMU_ARGS"
for arg in "$@"; do
  case "$arg" in
    file:*)
      if [[ "${FAKE_NO_MARKER:-0}" == 0 ]]; then
        echo "starting INSTALLER" >> "${arg#file:}"
      fi ;;
  esac
done
if [[ "${FAKE_EARLY_EXIT:-0}" == 1 ]]; then exit 42; fi
exec sleep 30
FAKE

cat > "$tmp/bin/qemu-img" <<'FAKE'
#!/bin/bash
set -euo pipefail
[[ "$1 $2 $3" == 'create -f qcow2' ]]
printf 'scratch volume of size %s\n' "$5" > "$4"
FAKE

cat > "$tmp/bin/ssh-keyscan" <<'FAKE'
#!/bin/bash
# The fake VM has no forwarded SSH service.
exit 1
FAKE

chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" TMPDIR="$tmp/scratch"
export OX_QEMU_BIN="$tmp/bin/fake-qemu" OX_XORRISO_BIN="$tmp/bin/fake-xorriso"
export OX_ISO_LOG="$tmp/logs/serial.log" OX_ISO_POLL=1 FAKE_QEMU_ARGS="$tmp/args"
unset OX_ISO_TIMEOUT OX_ISO_SUCCESS_REGEX OX_QEMU_MEMORY OX_QEMU_CPUS OX_BOOT_ISO OX_OVMF_CODE OX_OVMF_VARS_TEMPLATE

export OX_SSH_PORT=24222

check_busy_port() {
  local busy
  # Reserve the busy port and pick a separate port for the remaining checks.
  python3 -I -c 'import socket, time
with socket.socket() as busy, socket.socket() as free:
    busy.bind(("127.0.0.1", 0))
    busy.listen()
    free.bind(("127.0.0.1", 0))
    print(busy.getsockname()[1], free.getsockname()[1], flush=True)
    free.close()
    time.sleep(120)' > "$tmp/ports" &
  listener=$!
  for _ in {1..50}; do
    if [[ -s "$tmp/ports" ]] || ! kill -0 "$listener" 2>/dev/null; then break; fi
    sleep 0.1
  done
  if ! read -r busy OX_SSH_PORT < "$tmp/ports"; then
    OX_SSH_PORT=24222
    echo "could not start the loopback listener for the busy-port test" >&2
    return 1
  fi
  OX_SSH_PORT="$busy" "$boot"
}

mkart() {
  local dir=$1
  mkdir -p "$dir"
  printf 'ISO fixture bytes\n' > "$dir/install.iso"
  (cd "$dir" && sha256sum install.iso > install.iso.sha256)
  {
    echo 'image=localhost/oxidation:dev'
    echo 'image_id=sha256:fake'
    echo 'arch=amd64'
    echo 'git_rev=abc123'
    echo "built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo 'format=anaconda-iso'
    echo "sha256=$(cut -d ' ' -f 1 "$dir/install.iso.sha256")"
    echo "size_bytes=$(stat -c %s "$dir/install.iso")"
    echo 'mode=default-user'
    echo 'boot_tested=no'
  } > "$dir/manifest.txt"
}

boot=scripts/iso-boot-test.sh
mkart "$tmp/good,iso"
iso="$tmp/good,iso/install.iso"
shot="$tmp/logs/screen.ppm"
export OX_BOOT_ISO="$iso"

t "help lists structural checks and timeout result" 0 'INCONCLUSIVE \(exit 3\)' -- "$boot" --help
t "unknown option refused" 2 'unknown option' -- "$boot" --bogus
t "missing ISO gives rootful build hint" 1 'scripts/build-iso.sh.*rootful.*sudo' -- "$boot" "$tmp/missing.iso"
: > "$tmp/empty.iso"
t "empty ISO refused" 1 'empty ISO' -- "$boot" "$tmp/empty.iso"

# shellcheck source=scripts/artifact-lib.sh
. "$PWD/scripts/artifact-lib.sh"
mkdir "$tmp/ovmf,fixtures"
export OX_OVMF_CODE="$tmp/ovmf,fixtures/OVMF_CODE_4M.fd"
vars_template="$tmp/ovmf,fixtures/OVMF_VARS_4M.fd"
vars_copy="$tmp/ovmf,fixtures/OVMF_VARS.run.fd"
printf 'fake CODE\n' > "$OX_OVMF_CODE"
t "split CODE without VARS fails closed" 1 'split OVMF CODE.*requires an OVMF VARS template' -- "$boot" --dry-run
printf 'fake VARS\n' > "$vars_template"
t "missing explicit VARS override fails closed" 1 'OX_OVMF_VARS_TEMPLATE is not a readable file' -- \
  env OX_OVMF_VARS_TEMPLATE="$tmp/missing.fd" "$boot" --dry-run
t "helper copies the VARS template" 0 '' -- art_ovmf_firmware_args "$OX_OVMF_CODE" "$vars_copy"
chk "VARS copy matches the template" cmp -s "$vars_template" "$vars_copy"
chk "VARS copy has mode 0600" test "$(stat -c %a "$vars_copy")" = 600
chk "pflash VARS path escapes commas" test "${art_firmware_args[3]}" = "if=pflash,format=raw,file=${vars_copy//,/,,}"
printf 'guest write\n' > "$vars_copy"
chk "writing to the copy leaves the template intact" grep -Fxq 'fake VARS' "$vars_template"

before=$(find "$tmp" ! -path "$tmp/out" | sort)
t "default check dry-run plans readonly CD-ROM" 0 'QEMU command:.*media=cdrom.*readonly=on' -- "$boot" --dry-run
chk "dry-run prints readonly CODE and writable scratch VARS pflash" grep -Fq -- \
  "$(printf -- '-drive %q -drive %q' "if=pflash,format=raw,readonly=on,file=${OX_OVMF_CODE//,/,,}" \
    'if=pflash,format=raw,file=<scratch>/OVMF_VARS.run.fd')" "$tmp/out"
chk "dry-run plans CD-ROM boot" grep -q -- '-boot order=d' "$tmp/out"
chk "dry-run plans virtio scratch target" grep -Eq -- '<scratch.*target\.qcow2.*if=virtio' "$tmp/out"
t "structural dry-run prints xorriso checks" 0 'El Torito command:.*-report_el_torito plain' -- "$boot" --structural --dry-run
chk "structural dry-run prints file-list command" grep -q -- '-find / -type f' "$tmp/out"
after=$(find "$tmp" ! -path "$tmp/out" | sort)
chk "dry-runs create no files or directories" test "$before" = "$after"

t "structural check passes without QEMU" 0 'structural check passed' -- env OX_QEMU_BIN="$tmp/missing-qemu" "$boot" --structural
t "structural check passes with .discinfo only (BIB layout)" 0 'structural check passed' -- env FAKE_DISCINFO_ONLY=1 "$boot" --structural
t "structural check fails without treeinfo or discinfo" 1 'missing /.treeinfo or /.discinfo' -- env FAKE_NO_TREEINFO=1 "$boot" --structural
t "structural check fails without install.img" 1 'missing /images/install.img' -- env FAKE_NO_INSTALL_IMG=1 "$boot" --structural
t "structural check fails without UEFI entry" 1 'missing a UEFI El Torito boot image' -- env FAKE_NO_UEFI=1 "$boot" --structural
t "check dry-run warns without install.img" 0 'WARNING:.*missing /images/install.img' -- env FAKE_NO_INSTALL_IMG=1 "$boot" --dry-run
t "check fails before QEMU without UEFI entry" 1 'missing a UEFI El Torito boot image' -- env FAKE_NO_UEFI=1 "$boot" --check
t "check fails before QEMU without EFI binary" 1 'missing /EFI/BOOT/BOOTX64.EFI' -- env FAKE_NO_EFI=1 "$boot" --check
t "missing xorriso fails structural check" 1 'missing .*xorriso' -- env OX_XORRISO_BIN="$tmp/missing-xorriso" "$boot" --structural
t "missing xorriso warns in structural dry-run" 0 'WARNING: missing .*xorriso' -- env OX_XORRISO_BIN="$tmp/missing-xorriso" "$boot" --structural --dry-run
t "missing xorriso warns in check dry-run" 0 'WARNING: missing .*xorriso' -- env OX_XORRISO_BIN="$tmp/missing-xorriso" "$boot" --dry-run
t "missing QEMU fails real check" 1 'missing .*qemu' -- env OX_QEMU_BIN="$tmp/missing-qemu" "$boot"
t "missing QEMU warns in check dry-run" 0 'WARNING: missing .*qemu' -- env OX_QEMU_BIN="$tmp/missing-qemu" "$boot" --dry-run

t "invalid timeout refused" 2 'timeout must be a positive integer' -- "$boot" --timeout 0
t "invalid port refused" 2 'port in 1-65535' -- env OX_SSH_PORT=65536 "$boot"
t "invalid memory refused" 2 'OX_QEMU_MEMORY must be a positive integer' -- env OX_QEMU_MEMORY=4G "$boot"
t "invalid CPU count refused" 2 'OX_QEMU_CPUS must be a positive integer' -- env OX_QEMU_CPUS=0 "$boot"
t "invalid poll refused" 2 'OX_ISO_POLL must be a positive integer' -- env OX_ISO_POLL=-1 "$boot"
t "invalid max age refused" 2 'max-age-hours must be a positive integer' -- "$boot" --max-age-hours 0
t "small target refused" 2 'integer in 5..200' -- "$boot" --target-size-gb 4
t "large target refused" 2 'integer in 5..200' -- "$boot" --target-size-gb 201
t "noninteger target refused" 2 'integer in 5..200' -- "$boot" --target-size-gb 5.5
t "invalid regex refused" 2 'not a valid extended regex' -- env 'OX_ISO_SUCCESS_REGEX=(' "$boot"
t "empty-line matching regex refused" 2 'matches an empty line' -- env 'OX_ISO_SUCCESS_REGEX=x*' "$boot"
t "empty regex refused" 2 'matches an empty line' -- env OX_ISO_SUCCESS_REGEX= "$boot"
t "conflicting modes refused" 2 'conflict' -- "$boot" --check --structural
t "--then in structural mode refused" 2 'requires --check' -- "$boot" --structural --then true
t "repeated value flag refused" 2 'only be given once' -- "$boot" --timeout 2 --timeout 3

sum_before=$(sha256sum -- "$iso" "${iso%/*}/manifest.txt" "$iso.sha256")
t "matching ISO manifest accepted" 0 'verify: install.iso ok' -- "$boot" --dry-run --verify-manifest
mkart "$tmp/tampered"
printf 'extra' >> "$tmp/tampered/install.iso"
t "ISO hash mismatch refused" 1 'sha256 mismatch' -- "$boot" --verify-manifest "$tmp/tampered/install.iso"
t "busy port refused" 1 'already accepts connections' -- check_busy_port
ln "$iso" "$tmp/log-alias"
t "serial log hardlink to ISO refused" 1 'aliases a protected artifact file' -- "$boot" --log "$tmp/log-alias"
ln "${iso%/*}/manifest.txt" "$tmp/shot-alias"
t "screendump hardlink to manifest refused" 1 'aliases a protected artifact file' -- "$boot" --screendump "$tmp/shot-alias"
t "screendump cannot create build-incomplete sidecar" 1 'aliases a protected artifact file' -- "$boot" --screendump "${iso%/*}/BUILD-INCOMPLETE.txt"
chk "alias refusals preserve artifact hashes" test "$(sha256sum -- "$iso" "${iso%/*}/manifest.txt" "$iso.sha256")" = "$sum_before"
chk_not "refusals and structural runs never start QEMU" test -e "$FAKE_QEMU_ARGS"

t "fake QEMU passes on case-insensitive serial marker" 0 'boot check passed: serial success marker' -- "$boot" --verify-manifest --timeout 10 --screendump "$shot"
chk "QEMU uses readonly CD-ROM with an escaped comma" grep -Fxq -- "file=${iso//,/,,},format=raw,media=cdrom,readonly=on" "$FAKE_QEMU_ARGS"
chk "QEMU uses readonly CODE with an escaped comma" grep -Fxq -- "if=pflash,format=raw,readonly=on,file=${OX_OVMF_CODE//,/,,}" "$FAKE_QEMU_ARGS"
chk "QEMU uses scratch VARS" grep -Eq '^if=pflash,format=raw,file=.*/scratch/iso-boot-test\.[^/]+/OVMF_VARS\.run\.fd$' "$FAKE_QEMU_ARGS"
chk "QEMU uses a disposable virtio target" grep -Eq '^file=.*scratch/iso-boot-test\.[^/]+/target\.qcow2,format=qcow2,if=virtio$' "$FAKE_QEMU_ARGS"
# grep >/dev/null, not -q: pipefail + early exit can SIGPIPE the producer (SC2337).
boots_from_cdrom() { grep -Fx -A1 -- '-boot' "$FAKE_QEMU_ARGS" | grep -Fx order=d >/dev/null; }
chk "QEMU boots CD-ROM first" boots_from_cdrom
chk "QEMU forwards only SSH on loopback" grep -Fxq -- "user,id=net0,hostfwd=tcp:127.0.0.1:$OX_SSH_PORT-:22" "$FAKE_QEMU_ARGS"
chk "ISO and sidecar hashes unchanged" test "$(sha256sum -- "$iso" "${iso%/*}/manifest.txt" "$iso.sha256")" = "$sum_before"
chk "scratch deleted after boot check" test -z "$(find "$TMPDIR" -mindepth 1 -print -quit)"
chk_not "QEMU is cleaned up after boot check" kill -0 "$(cat "$FAKE_QEMU_ARGS.pid")" 2>/dev/null

# The child expands the PID file while QEMU is running.
# shellcheck disable=SC2016
t "--then sees running QEMU and propagates its exit code" 7 '--then command failed \(exit 7\)' -- "$boot" --timeout 10 --then bash -c 'kill -0 "$(cat "$FAKE_QEMU_ARGS.pid")" || exit 9; exit 7'
t "early QEMU exit fails rather than timing out" 1 'QEMU exited before a success marker' -- env FAKE_EARLY_EXIT=1 FAKE_NO_MARKER=1 "$boot" --timeout 10
t "missing marker times out as inconclusive" 3 'INCONCLUSIVE:.*boot_tested stays no' -- env FAKE_NO_MARKER=1 "$boot" --timeout 2 --screendump "$shot"
chk "timeout attempts screendump and warns on failure" grep -q 'WARNING: screendump failed' "$tmp/out"
chk_not "failed capture creates no screenshot" test -e "$shot"
t "--keep-target keeps a sized scratch disk" 0 'Kept scratch target: .*target.qcow2' -- "$boot" --timeout 10 --target-size-gb 5 --keep-target
target=$(sed -n 's/^Kept scratch target: //p' "$tmp/out")
chk "kept target exists and has the requested size in fake qemu-img" grep -Fxq 'scratch volume of size 5G' "$target"
chk_not "kept target does not retain scratch VARS" test -e "${target%/*}/OVMF_VARS.run.fd"

echo "iso-boot-test-check: $pass pass, $fail fail"
[[ "$fail" -eq 0 ]]
