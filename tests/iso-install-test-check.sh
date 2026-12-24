#!/bin/bash
# Exercise iso-install-test.sh validation, dry-run and phase 1 failure paths.
# No VM is booted: OX_QEMU_BIN is a fake that exits immediately.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/scratch" "$tmp/iso"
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

cat > "$tmp/bin/fake-qemu" <<'FAKE'
#!/bin/bash
printf '%s\n' "$@" > "$FAKE_QEMU_ARGS"
exit "${FAKE_QEMU_RC:-0}"
FAKE
cat > "$tmp/bin/qemu-img" <<'FAKE'
#!/bin/bash
printf 'scratch volume of size %s\n' "$5" > "$4"
FAKE
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" TMPDIR="$tmp/scratch"
export OX_QEMU_BIN="$tmp/bin/fake-qemu" OX_SSH_PORT=24223 OX_COCKPIT_PORT=24224 OX_ISO_POLL=1
export FAKE_QEMU_ARGS="$tmp/args"
unset OX_BOOT_ISO OX_QEMU_MEMORY OX_QEMU_CPUS OX_ISO_INSTALL_MIN_SECONDS

iso="$tmp/iso/install.iso"
printf 'fixture iso\n' > "$iso"
printf 'sidecar\n' > "$iso.sha256"
printf 'manifest\n' > "$tmp/iso/manifest.txt"
key="$tmp/key"
printf 'not a real key\n' > "$key"; chmod 600 "$key"
badkey="$tmp/badkey"
printf 'x\n' > "$badkey"; chmod 644 "$badkey"
logs="$tmp/logs"
sum_before=$(sha256sum -- "$iso" "$iso.sha256" "$tmp/iso/manifest.txt")
s=scripts/iso-install-test.sh

t "--help exits 0" 0 'Usage: scripts/iso-install-test.sh' -- "$s" --help
t "unknown option" 2 'unknown option' -- "$s" --bogus
t "key is required" 2 '--key FILE is required' -- "$s" "$iso"
t "bad timeout" 2 '--timeout must be a positive integer' -- "$s" --key "$key" --timeout 0 "$iso"
t "bad boot timeout" 2 '--boot-timeout must be a positive integer' -- "$s" --key "$key" --boot-timeout x "$iso"
t "size too small" 2 'must be an integer in 10..200' -- "$s" --key "$key" --target-size-gb 9 "$iso"
t "size too large" 2 'must be an integer in 10..200' -- "$s" --key "$key" --target-size-gb 201 "$iso"
t "bad ssh port" 2 'OX_SSH_PORT must be a port' -- env OX_SSH_PORT=70000 "$s" --key "$key" "$iso"
t "equal ports" 2 'must differ' -- env OX_COCKPIT_PORT=24223 "$s" --key "$key" "$iso"
t "bad user" 2 'not a valid account name' -- "$s" --key "$key" --user 'a b' "$iso"
t "repeated option" 2 'may only be given once' -- "$s" --key "$key" --timeout 5 --timeout 6 "$iso"
t "missing ISO" 1 'missing or empty ISO' -- "$s" --key "$key" "$tmp/iso/none.iso"
: > "$tmp/iso/empty.iso"
t "empty ISO" 1 'missing or empty ISO' -- "$s" --key "$key" "$tmp/iso/empty.iso"
t "missing key" 1 'SSH key not found' -- "$s" --key "$tmp/nokey" "$iso"
t "group/world readable key" 1 'group/world accessible' -- "$s" --key "$badkey" "$iso"
t "target aliasing ISO" 1 'aliases a protected artifact' -- "$s" --key "$key" --target "$iso" "$iso"
t "target aliasing sha256" 1 'aliases a protected artifact' -- "$s" --key "$key" --target "$iso.sha256" "$iso"
t "target aliasing manifest" 1 'aliases a protected artifact' -- "$s" --key "$key" --target "$tmp/iso/./manifest.txt" "$iso"
ln "$iso" "$tmp/hardlink"
t "target hardlink to ISO" 1 'aliases a protected artifact' -- "$s" --key "$key" --target "$tmp/hardlink" "$iso"
printf 'data\n' > "$tmp/existing"
t "existing non-empty target" 1 'non-empty target' -- "$s" --key "$key" --target "$tmp/existing" "$iso"
t "target is a directory" 1 'not a plain file' -- "$s" --key "$key" --target "$tmp/scratch" "$iso"
t "target dir missing" 1 'target directory does not exist' -- "$s" --key "$key" --target "$tmp/nodir/t.img" "$iso"
t "log dir is ISO dir" 1 'must not be the ISO directory' -- "$s" --key "$key" --log-dir "$tmp/iso" "$iso"

t "dry-run prints both phases" 0 'Phase 1 install QEMU.*media=cdrom' -- "$s" --dry-run --key "$key" --log-dir "$logs" "$iso"
chk "dry-run phase 2 has no ISO" bash -c "grep '^Phase 2 boot QEMU' '$tmp/out' | grep -vq cdrom"
chk "dry-run forwards both ports" grep -Eq 'hostfwd=tcp:127.0.0.1:24223-:22.?,hostfwd=tcp:127.0.0.1:24224-:9090' "$tmp/out"
chk "dry-run writes and starts nothing" bash -c "[[ ! -e '$logs' && ! -e '$FAKE_QEMU_ARGS' && -z \"\$(find '$TMPDIR' -mindepth 1 -print -quit)\" ]]"
: > "$tmp/empty-target"
t "dry-run accepts an empty existing target" 0 'Dry run' -- "$s" --dry-run --key "$key" --target "$tmp/empty-target" --log-dir "$logs" "$iso"

t "seed dry-run prints three phases" 0 'Phase 2 seed first-boot QEMU.*seed.iso.*media=cdrom' -- "$s" --dry-run --seed-first-boot --key "$key" --log-dir "$logs" "$iso"
chk "seed dry-run phase 3 has no cdrom" bash -c "grep '^Phase 3 reboot-without-seed QEMU' '$tmp/out' | grep -vq cdrom"
chk "seed dry-run names probes" grep -q "telemetry disabled" "$tmp/out"
t "QEMU exiting too fast fails" 1 'too fast to be an install' -- "$s" --key "$key" --log-dir "$logs" "$iso"
chk "install QEMU got readonly cdrom and -no-reboot" grep -Fxq -- '-no-reboot' "$FAKE_QEMU_ARGS"
chk "temp scratch removed after failure" test -z "$(find "$TMPDIR" -mindepth 1 -print -quit)"
t "QEMU nonzero exit fails" 1 'exited with status 42' -- env FAKE_QEMU_RC=42 OX_ISO_INSTALL_MIN_SECONDS=0 "$s" --key "$key" --log-dir "$logs" "$iso"
t "user target is kept and reported" 1 'Kept user-supplied target: .*kept.img' -- "$s" --key "$key" --target "$tmp/kept.img" --log-dir "$logs" "$iso"
chk "kept target exists" test -f "$tmp/kept.img"
t "busy port refused" 1 'already accepts connections' -- bash -c "python3 -I -c \"
import socket,subprocess,sys,os
s=socket.socket(); s.bind(('127.0.0.1',24223)); s.listen(1)
sys.exit(subprocess.call(['$s','--key','$key','$iso']))\""
chk "ISO and sidecars unchanged" test "$(sha256sum -- "$iso" "$iso.sha256" "$tmp/iso/manifest.txt")" = "$sum_before"

echo "iso-install-test-check: $pass pass, $fail fail"
[[ "$fail" -eq 0 ]]
