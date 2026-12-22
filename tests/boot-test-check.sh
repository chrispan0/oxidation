#!/bin/bash
# Checks for scripts/boot-test.sh with no real VM: argument handling,
# --dry-run, input validation, port-in-use refusal, --verify-manifest, and
# a fake QEMU for the snapshot/--then plumbing. Fixtures live in a temp dir.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
listener=""
cleanup() { if [ -n "$listener" ]; then kill "$listener" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT
mkdir -p "$tmp/bin"
pass=0 fail=0

# t <label> <want-rc> <grep-pattern-or-empty> -- command...  (stdout+stderr in $tmp/out)
t() {
  local label=$1 want=$2 pat=$3; shift 4
  local rc=0
  "$@" > "$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL $label: rc=$rc want $want"; sed 's/^/  /' "$tmp/out"; fail=$((fail + 1))
  elif [ -n "$pat" ] && ! grep -Eq -- "$pat" "$tmp/out"; then
    echo "FAIL $label: output lacks /$pat/"; sed 's/^/  /' "$tmp/out"; fail=$((fail + 1))
  else
    echo "ok   $label"; pass=$((pass + 1))
  fi
}
# chk <label> <command...>: pass when the command succeeds.
chk() {
  local label=$1; shift
  if "$@"; then echo "ok   $label"; pass=$((pass + 1)); else echo "FAIL $label"; fail=$((fail + 1)); fi
}
# chk_not <label> <command...>: pass when the command fails.
chk_not() {
  local label=$1; shift
  if "$@"; then echo "FAIL $label"; fail=$((fail + 1)); else echo "ok   $label"; pass=$((pass + 1)); fi
}

cat > "$tmp/bin/fake-qemu" <<'FAKE'
#!/bin/bash
# Fake QEMU: record args, emit a serial marker into the -serial file, idle.
printf '%s\n' "$$" > "${FAKE_QEMU_ARGS:?}.pid"
printf '%s\n' "$@" > "$FAKE_QEMU_ARGS"
for a in "$@"; do case "$a" in file:*) echo "login:" >> "${a#file:}" ;; esac; done
exec sleep 30
FAKE
chmod +x "$tmp/bin/fake-qemu"
export OX_QEMU_BIN="$tmp/bin/fake-qemu" OX_SSH_PORT=24222 OX_COCKPIT_PORT=29090
unset OX_BOOT_SUCCESS_REGEX OX_BOOT_TIMEOUT OX_QEMU_MEMORY OX_QEMU_CPUS OX_BOOT_DISK OX_BOOT_LOG

# mkart <dir> [built_utc] [embedded] [fingerprint]: a consistent artifact + manifest.
mkart() {
  local d=$1 built=${2:-$(date -u +%Y-%m-%dT%H:%M:%SZ)} emb=${3:-no} fp=${4:-}
  mkdir -p "$d"
  printf 'disk-bytes' > "$d/disk.qcow2"
  (cd "$d" && sha256sum disk.qcow2 > disk.qcow2.sha256)
  {
    echo "image=localhost/oxidation:dev"; echo "image_id=sha256:fake"; echo "arch=amd64"
    echo "git_rev=abc123"; echo "built_utc=$built"; echo "format=qcow2"
    echo "sha256=$(awk '{print $1}' "$d/disk.qcow2.sha256")"
    echo "size_bytes=$(stat -c %s "$d/disk.qcow2")"
    echo "ssh_key_embedded=$emb"; echo "ssh_key_fingerprint=$fp"; echo "boot_tested=no"
  } > "$d/manifest.txt"
}
fpA="SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
fpB="SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

# --- original argument checks ---
t "boot-test --help lists new options" 0 "--dry-run" -- scripts/boot-test.sh --help
chk "help mentions --verify-manifest" grep -q -- "--verify-manifest" "$tmp/out"
t "unknown flag exits 2" 2 "" -- scripts/boot-test.sh --bogus
t "missing disk exits 1 with build hint" 1 "build-qcow2" -- env OX_BOOT_DISK=/nonexistent/oxidation/disk.qcow2 scripts/boot-test.sh --check

# --- dry-run: prints a quoted command, writes nothing ---
mkart "$tmp/good"
d="$tmp/good/disk.qcow2"
before=$(find "$tmp" -not -path "$tmp/out" | sort | tr '\n' ' ')
t "dry-run --check prints plan" 0 "QEMU command:.*snapshot=on" -- scripts/boot-test.sh --check --dry-run --log "$tmp/logs/serial.log" "$d"
t "dry-run interactive says persistent" 0 "Drive: persistent" -- scripts/boot-test.sh --dry-run "$d"
chk_not "interactive dry-run has no snapshot=on" grep -q "snapshot=on" "$tmp/out"
t "dry-run shows --then command" 0 "Then \(VM still up\): true" -- scripts/boot-test.sh --check --dry-run --log "$tmp/logs/serial.log" "$d" --then true
after=$(find "$tmp" -not -path "$tmp/out" | sort | tr '\n' ' ')
chk "dry-run wrote nothing (no log dir, no new files)" test "$before" = "$after" -a ! -e "$tmp/logs" -a ! -e "$tmp/args"

# --- input validation (all refused with exit 2, before any QEMU) ---
for v in 0 abc -5 "" 007x; do
  t "timeout '$v' refused" 2 "timeout must be a positive integer" -- scripts/boot-test.sh --check --dry-run --timeout "$v" "$d"
done
for p in 0 65536 70000 abc -1; do
  t "OX_SSH_PORT '$p' refused" 2 "OX_SSH_PORT must be a port" -- env OX_SSH_PORT="$p" scripts/boot-test.sh --check --dry-run "$d"
  t "OX_COCKPIT_PORT '$p' refused" 2 "OX_COCKPIT_PORT must be a port" -- env OX_COCKPIT_PORT="$p" scripts/boot-test.sh --check --dry-run "$d"
done
t "identical ports refused" 2 "must differ" -- env OX_COCKPIT_PORT=24222 scripts/boot-test.sh --check --dry-run "$d"
t "memory 0 refused" 2 "OX_QEMU_MEMORY must be a positive integer" -- env OX_QEMU_MEMORY=0 scripts/boot-test.sh --dry-run "$d"
t "memory junk refused" 2 "OX_QEMU_MEMORY" -- env OX_QEMU_MEMORY=4G scripts/boot-test.sh --dry-run "$d"
t "cpus 0 refused" 2 "OX_QEMU_CPUS must be a positive integer" -- env OX_QEMU_CPUS=0 scripts/boot-test.sh --dry-run "$d"
t "invalid regex refused" 2 "not a valid extended regex" -- env "OX_BOOT_SUCCESS_REGEX=(" scripts/boot-test.sh --check --dry-run "$d"
t "empty regex falls back to the default marker" 0 "Success regex: login:" -- env OX_BOOT_SUCCESS_REGEX= scripts/boot-test.sh --check --dry-run "$d"
t "empty-line-matching regex refused" 2 "matches an empty line" -- env "OX_BOOT_SUCCESS_REGEX=x*" scripts/boot-test.sh --check --dry-run "$d"
: > "$tmp/empty.qcow2"
t "empty disk refused" 1 "is empty" -- scripts/boot-test.sh --check --dry-run "$tmp/empty.qcow2"
t "--then without --check refused" 2 "requires --check" -- scripts/boot-test.sh --dry-run "$d" --then true

# --- occupied port: real --check refuses, dry-run reports ---
python3 -I -c 'import socket,time
s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(); print(s.getsockname()[1], flush=True); time.sleep(120)' > "$tmp/port" &
listener=$!
for _ in $(seq 50); do [ -s "$tmp/port" ] && break; sleep 0.1; done
busy=$(cat "$tmp/port")
t "occupied SSH port refused (real --check)" 1 "already accepts connections" -- env OX_SSH_PORT="$busy" FAKE_QEMU_ARGS="$tmp/args" scripts/boot-test.sh --check --log "$tmp/logs/s.log" "$d"
t "occupied Cockpit port refused (real --check)" 1 "already accepts connections" -- env OX_COCKPIT_PORT="$busy" FAKE_QEMU_ARGS="$tmp/args" scripts/boot-test.sh --check --log "$tmp/logs/s.log" "$d"
chk "refused before QEMU started" test ! -e "$tmp/args"
t "dry-run reports busy port" 0 "Port $busy: IN USE" -- env OX_SSH_PORT="$busy" scripts/boot-test.sh --check --dry-run "$d"

# --- manifest verification ---
t "default run ignores manifest (backward compatible)" 0 "Manifest: not verified" -- scripts/boot-test.sh --check --dry-run "$d"
t "matching manifest accepted" 0 "verify: disk.qcow2 ok" -- scripts/boot-test.sh --check --dry-run --verify-manifest "$d"

mkart "$tmp/mm"; printf 'tampered' >> "$tmp/mm/disk.qcow2"
t "hash mismatch refused" 1 "sha256 mismatch" -- scripts/boot-test.sh --check --dry-run --verify-manifest "$tmp/mm/disk.qcow2"
t "hash mismatch ignored without --verify-manifest" 0 "" -- scripts/boot-test.sh --check --dry-run "$tmp/mm/disk.qcow2"

mkart "$tmp/size"; sed -i 's/^size_bytes=.*/size_bytes=1/' "$tmp/size/manifest.txt"
t "size mismatch refused" 1 "size mismatch" -- scripts/boot-test.sh --check --dry-run --verify-manifest "$tmp/size/disk.qcow2"

mkart "$tmp/stale" "$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%SZ)"
t "stale manifest refused" 1 "older than 24h" -- scripts/boot-test.sh --check --dry-run --verify-manifest "$tmp/stale/disk.qcow2"
t "stale manifest accepted in a wider stated window" 0 "within 100h" -- scripts/boot-test.sh --check --dry-run --verify-manifest --max-age-hours 100 "$tmp/stale/disk.qcow2"

mkart "$tmp/future" "$(date -u -d '3 days' +%Y-%m-%dT%H:%M:%SZ)"
t "future-dated manifest refused" 1 "in the future" -- scripts/boot-test.sh --check --dry-run --verify-manifest --max-age-hours 9999 "$tmp/future/disk.qcow2"

mkart "$tmp/fp" "" yes "$fpA"
t "matching fingerprint accepted" 0 "verify: disk.qcow2 ok" -- scripts/boot-test.sh --check --dry-run --expect-fingerprint "$fpA" "$tmp/fp/disk.qcow2"
t "fingerprint mismatch refused" 1 "not the expected" -- scripts/boot-test.sh --check --dry-run --expect-fingerprint "$fpB" "$tmp/fp/disk.qcow2"
t "expect-fingerprint on keyless artifact refused" 1 "not the expected" -- scripts/boot-test.sh --check --dry-run --expect-fingerprint "$fpA" "$d"
mkart "$tmp/fpmissing" "" yes ""
t "embedded=yes without fingerprint refused" 1 "missing or malformed" -- scripts/boot-test.sh --check --dry-run --verify-manifest "$tmp/fpmissing/disk.qcow2"
mkart "$tmp/fpstray" "" no "$fpA"
t "embedded=no with a fingerprint refused" 1 "inconsistent" -- scripts/boot-test.sh --check --dry-run --verify-manifest "$tmp/fpstray/disk.qcow2"
mkart "$tmp/nofield"; sed -i '/^git_rev=/d' "$tmp/nofield/manifest.txt"
t "missing manifest field refused" 1 "missing field: git_rev" -- scripts/boot-test.sh --check --dry-run --verify-manifest "$tmp/nofield/disk.qcow2"
mkart "$tmp/nomanifest"; rm "$tmp/nomanifest/manifest.txt"
t "missing manifest refused" 1 "missing or empty" -- scripts/boot-test.sh --check --dry-run --verify-manifest "$tmp/nomanifest/disk.qcow2"
mkart "$tmp/incomplete"; echo "build started" > "$tmp/incomplete/BUILD-INCOMPLETE.txt"
t "BUILD-INCOMPLETE marker refused" 1 "did not finish" -- scripts/boot-test.sh --check --dry-run --verify-manifest "$tmp/incomplete/disk.qcow2"

# --- real --check with a fake QEMU: snapshot drive, artifact untouched, --then plumbing ---
sum_before=$(sha256sum "$d" | awk '{print $1}')
mkart "$tmp/dup"
printf '%s\n' 'image_id=duplicate' >> "$tmp/dup/manifest.txt"
t "duplicate manifest field refused" 1 "duplicate manifest field: image_id" -- scripts/boot-test.sh --dry-run --verify-manifest "$tmp/dup/disk.qcow2"
mkart "$tmp/wrongfile"
sed -i 's/disk.qcow2/other.qcow2/' "$tmp/wrongfile/disk.qcow2.sha256"
t "checksum entry for another artifact refused" 1 "invalid checksum entry" -- scripts/boot-test.sh --dry-run --verify-manifest "$tmp/wrongfile/disk.qcow2"
mkart "$tmp/wrongformat"
sed -i 's/^format=.*/format=raw/' "$tmp/wrongformat/manifest.txt"
t "wrong format refused" 1 "expected format=qcow2" -- scripts/boot-test.sh --dry-run --verify-manifest "$tmp/wrongformat/disk.qcow2"
mkart "$tmp/relative" now
t "relative build timestamp refused" 1 "unparseable built_utc" -- scripts/boot-test.sh --dry-run --verify-manifest "$tmp/relative/disk.qcow2"
mkart "$tmp/nearfuture" "$(date -u -d '10 minutes' +%Y-%m-%dT%H:%M:%SZ)"
t "near-future manifest refused" 1 "in the future" -- scripts/boot-test.sh --dry-run --verify-manifest "$tmp/nearfuture/disk.qcow2"

ln "$d" "$tmp/disk-as-log"
t "serial log alias cannot truncate disk" 1 "aliases a protected artifact file" -- scripts/boot-test.sh --check --log "$tmp/disk-as-log" "$d"
chk "refusing an aliased serial log leaves disk bytes intact" grep -qx 'disk-bytes' "$d"
t "fake-QEMU --check passes on serial marker" 0 "boot check passed: serial success marker" -- env FAKE_QEMU_ARGS="$tmp/args" scripts/boot-test.sh --check --verify-manifest --timeout 30 --log "$tmp/logs/serial.log" "$d"
chk "--check drive is snapshot=on" grep -q 'snapshot=on' "$tmp/args"
chk "artifact hash unchanged" test "$(sha256sum "$d" | awk '{print $1}')" = "$sum_before"
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
t "--then command runs with VM up and its rc is the result" 3 "--then command failed \(exit 3\)" -- env FAKE_QEMU_ARGS="$tmp/args" scripts/boot-test.sh --check --timeout 30 --log "$tmp/logs/serial.log" "$d" --then bash -c 'kill -0 "$(cat "$FAKE_QEMU_ARGS.pid")" || exit 9; exit 3'
t "--then success propagates 0" 0 "boot check passed" -- env FAKE_QEMU_ARGS="$tmp/args" scripts/boot-test.sh --check --timeout 30 --log "$tmp/logs/serial.log" "$d" --then true

echo "boot-test-check: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
