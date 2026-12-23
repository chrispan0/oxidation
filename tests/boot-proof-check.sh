#!/bin/bash
# Checks for scripts/boot-proof.sh with no root, podman, or QEMU: the real
# boot-proof.sh, boot-test.sh and artifact-lib.sh run in a temp git tree
# against stub build scripts and fake sudo/podman/ssh/qemu/df. Nothing here
# proves a real bootc boot; it proves the proof script refuses correctly and
# records only what its legs observed.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD

tmp=$(mktemp -d)
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
tree=$tmp/tree
mkdir -p "$tree/scripts" "$tmp/bin" "$tmp/tmpdir"
cp scripts/boot-proof.sh scripts/boot-test.sh scripts/artifact-lib.sh "$tree/scripts/"
pass=0 fail=0

ok()  { echo "ok   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; fail=$((fail + 1)); }
# chk <label> <command...>: pass when the command succeeds. chk_not: when it fails.
chk() { local l=$1; shift; if "$@"; then ok "$l"; else bad "$l"; sed 's/^/    /' "$tmp/out" | tail -n 15; fi; }
chk_not() { local l=$1; shift; if "$@"; then bad "$l"; else ok "$l"; fi; }

# ---- stubs and fakes ----
cat > "$tree/scripts/build-image.sh" <<'STUB'
#!/bin/bash
[ "${FAIL_LEG:-}" != build-image ] || { echo "stub build-image failure" >&2; exit 1; }
[ "${FAIL_LEG:-}" != hang ] || sleep 3
echo "stub build-image ok"
STUB
cat > "$tree/scripts/build-qcow2.sh" <<'STUB'
#!/bin/bash
if [ "${1:-}" = --dry-run ]; then
  echo "dry-run via_sudo=${FAKE_VIA_SUDO:-0} args=$*" >> "${FAKE_QCOW2_LOG:-/dev/null}"
  if [ -n "${FAKE_ROOTFUL_ONLY:-}" ] && [ -z "${FAKE_VIA_SUDO:-}" ]; then
    echo "ERROR: localhost/oxidation:dev not in current-user podman storage." >&2
    exit 2
  fi
  echo "stub build-qcow2 dry-run ok"; exit 0
fi
[ "${FAIL_LEG:-}" != build-qcow2 ] || { echo "stub build-qcow2 failure" >&2; exit 1; }
pub=${OX_QCOW2_SSH_PUBKEY_FILE:?}
fp=$(ssh-keygen -l -E sha256 -f "$pub" | awk '{print $2}')
[ -z "${FAKE_FP_WRONG:-}" ] || fp="SHA256:WRONGWRONGWRONGWRONGWRONGWRONGWRONGWRONG"
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
[ -z "${FAKE_STALE:-}" ] || built=$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%SZ)
cd "$(dirname "$0")/.."
mkdir -p output/qcow2
echo "fake disk $RANDOM $$" > output/qcow2/disk.qcow2
(cd output/qcow2 && sha256sum disk.qcow2 > disk.qcow2.sha256)
{
  echo "image=localhost/oxidation:dev"; echo "image_id=sha256:fakeid"; echo "arch=amd64"
  echo "git_rev=$(git rev-parse HEAD)"; echo "built_utc=$built"; echo "format=qcow2"
  echo "sha256=$(sha256sum output/qcow2/disk.qcow2 | awk '{print $1}')"
  echo "size_bytes=$(stat -c %s output/qcow2/disk.qcow2)"
  echo "ssh_key_embedded=yes"; echo "ssh_key_fingerprint=$fp"; echo "boot_tested=no"
} > output/qcow2/manifest.txt
# Tamper after the manifest was written: hash and size no longer match.
[ -z "${FAKE_HASH_BAD:-}" ] || echo "tampered" >> output/qcow2/disk.qcow2
echo "stub build-qcow2 ok"
STUB
cat > "$tree/scripts/build-iso.sh" <<'STUB'
#!/bin/bash
[ "${FAIL_LEG:-}" != build-iso ] || { echo "stub build-iso failure" >&2; exit 1; }
cd "$(dirname "$0")/.."
mkdir -p output/bootiso
echo "fake iso $RANDOM $$" > output/bootiso/install.iso
(cd output/bootiso && sha256sum install.iso > install.iso.sha256)
{
  echo "image=localhost/oxidation:dev"; echo "image_id=${FAKE_ISO_ID:-sha256:fakeid}"; echo "arch=amd64"
  echo "git_rev=$(git rev-parse HEAD)"; echo "built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "format=anaconda-iso"; echo "mode=default-user"
  echo "sha256=$(sha256sum output/bootiso/install.iso | awk '{print $1}')"
  echo "size_bytes=$(stat -c %s output/bootiso/install.iso)"; echo "boot_tested=no"
} > output/bootiso/manifest.txt
echo "stub build-iso ok"
STUB
chmod +x "$tree"/scripts/*.sh

cat > "$tmp/bin/ssh-keygen" <<'FAKE'
#!/bin/bash
case "$1" in
  -q)
    [ "$#" -eq 9 ] && [ "$8" = -f ] || exit 2
    umask 077
    printf '%s\n' 'dummy-private-key-body' > "${9}"
    printf '%s\n' 'ssh-ed25519 dummy-public-key' > "${9}.pub"
    ;;
  -l)
    grep -qx 'ssh-ed25519 dummy-public-key' "$5" || exit 2
    echo '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA dummy (ED25519)'
    ;;
  *) exit 2 ;;
esac
FAKE
cat > "$tmp/bin/sudo" <<'FAKE'
#!/bin/bash
printf '%s\n' "$*" >> "${FAKE_SUDO_LOG:?}"
[ "${1:-}" != -v ] || exit 0
export FAKE_VIA_SUDO=1
exec "$@"
FAKE
cat > "$tmp/bin/podman" <<'FAKE'
#!/bin/bash
printf '%s\n' "$*" >> "${FAKE_PODMAN_LOG:?}"
case "$1 $2" in
  "image inspect") echo "sha256:fakeid" ;;
  "image exists") ;;
  *) case "$1" in save) echo "fake-image-bytes" ;; load) cat > /dev/null ;; *) exit 99 ;; esac ;;
esac
FAKE
cat > "$tmp/bin/df" <<'FAKE'
#!/bin/bash
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "/dev/fake 100000000 0 ${FAKE_FREE_KB:-100000000} 0% /"
FAKE
printf '#!/bin/bash\nexit 0\n' > "$tmp/bin/qemu-img"
cat > "$tmp/bin/fake-qemu" <<'FAKE'
#!/bin/bash
printf '%s\n' "$$" > "${FAKE_QEMU_ARGS:?}.pid"
printf '%s\n' "$@" > "$FAKE_QEMU_ARGS"
[ -z "${FAKE_QEMU_EXIT:-}" ] || exit "$FAKE_QEMU_EXIT"
[ -z "${FAKE_QEMU_SILENT:-}" ] || exec sleep 30
for a in "$@"; do case "$a" in file:*) echo "login:" >> "${a#file:}" ;; esac; done
exec sleep 30
FAKE
cat > "$tmp/bin/ssh" <<'FAKE'
#!/bin/bash
set -e
printf '%s\n' "$@" > "${FAKE_SSH_ARGS:?}"
key=""; prev=""
for a in "$@"; do [ "$prev" != -i ] || key=$a; prev=$a; done
[ -f "$key" ] || { echo "fake ssh: identity file missing" >&2; exit 255; }
cp "$key" "${FAKE_SSH_KEYCOPY:?}"
cat > "${FAKE_SSH_STDIN:?}"
[ "${FAKE_SSH_MODE:-ok}" != noauth ] || { echo "Permission denied (publickey)." >&2; exit 255; }
if [ "${FAKE_SSH_MODE:-ok}" = change-manifest ]; then
  sed -i 's/^image_id=.*/image_id=sha256:changed/' output/qcow2/manifest.txt
fi
echo "user=oxidation"
echo "id=uid=1000(oxidation) gid=1000(oxidation) groups=1000(oxidation),10(wheel)"
if [ "${FAKE_SSH_MODE:-ok}" = pid1 ]; then echo "pid1=bash"; else echo "pid1=systemd"; fi
if [ "${FAKE_SSH_MODE:-ok}" = nobootc ]; then
  echo "bootc_rc=1"
  echo "bootc_err=error: permission denied reading sysroot"
  echo "bootc_sudo_err=sudo: a password is required"
else echo "bootc_rc=0"; fi
if [ "${FAKE_SSH_MODE:-ok}" = degraded ]; then echo "state=degraded"; else echo "state=running"; fi
echo BOOTC_BEGIN
if [ "${FAKE_SSH_MODE:-ok}" = noimage ]; then
  echo '{"status":{"booted":null}}'
else
  echo '{"status":{"booted":{"image":{"image":{"image":"localhost/oxidation:dev"}}}}}'
fi
echo BOOTC_END
FAKE
cat > "$tmp/bin/git" <<'FAKE'
#!/bin/bash
case "$*" in
  'rev-parse HEAD') echo '0123456789012345678901234567890123456789' ;;
  '--no-optional-locks status --porcelain')
    "$REAL_GIT" diff --name-only
    "$REAL_GIT" ls-files --others --exclude-standard ;;
  *) exec "$REAL_GIT" "$@" ;;
esac
FAKE
chmod +x "$tmp"/bin/*
REAL_GIT=$(command -v git)
export REAL_GIT

# A mktemp that returns a world-readable directory, for the key-dir permission refusal.
real_mktemp=$(command -v mktemp)
mkdir -p "$tmp/loosebin"
cat > "$tmp/loosebin/mktemp" <<FAKE
#!/bin/bash
d=\$("$real_mktemp" "\$@"); chmod 755 "\$d"; echo "\$d"
FAKE
chmod +x "$tmp/loosebin/mktemp"

(
  cd "$tree"
  printf 'output/\n' > .gitignore
  git init -q .
  git add -A
)

export TMPDIR="$tmp/tmpdir" OX_QEMU_BIN="$tmp/bin/fake-qemu"
export OX_SSH_PORT=24322 OX_COCKPIT_PORT=29190 OX_BOOT_POLL=1
export FAKE_SUDO_LOG="$tmp/sudo.log" FAKE_PODMAN_LOG="$tmp/podman.log" FAKE_QEMU_ARGS="$tmp/qemu.args"
export FAKE_QCOW2_LOG="$tmp/qcow2.log"
export FAKE_SSH_ARGS="$tmp/ssh.args" FAKE_SSH_KEYCOPY="$tmp/ssh.key" FAKE_SSH_STDIN="$tmp/ssh.stdin"
unset OX_ISO_BOOT_MARKER OX_ISO_BOOT_TIMEOUT OX_BOOT_SUCCESS_REGEX OX_QEMU_MEMORY OX_QEMU_CPUS OX_OVMF_CODE FAIL_LEG
unset FAKE_ROOTFUL_ONLY FAKE_VIA_SUDO
unset OX_OVMF_VARS_TEMPLATE
export OX_OVMF_CODE="$tmp/OVMF_CODE_4M.fd"
printf 'fake CODE\n' > "$OX_OVMF_CODE"
printf 'fake VARS\n' > "$tmp/OVMF_VARS_4M.fd"

# run <VAR=val>... -- <boot-proof args>: rc in $rc, output in $tmp/out.
rc=0
run() {
  local e=()
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do e+=("$1"); shift; done
  shift
  rc=0
  env PATH="$tmp/bin:$PATH" "${e[@]}" "$tree/scripts/boot-proof.sh" "$@" > "$tmp/out" 2>&1 || rc=$?
}
snapshot() { find "$tmp" -not -path "$tmp/out" -not -path '*/.git/*' | sort | tr '\n' ' '; }
leftover_keydirs() { find "$tmp/tmpdir" -mindepth 1 -maxdepth 1 -name 'ox-boot-proof.*' | wc -l; }
fresh() { rm -rf "$tree/output" "$tmp/sudo.log" "$tmp/podman.log" "$tmp/qcow2.log" "$tmp/qemu.args" "$tmp/qemu.args.pid" "$tmp/ssh.args" "$tmp/ssh.key" "$tmp/ssh.stdin"; }
no_files() { local f; for f in "$@"; do [ ! -e "$f" ] || return 1; done; }
fail_leg() { # <label> <leg>
  chk "$1: exits nonzero" test "$rc" -ne 0
  chk "$1: names leg $2" grep -q "BOOT PROOF FAILED at leg: $2" "$tmp/out"
  chk "$1: no proof record" test ! -e "$tree/output/qcow2/boot-proof.txt"
  chk "$1: key dir removed" test "$(leftover_keydirs)" = 0
  if [ -e "$tree/output/qcow2/manifest.txt" ]; then
    chk "$1: manifest boot_tested=no intact" grep -q '^boot_tested=no$' "$tree/output/qcow2/manifest.txt"
  fi
}

# ---- help / arguments ----
run -- --help
chk "--help prints usage" grep -q 'One-command bootc boot proof' "$tmp/out"
run -- --bogus
chk "unknown argument exits 2" test "$rc" -eq 2

# ---- qcow2 dry-run: plan printed, nothing run or written ----
fresh
before=$(snapshot)
run -- --dry-run
after=$(snapshot)
chk "dry-run exits 0" test "$rc" -eq 0
chk "dry-run wrote nothing" test "$before" = "$after"
chk "dry-run ran no sudo/podman/QEMU/ssh" no_files "$tmp/sudo.log" "$tmp/podman.log" "$tmp/qemu.args" "$tmp/ssh.args"
chk "dry-run created no key dir" test "$(leftover_keydirs)" = 0
for needle in 'leg [0-9]: keygen' 'ssh-keygen -q -t ed25519' 'private 0700 mktemp dir' 'EXIT/INT/TERM/HUP' \
              'sudo podman load' 'sudo -v' 'sudo podman image inspect' 'sudo env OX_QCOW2_SSH_PUBKEY_FILE=<tempdir>/id_ed25519.pub scripts/build-qcow2.sh' \
              'leg [0-9]: verify' 'embedded key fingerprint must equal the throwaway key' \
              'boot-test.sh --check --verify-manifest' 'snapshot=on' \
              'leg [0-9]: ssh-auth' 'IdentitiesOnly=yes' 'BatchMode=yes' 'PasswordAuthentication=no' 'oxidation@127.0.0.1' \
              'bootc status' 'systemctl is-system-running' 'cat /proc/1/comm' 'cleanup: remove the temp key dir' \
              'ONLY if every leg passed' 'boot is unproven'; do
  chk "dry-run plan mentions /$needle/" grep -Eq -- "$needle" "$tmp/out"
done
chk_not "dry-run output has no private key material" grep -Eq 'PRIVATE KEY|BEGIN OPENSSH|-----BEGIN' "$tmp/out"

# ---- dry-run guards ----
(cd "$tree" && echo '# dirty' >> scripts/build-image.sh)
run -- --dry-run
chk "dirty tree refused" test "$rc" -eq 2
chk "dirty tree message" grep -q 'working tree is dirty' "$tmp/out"
run -- --dry-run --allow-dirty
chk "dirty tree allowed with --allow-dirty" test "$rc" -eq 0
(cd "$tree" && git checkout -q -- scripts/build-image.sh)
run -- --dry-run
chk "clean tree accepted again" test "$rc" -eq 0

run FAKE_FREE_KB=1048576 -- --dry-run
chk "low disk refused" test "$rc" -eq 2
chk "low disk message" grep -q 'need >=20 GB' "$tmp/out"
run OX_QEMU_BIN="$tmp/bin/no-such-qemu" -- --dry-run
chk "missing QEMU refused" test "$rc" -eq 2
for p in 0 70000 abc; do
  run OX_SSH_PORT="$p" -- --dry-run
  chk "invalid SSH port '$p' refused" test "$rc" -ne 0
done
run OX_COCKPIT_PORT=24322 -- --dry-run
chk "identical ports refused" test "$rc" -eq 2
python3 -I -c 'import socket,time
s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(); print(s.getsockname()[1], flush=True); time.sleep(120)' > "$tmp/port" &
listener=$!
for _ in $(seq 50); do [ -s "$tmp/port" ] && break; sleep 0.1; done
busy=$(cat "$tmp/port")
run OX_SSH_PORT="$busy" -- --dry-run
chk "occupied SSH port refused" test "$rc" -eq 2
chk "occupied port message" grep -q "port $busy on 127.0.0.1 already accepts" "$tmp/out"
kill "$listener" 2> /dev/null || true

# ---- ISO dry-run: scratch disk only ----
fresh
before=$(snapshot)
run -- --iso --dry-run
chk "ISO dry-run without marker fails closed" test "$rc" -eq 2
chk "ISO marker message" grep -q 'OX_ISO_BOOT_MARKER is not set' "$tmp/out"
run OX_ISO_BOOT_MARKER='(' -- --iso --dry-run
chk "ISO invalid marker regex refused" test "$rc" -eq 2
run OX_ISO_BOOT_MARKER='x*' -- --iso --dry-run
chk "ISO empty-matching marker refused" test "$rc" -eq 2
run OX_ISO_BOOT_MARKER='Anaconda' OX_ISO_BOOT_TIMEOUT=0 -- --iso --dry-run
chk "ISO timeout 0 refused" test "$rc" -eq 2
run OX_ISO_BOOT_MARKER='Anaconda' -- --iso --dry-run
after=$(snapshot)
chk "ISO dry-run exits 0 with a marker" test "$rc" -eq 0
chk "ISO dry-run wrote nothing" test "$before" = "$after"
chk "ISO dry-run ran no sudo/podman/QEMU" no_files "$tmp/sudo.log" "$tmp/podman.log" "$tmp/qemu.args"
chk "ISO plan: two pflash drives and one scratch disk" test "$(grep -o -- '-drive' "$tmp/out" | wc -l)" = 3
chk "ISO plan: read-only CODE and scratch VARS pflash" grep -Fq -- \
  "-drive if=pflash,format=raw,readonly=on,file=$OX_OVMF_CODE -drive if=pflash,format=raw,file=<tempdir>/OVMF_VARS.run.fd" "$tmp/out"
chk "ISO plan: scratch disk in temp dir" grep -q 'file=<tempdir>/scratch.qcow2' "$tmp/out"
chk "ISO plan: ISO as cdrom, no network" grep -Eq -- '-nic none.*-cdrom|-cdrom .*-nic none|-nic none' "$tmp/out"
chk_not "ISO plan never names a host disk or the qcow2 artifact" grep -Eq '/dev/(sd|nvme|vd|disk)|disk\.qcow2' "$tmp/out"
chk "ISO plan states installer-reached-only" grep -q 'installer-reached-only' "$tmp/out"
chk "ISO plan lists the sudo prompt" grep -q 'sudo scripts/build-iso.sh' "$tmp/out"

# ---- qcow2 full run with fakes: success ----
fresh
run -- --timeout 20 --ssh-wait 5
chk "full run exits 0" test "$rc" -eq 0
chk "full run says BOOT PROOF PASSED" grep -q 'BOOT PROOF PASSED' "$tmp/out"
rec=$tree/output/qcow2/boot-proof.txt
chk "proof record written" test -s "$rec"
for k in result git_rev image_id disk_sha256 ssh_key_fingerprint proof_started_utc proof_finished_utc; do
  chk "record has $k" grep -q "^$k=." "$rec"
done
chk "record result=pass" grep -q '^result=pass$' "$rec"
chk "record git_rev is the checkout HEAD" grep -q "^git_rev=$(cd "$tree" && PATH="$tmp/bin:$PATH" git rev-parse HEAD)$" "$rec"
chk "record sha256 matches the artifact" grep -q "^disk_sha256=$(sha256sum "$tree/output/qcow2/disk.qcow2" | awk '{print $1}')$" "$rec"
chk "record fingerprint equals the embedded key's" test "$(sed -n 's/^ssh_key_fingerprint=//p' "$rec")" = "$(sed -n 's/^ssh_key_fingerprint=//p' "$tree/output/qcow2/manifest.txt")"
chk "record carries the bootc excerpt" grep -qx 'booted_image=localhost/oxidation:dev' "$rec"
chk "manifest still boot_tested=no" grep -q '^boot_tested=no$' "$tree/output/qcow2/manifest.txt"
chk "key dir removed after success" test "$(leftover_keydirs)" = 0
cat > "$tmp/sudo.expected" <<'EXPECTED'
-v
podman load
podman image inspect localhost/oxidation:dev --format {{.Id}}
env OX_QCOW2_SSH_PUBKEY_FILE=<public-key> <repo>/scripts/build-qcow2.sh localhost/oxidation:dev
EXPECTED
sed -E "s|$tree/|<repo>/|; s|=${TMPDIR}/ox-boot-proof\.[^/[:space:]]+/id_ed25519\.pub |=<public-key> |" "$tmp/sudo.log" > "$tmp/sudo.actual"
chk "qcow2 host sudo calls match the announced sequence" cmp -s "$tmp/sudo.expected" "$tmp/sudo.actual"
chk "build-qcow2 got only the public key" grep -Eq 'OX_QCOW2_SSH_PUBKEY_FILE=[^ ]*id_ed25519\.pub ' "$tmp/sudo.log"
chk "podman save ran" grep -q '^save ' "$tmp/podman.log"
chk "QEMU drive was snapshot=on" grep -q 'snapshot=on' "$tmp/qemu.args"
for opt in IdentitiesOnly=yes BatchMode=yes PasswordAuthentication=no KbdInteractiveAuthentication=no NumberOfPasswordPrompts=0 GlobalKnownHostsFile=/dev/null IdentityAgent=none; do
  chk "ssh used -o $opt" grep -qx -- "$opt" "$tmp/ssh.args"
done
chk "ssh ignored user config (-F /dev/null)" grep -qx -- '/dev/null' "$tmp/ssh.args"
chk "ssh target is oxidation@127.0.0.1" grep -qx 'oxidation@127.0.0.1' "$tmp/ssh.args"
chk "ssh known_hosts is the throwaway one" grep -Eq '^UserKnownHostsFile=.*/ox-boot-proof\..*/known_hosts$' "$tmp/ssh.args"
chk "ssh identity was the throwaway key (not ~/.ssh)" grep -Eq '/ox-boot-proof\..*/id_ed25519$' "$tmp/ssh.args"
chk "remote script ran id, PID 1, bootc status" grep -q 'bootc status' "$tmp/ssh.stdin"
chk "remote script reads PID 1 and systemd state" grep -q 'proc/1/comm' "$tmp/ssh.stdin"
keybody=dummy-private-key-body
chk "SSH received the dummy private key file" grep -qxF -- "$keybody" "$tmp/ssh.key"
chk_not "private key body never printed" grep -qF -- "$keybody" "$tmp/out"
chk_not "private key body never in the record" grep -qF -- "$keybody" "$rec"
chk_not "private key body never given to sudo/podman" grep -qF -- "$keybody" "$tmp/sudo.log" "$tmp/podman.log"
chk_not "output has no PRIVATE KEY text" grep -q 'PRIVATE KEY' "$tmp/out"
chk "throwaway fingerprint is printed" grep -Eq 'Throwaway key fingerprint: SHA256:' "$tmp/out"
run -- --timeout 20 --ssh-wait 5
chk "rerun passes" test "$rc" -eq 0
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
chk "rerun moved the old record aside, never deleted" bash -c 'ls "$1"/output/qcow2/boot-proof.txt.prev-* > /dev/null' _ "$tree"

# ---- rootful-image mode (CI): image only in rootful storage ----
# Regression, CI run 51201741417: the workflow built rootful-only and
# passed --rootful-image, but the build-qcow2 guard dry-run ran
# unprivileged, queried rootless storage, and refused the present image.
fresh
run -- --rootful-image --dry-run
chk "rootful dry-run exits 0" test "$rc" -eq 0
chk "rootful plan guards against rootful storage" grep -Fq 'scripts/build-qcow2.sh --dry-run localhost/oxidation:dev' "$tmp/out"
chk_not "rootful plan has no rootless save/load" grep -q 'sudo podman load' "$tmp/out"
fresh; run FAKE_ROOTFUL_ONLY=1 -- --rootful-image --timeout 20 --ssh-wait 5
chk "rootful run exits 0" test "$rc" -eq 0
chk "rootful run says BOOT PROOF PASSED" grep -q 'BOOT PROOF PASSED' "$tmp/out"
chk "rootful dry-run guard ran via sudo" grep -qx 'dry-run via_sudo=1 args=--dry-run localhost/oxidation:dev' "$tmp/qcow2.log"
chk "rootful sudo calls include the guard dry-run" grep -Fq 'build-qcow2.sh --dry-run localhost/oxidation:dev' "$tmp/sudo.log"
chk_not "rootful run does no rootless save" grep -q '^save ' "$tmp/podman.log"
chk "rootful proof record written" test -s "$tree/output/qcow2/boot-proof.txt"
fresh; run -- --timeout 20 --ssh-wait 5
chk "default run exits 0" test "$rc" -eq 0
chk "default dry-run guard stays unprivileged" grep -qx 'dry-run via_sudo=0 args=--dry-run localhost/oxidation:dev' "$tmp/qcow2.log"

# ---- qcow2 failures: each names its leg and leaves no record ----
fresh; run FAIL_LEG=build-image -- --timeout 20
fail_leg "build-image failure" build-image
fresh; run FAIL_LEG=build-qcow2 -- --timeout 20
fail_leg "build-qcow2 failure" build-qcow2
fresh; run FAKE_FP_WRONG=1 -- --timeout 20
fail_leg "wrong embedded fingerprint" verify
chk "wrong fingerprint reason shown" grep -q 'not the expected' "$tmp/out"
fresh; run FAKE_STALE=1 -- --timeout 20
fail_leg "stale manifest" verify
chk "stale reason shown" grep -q 'older than 2h' "$tmp/out"
fresh; run FAKE_HASH_BAD=1 -- --timeout 20
fail_leg "hash mismatch" verify
chk "hash mismatch reason shown" grep -q 'sha256 mismatch' "$tmp/out"
fresh; run FAKE_SSH_MODE=change-manifest -- --timeout 20 --ssh-wait 5
fail_leg "manifest changed during the SSH probe" verify
chk "manifest change reason shown" grep -q 'manifest.txt changed during the boot test' "$tmp/out"
fresh; run FAKE_QEMU_SILENT=1 -- --timeout 2
fail_leg "no boot marker" boot-check
fresh; run FAKE_SSH_MODE=noauth -- --timeout 20 --ssh-wait 1
fail_leg "SSH auth refused" ssh-auth
fresh; run FAKE_SSH_MODE=nobootc -- --timeout 20 --ssh-wait 5
fail_leg "bootc status fails in guest" ssh-auth
chk "bootc failure reason shown" grep -q "'bootc status' failed" "$tmp/out"
chk "bootc unprivileged error shown" grep -q 'unprivileged error: error: permission denied' "$tmp/out"
chk "bootc sudo error shown" grep -q 'sudo -n error: sudo: a password is required' "$tmp/out"
fresh; run FAKE_SSH_MODE=noimage -- --timeout 20 --ssh-wait 5
fail_leg "bootc status without a booted image" ssh-auth

fresh; run FAKE_SSH_MODE=pid1 -- --timeout 20 --ssh-wait 5
fail_leg "PID 1 not systemd" ssh-auth
fresh; run FAKE_SSH_MODE=degraded -- --timeout 20 --ssh-wait 5
fail_leg "degraded refused by default" ssh-auth
fresh; run FAKE_SSH_MODE=degraded -- --timeout 20 --ssh-wait 5 --allow-degraded
chk "degraded accepted with --allow-degraded" test "$rc" -eq 0
chk "degraded record states it" grep -q '^state=degraded$' "$tree/output/qcow2/boot-proof.txt"

# ---- key handling ----
fresh; run PATH="$tmp/loosebin:$tmp/bin:$PATH" -- --timeout 20
fail_leg "loose-permission key dir" keygen
chk "loose key dir message" grep -q 'is not private' "$tmp/out"
for sig in TERM HUP; do
  fresh
  env PATH="$tmp/bin:$PATH" FAIL_LEG=hang "$tree/scripts/boot-proof.sh" --timeout 20 > "$tmp/out" 2>&1 &
  bp=$!
  for _ in $(seq 100); do [ "$(leftover_keydirs)" -ge 1 ] && break; sleep 0.1; done
  chk "SIG$sig: key dir existed while running" test "$(leftover_keydirs)" -ge 1
  kill "-$sig" "$bp"
  rc=0; wait "$bp" || rc=$?
  chk "SIG$sig: exits nonzero" test "$rc" -ne 0
  chk "SIG$sig: key dir removed on interrupt" test "$(leftover_keydirs)" = 0
  chk "SIG$sig: no proof record" test ! -e "$tree/output/qcow2/boot-proof.txt"
done

# ---- ISO full run with fakes ----
fresh; run OX_ISO_BOOT_MARKER='login:' OX_ISO_BOOT_TIMEOUT=20 -- --iso
chk "ISO run exits 0" test "$rc" -eq 0
irec=$tree/output/bootiso/boot-proof-iso.txt
chk "ISO record written, installer-reached-only" grep -q '^result=installer-reached-only$' "$irec"
chk "ISO record limits its claim to the marker" grep -q 'Installation completion was not verified' "$irec"
cat > "$tmp/sudo.expected" <<EXPECTED
-v
podman image inspect localhost/oxidation:dev --format {{.Id}}
$tree/scripts/build-iso.sh localhost/oxidation:dev
EXPECTED
chk "ISO host sudo calls match the announced sequence" cmp -s "$tmp/sudo.expected" "$tmp/sudo.log"
chk "ISO QEMU had two pflash drives and one scratch disk" test "$(grep -c '^-drive$' "$tmp/qemu.args")" = 3
chk "ISO QEMU uses read-only CODE pflash" grep -Fxq -- "if=pflash,format=raw,readonly=on,file=$OX_OVMF_CODE" "$tmp/qemu.args"
chk "ISO QEMU uses temporary VARS pflash" grep -Eq '^if=pflash,format=raw,file=.*/ox-boot-proof\.[^/]+/OVMF_VARS\.run\.fd$' "$tmp/qemu.args"
chk "ISO QEMU drive is the scratch disk in a private temp dir" grep -Eq '^file=.*/ox-boot-proof\..*/scratch\.qcow2,format=qcow2,if=virtio$' "$tmp/qemu.args"
arg_pair() { awk -v flag="$1" -v arg="$2" 'previous == flag && $0 == arg { hit=1 } { previous=$0 } END { exit !hit }' "$tmp/qemu.args"; }
chk "ISO QEMU has -nic followed by none" arg_pair -nic none
chk "ISO QEMU has -cdrom followed by the ISO path" arg_pair -cdrom output/bootiso/install.iso
chk_not "ISO success stops QEMU" kill -0 "$(cat "$tmp/qemu.args.pid")" 2>/dev/null
chk "ISO temp dir removed" test "$(leftover_keydirs)" = 0
chk "ISO manifest still boot_tested=no" grep -q '^boot_tested=no$' "$tree/output/bootiso/manifest.txt"
fresh; run OX_ISO_BOOT_MARKER='login:' OX_ISO_BOOT_TIMEOUT=2 FAKE_QEMU_SILENT=1 -- --iso
chk "ISO without marker exits 1" test "$rc" -eq 1
chk "ISO failure names leg" grep -q 'BOOT PROOF FAILED at leg: boot-iso (exit 1)' "$tmp/out"
chk "ISO failure writes no record" test ! -e "$irec"
chk "ISO failure cleans temp dir" test "$(leftover_keydirs)" = 0

chk_not "ISO timeout stops QEMU" kill -0 "$(cat "$tmp/qemu.args.pid")" 2>/dev/null

fresh; run OX_ISO_BOOT_MARKER='login:' FAKE_QEMU_EXIT=7 -- --iso
chk "ISO early QEMU exit fails" test "$rc" -eq 1
chk "ISO early exit reports QEMU status" grep -q 'QEMU exited before installer proof completed (exit 7)' "$tmp/out"
chk "ISO early exit cleans temp dir" test "$(leftover_keydirs)" = 0
chk "ISO early exit writes no record" test ! -e "$irec"

fresh; run OX_ISO_BOOT_MARKER='login:' FAKE_ISO_ID=wrong -- --iso
chk "ISO with mismatched image id fails" test "$rc" -eq 1
chk "ISO mismatched image id fails at verify" grep -q 'BOOT PROOF FAILED at leg: verify (exit 1)' "$tmp/out"
chk "ISO identity mismatch starts no QEMU" test ! -e "$tmp/qemu.args"

fresh
env PATH="$tmp/bin:$PATH" OX_ISO_BOOT_MARKER='login:' FAKE_QEMU_SILENT=1 OX_BOOT_POLL=20 \
  "$tree/scripts/boot-proof.sh" --iso > "$tmp/out" 2>&1 &
bp=$!
for _ in $(seq 100); do [ -s "$tmp/qemu.args" ] && break; sleep 0.1; done
chk "SIGTERM: ISO QEMU started" test -s "$tmp/qemu.args"
kill -TERM "$bp"
rc=0; wait "$bp" || rc=$?
chk "SIGTERM: ISO preserves signal status" test "$rc" -eq 143
chk "SIGTERM: ISO failure names leg and status" grep -q 'BOOT PROOF FAILED at leg: boot-iso (exit 143)' "$tmp/out"
chk "SIGTERM: ISO temp dir removed" test "$(leftover_keydirs)" = 0
chk "SIGTERM: ISO writes no record" test ! -e "$irec"
chk_not "SIGTERM: ISO stops QEMU" kill -0 "$(cat "$tmp/qemu.args.pid")" 2>/dev/null

echo "boot-proof-check: $pass pass, $fail fail (repo: $repo)"
[ "$fail" -eq 0 ]
