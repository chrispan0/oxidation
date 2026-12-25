#!/bin/bash
# shellcheck disable=SC2016 # remote command single-quoted on purpose
# Live privilege-separation proof for oxidation-ssh-beta --privsep.
# Builds nothing: point BIN at a built daemon.
#   cargo build -p oxidation-ssh && scripts/ssh-privsep-itest.sh
#
# Runs the real root monitor inside a user namespace
# (unshare --map-auto --map-root-user) so the uid drops are real
# without needing root on the host: monitor uid 0, pre-auth worker
# uid 65534 (nobody), session uid 1000 (admin). A fake /etc/passwd,
# /etc/group and /etc/shells are bind-mounted inside the namespace
# and the admin home is a temp dir chowned to 1000 inside it.
# Exits nonzero on the first failed expectation.
set -u
BIN=${BIN:-$PWD/target/debug/oxidation-ssh-beta}
[ -x "$BIN" ] || { echo "daemon not found at $BIN (build first or set BIN)"; exit 2; }
command -v unshare >/dev/null || { echo "unshare not found"; exit 2; }
D=$(mktemp -d "${TMPDIR:-/tmp}/oxssh-privsep.XXXXXX")
PORT=${PORT:-22031}
ADMIN=oxadmin
fail() { echo "FAIL: $*"; echo "--- server log ---"; cat "$D/log" 2>/dev/null; exit 1; }
SRV=""
cleanup() {
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    # Home files are chowned to a mapped subuid inside the
    # namespace; remove them from inside a namespace too.
    unshare --user --map-auto --map-root-user rm -rf "$D" 2>/dev/null || rm -rf "$D"
}
trap cleanup EXIT

mkdir -p "$D/home/.ssh" "$D/etc"
# The worker (nobody) must be able to exec the daemon binary and
# traverse to it; a home-directory build path is not traversable.
# Config/host key stay 0600 root-owned inside the namespace.
chmod 755 "$D"
cp "$BIN" "$D/oxidation-ssh-beta"
chmod 755 "$D/oxidation-ssh-beta"
BIN="$D/oxidation-ssh-beta"
ssh-keygen -q -t ed25519 -N '' -f "$D/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$D/user_key"
ssh-keygen -q -t ed25519 -N '' -f "$D/other_key"
ssh-keygen -q -t ed25519 -N '' -f "$D/forced_key"
cp "$D/user_key.pub" "$D/home/.ssh/authorized_keys"
printf 'restrict,command="echo forced-ran; id -u" %s\n' \
    "$(cat "$D/forced_key.pub")" >> "$D/home/.ssh/authorized_keys"
chmod 600 "$D/host_key" "$D/home/.ssh/authorized_keys"
cat > "$D/etc/passwd" <<EOF
root:x:0:0:root:/root:/bin/bash
$ADMIN:x:1000:1000:Oxidation admin:$D/home:/bin/bash
nobody:x:65534:65534:Kernel Overflow User:/nonexistent:/usr/sbin/nologin
EOF
cat > "$D/etc/group" <<EOF
root:x:0:
$ADMIN:x:1000:
nogroup:x:65534:
EOF
printf '/bin/bash\n/bin/sh\n' > "$D/etc/shells"
printf 'admin_user=%s\nhost_key=%s\nauthorized_keys=%s\nprofile=pure\n' \
    "$ADMIN" "$D/host_key" "$D/home/.ssh/authorized_keys" > "$D/config"
chmod 600 "$D/config"

# Inside the namespace: bind the fake account files, chown the
# admin home to 1000 (a mapped subuid outside), then exec the
# monitor as namespace root. The config/host key stay owned by
# the invoking user outside, which is root inside.
cat > "$D/run-monitor.sh" <<EOF
#!/bin/bash
set -e
mount --bind "$D/etc/passwd" /etc/passwd
mount --bind "$D/etc/group" /etc/group
mount --bind "$D/etc/shells" /etc/shells
chown -R 1000:1000 "$D/home"
exec "$BIN" serve --privsep --listen 127.0.0.1:$PORT --config "$D/config"
EOF
chmod +x "$D/run-monitor.sh"
unshare --user --map-auto --map-root-user --mount "$D/run-monitor.sh" \
    >"$D/log" 2>&1 &
SRV=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
    grep -q 'privsep_monitor' "$D/log" 2>/dev/null && break
    sleep 0.5
done
grep -q 'monitor_uid=0' "$D/log" || fail "monitor is not namespace root"
grep -q 'worker=nobody(65534)' "$D/log" || fail "worker account is not nobody"
grep -q 'session_user=oxadmin(1000)' "$D/log" || fail "session user is not the admin"

SSH=(ssh -p "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

# Session runs as the admin uid, with the monitor-built environment.
out=$("${SSH[@]}" -i "$D/user_key" "$ADMIN@127.0.0.1" \
    'id -u; id -un; echo "HOME=$HOME USER=$USER"' 2>/dev/null) \
    || fail "exec as admin"
[ "$out" = "1000
$ADMIN
HOME=$D/home USER=$ADMIN" ] || fail "session identity/env: $out"

# The session (admin) cannot read the monitor's host key or config.
"${SSH[@]}" -i "$D/user_key" "$ADMIN@127.0.0.1" "cat $D/host_key" >/dev/null 2>&1 \
    && fail "session could read the host key file"
"${SSH[@]}" -i "$D/user_key" "$ADMIN@127.0.0.1" "cat $D/config" >/dev/null 2>&1 \
    && fail "session could read the monitor config"

# Unauthorized key is rejected by the monitor.
"${SSH[@]}" -i "$D/other_key" "$ADMIN@127.0.0.1" true 2>/dev/null \
    && fail "unauthorized key was allowed"

# Forced command from authorized_keys is enforced by the monitor,
# still as the admin uid.
out=$("${SSH[@]}" -i "$D/forced_key" "$ADMIN@127.0.0.1" 'echo not-this' 2>/dev/null) \
    || fail "forced command exec"
[ "$out" = "forced-ran
1000" ] || fail "forced command output: $out"

# PTY shell works through the session helper.
out=$(printf 'echo pty-works; id -u; exit\n' | timeout 10 ssh -tt -p "$PORT" \
    -i "$D/user_key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$ADMIN@127.0.0.1" \
    2>/dev/null | tr -d '\r')
echo "$out" | grep -q 'pty-works' || fail "pty shell output: $out"
echo "$out" | grep -q '^1000$' || fail "pty session uid: $out"

# SFTP runs in the helper as the admin: upload lands in the home.
echo "put /etc/hostname uploaded" | timeout 10 sftp -P "$PORT" \
    -i "$D/user_key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -b - \
    "$ADMIN@127.0.0.1" >/dev/null 2>&1 || fail "sftp upload"
[ -f "$D/home/uploaded" ] || fail "sftp uploaded file missing"

# Large put must not truncate: input is paced by the SSH receive
# window, so a client faster than the helper/disk is throttled,
# not disconnected for outrunning a fixed budget (705 KiB put,
# 2026-12-24 bench). Round-trip 8 MiB and compare bytes.
head -c 8388608 /dev/urandom > "$D/big.bin"
printf 'put %s big.bin\nget big.bin %s\n' "$D/big.bin" "$D/big.roundtrip" \
    | timeout 30 sftp -P "$PORT" \
    -i "$D/user_key" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -b - \
    "$ADMIN@127.0.0.1" >/dev/null 2>&1 || fail "sftp large put/get"
cmp -s "$D/big.bin" "$D/big.roundtrip" || fail "sftp large roundtrip differs"
grep -q 'input_flood' "$D/log" && fail "sftp large put tripped input_flood"

# Slow-consumer exec must throttle, not disconnect: pipe the same
# 8 MiB to a child that does not read stdin for 3 s. The receive
# window paces the client until `cat` drains; byte-identical
# output also proves stdin EOF arrives after the half-close
# (otherwise `cat` would hang and hit the timeout).
timeout 30 "${SSH[@]}" -i "$D/user_key" "$ADMIN@127.0.0.1" 'sleep 3; cat' \
    < "$D/big.bin" > "$D/big.exec-roundtrip" 2>/dev/null \
    || fail "slow-consumer exec"
cmp -s "$D/big.bin" "$D/big.exec-roundtrip" || fail "slow-consumer exec roundtrip differs"
grep -q 'input_flood' "$D/log" && fail "slow-consumer exec tripped input_flood"

# Worker/session uid evidence in the monitor log.
grep -q 'worker_uid=65534' "$D/log" || fail "worker did not run as nobody"
grep -q 'privsep_session .*uid=1000' "$D/log" || fail "session helper did not run as admin"
grep -q 'auth_accept .*via=privsep-monitor' "$D/log" || fail "monitor auth audit missing"
# The shell session itself stays unconfined (the helper
# sandboxes only itself, after spawning the shell): reading a
# system file and exec'ing outside the home still work.
out=$("${SSH[@]}" -i "$D/user_key" "$ADMIN@127.0.0.1" \
    'cat /etc/hostname >/dev/null && echo shell-unconfined' 2>/dev/null) \
    || fail "shell-unconfined exec"
[ "$out" = "shell-unconfined" ] || fail "shell appears confined: $out"

# Worker sandbox enforced before serving (Landlock + seccomp).
grep -q 'privsep_worker_sandbox .*landlock=fully_enforced seccomp_syscalls=' "$D/log" \
    || fail "worker sandbox not enforced"
# Session helper sandboxes enforced per kind: SFTP home-only,
# PTY and piped helper-proxy (shell unconfined, helper confined).
grep -q 'privsep_session_sandbox kind=sftp profile=sftp landlock=fully_enforced seccomp_syscalls=' "$D/log" \
    || fail "sftp helper sandbox not enforced"
grep -q 'privsep_session_sandbox kind=pty profile=helper-proxy landlock=fully_enforced seccomp_syscalls=' "$D/log" \
    || fail "pty helper sandbox not enforced"
grep -q 'privsep_session_sandbox kind=piped profile=helper-proxy landlock=fully_enforced seccomp_syscalls=' "$D/log" \
    || fail "piped helper sandbox not enforced"

echo "privsep itest OK: monitor uid 0, worker uid 65534 (landlock+seccomp), session uid 1000 (helper sandboxed, shell unconfined)"
