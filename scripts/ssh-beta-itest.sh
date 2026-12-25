#!/bin/bash
# Live regression test for oxidation-ssh-beta against the OpenSSH
# client. Builds nothing: point BIN at a built daemon.
#   cargo build -p oxidation-ssh && scripts/ssh-beta-itest.sh
# Exits nonzero on the first failed expectation.
set -u
BIN=${BIN:-$PWD/target/debug/oxidation-ssh-beta}
[ -x "$BIN" ] || { echo "daemon not found at $BIN (build first or set BIN)"; exit 2; }
D=$(mktemp -d /tmp/oxssh-itest.XXXXXX)
PORT=${PORT:-22029}
USER_NAME=$(id -un)
fail() { echo "FAIL: $*"; echo "--- server log ---"; cat "$D/log" 2>/dev/null; exit 1; }
SRV=""
cleanup() { [ -n "$SRV" ] && kill "$SRV" 2>/dev/null; rm -rf "$D"; }
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N '' -f "$D/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$D/user_key"
ssh-keygen -q -t ed25519 -N '' -f "$D/other_key"
ssh-keygen -q -t ed25519 -N '' -f "$D/ca_key"
ssh-keygen -q -t ed25519 -N '' -f "$D/cert_key"
ssh-keygen -q -s "$D/ca_key" -I itest -n "$USER_NAME" -V -5m:+52w -z 2 "$D/cert_key.pub"
ssh-keygen -q -t ed25519 -N '' -f "$D/forced_key"
cp "$D/user_key.pub" "$D/authorized_keys"
printf 'restrict,command="echo forced-ran" %s\n' "$(cat "$D/forced_key.pub")" >> "$D/authorized_keys"
cp "$D/ca_key.pub" "$D/trusted_ca"
chmod 600 "$D/host_key" "$D/authorized_keys"; chmod 644 "$D/trusted_ca"
printf 'admin_user=%s\nhost_key=%s\nauthorized_keys=%s\ntrusted_user_ca_keys=%s\n' \
    "$USER_NAME" "$D/host_key" "$D/authorized_keys" "$D/trusted_ca" > "$D/config"
chmod 600 "$D/config"

"$BIN" check --config "$D/config" >/dev/null || fail "check"
"$BIN" serve --listen 127.0.0.1:"$PORT" --config "$D/config" >"$D/log" 2>&1 &
SRV=$!
sleep 1
SSH=(ssh -p "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

out=$("${SSH[@]}" -i "$D/user_key" "$USER_NAME@127.0.0.1" 'echo hello-beta' 2>/dev/null) \
    || fail "exec"
[ "$out" = "hello-beta" ] || fail "exec output: $out"
"${SSH[@]}" -i "$D/user_key" "$USER_NAME@127.0.0.1" 'exit 7' 2>/dev/null
[ $? -eq 7 ] || fail "exit code propagation"

out=$(printf 'echo pty-works; tty; exit\n' | timeout 10 ssh -tt -p "$PORT" -i "$D/user_key" \
    -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR "$USER_NAME@127.0.0.1" 2>/dev/null | tr -d '\r')
echo "$out" | grep -q 'pty-works' || fail "pty shell output"
echo "$out" | grep -q '/dev/pts/' || fail "pty allocation"

# SFTP paths are chroot-relative to the admin home, so an absolute
# $D path cannot resolve there; upload to a home-relative name.
ADMIN_HOME=$(getent passwd "$USER_NAME" | cut -d: -f6)
echo "put /etc/hostname oxssh-uploaded" | timeout 10 sftp -P "$PORT" -i "$D/user_key" \
    -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -b - "$USER_NAME@127.0.0.1" >/dev/null 2>&1 \
    || fail "sftp upload"
[ -f "$ADMIN_HOME/oxssh-uploaded" ] || fail "sftp uploaded file missing"
rm -f "$ADMIN_HOME/oxssh-uploaded"

# Large put must not truncate (same window-paced input path as
# privsep; 705 KiB put regression, 2026-12-24 bench).
head -c 8388608 /dev/urandom > "$D/big.bin"
printf 'put %s oxssh-big.bin\nget oxssh-big.bin %s\nrm oxssh-big.bin\n' \
    "$D/big.bin" "$D/big.roundtrip" \
    | timeout 30 sftp -P "$PORT" -i "$D/user_key" \
    -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -b - \
    "$USER_NAME@127.0.0.1" >/dev/null 2>&1 || fail "sftp large put/get"
cmp -s "$D/big.bin" "$D/big.roundtrip" || fail "sftp large roundtrip differs"
grep -q 'input_flood' "$D/log" && fail "sftp large put tripped input_flood"

# Slow-consumer exec must throttle, not disconnect (same
# window-paced stdin path as privsep): pipe the same 8 MiB to a
# child that does not read stdin for 3 s. Byte-identical output
# also proves stdin EOF arrives after the half-close (otherwise
# `cat` would hang and hit the timeout).
timeout 30 "${SSH[@]}" -i "$D/user_key" "$USER_NAME@127.0.0.1" 'sleep 3; cat' \
    < "$D/big.bin" > "$D/big.exec-roundtrip" 2>/dev/null \
    || fail "slow-consumer exec"
cmp -s "$D/big.bin" "$D/big.exec-roundtrip" || fail "slow-consumer exec roundtrip differs"
grep -q 'input_flood' "$D/log" && fail "slow-consumer exec tripped input_flood"

# Forwarding must be refused (remote immediately, local on connect).
timeout 8 "${SSH[@]}" -i "$D/user_key" -o ExitOnForwardFailure=yes \
    -R 18099:127.0.0.1:22 -N "$USER_NAME@127.0.0.1" 2>/dev/null \
    && fail "remote forwarding was allowed"

# Password auth must not even be advertised. BatchMode would disable
# the client method and prove nothing, so ask without it and inspect
# the server-advertised method list in the denial.
out=$(ssh -p "$PORT" -o IdentitiesOnly=yes -o BatchMode=no \
    -o PreferredAuthentications=password -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=0 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    "$USER_NAME@127.0.0.1" true 2>&1) && fail "password auth was allowed"
case "$out" in
    *"Permission denied (publickey"*) ;;
    *) fail "password check: unexpected denial: $out" ;;
esac
case "$out" in
    *password*) fail "server advertises password auth: $out" ;;
esac
"${SSH[@]}" -i "$D/other_key" "$USER_NAME@127.0.0.1" true 2>/dev/null \
    && fail "unauthorized key was allowed"

out=$("${SSH[@]}" -i "$D/cert_key" "$USER_NAME@127.0.0.1" 'echo cert-works' 2>/dev/null) \
    || fail "certificate auth"
[ "$out" = "cert-works" ] || fail "certificate output: $out"

out=$("${SSH[@]}" -i "$D/forced_key" "$USER_NAME@127.0.0.1" 'echo client-command' 2>/dev/null) \
    || fail "forced command"
[ "$out" = "forced-ran" ] || fail "forced command output: $out"

# Unknown authorized_keys option poisons the whole file (fail closed).
printf 'environment="X=1" %s\n' "$(cat "$D/user_key.pub")" >> "$D/authorized_keys"
"${SSH[@]}" -i "$D/user_key" "$USER_NAME@127.0.0.1" true 2>/dev/null \
    && fail "poisoned authorized_keys still authenticated"

# Silent systemd-accepted client must be dropped at the auth
# deadline, process included (CodeRabbit PR #15 major: Tokio stdin
# reads were uncancellable blocking-pool work). A real accepted TCP
# socket is passed as stdin/stdout exactly as systemd Accept=yes
# does; the client sends nothing and the daemon must exit on its own
# shortly after auth_timeout_secs=5 (the config minimum), not linger.
cp "$D/user_key.pub" "$D/authorized_keys"; chmod 600 "$D/authorized_keys"
printf 'admin_user=%s\nhost_key=%s\nauthorized_keys=%s\nauth_timeout_secs=5\n' \
    "$USER_NAME" "$D/host_key" "$D/authorized_keys" > "$D/config-silent"
chmod 600 "$D/config-silent"
python3 - "$BIN" "$D/config-silent" "$D/silent-log" <<'PYEOF' || fail "silent systemd-accept client was not dropped at auth deadline"
import socket, subprocess, sys, time
bin_path, config, log_path = sys.argv[1:4]
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
listener.listen(1)
client = socket.create_connection(listener.getsockname())
accepted, _ = listener.accept()
with open(log_path, "wb") as log:
    proc = subprocess.Popen(
        [bin_path, "serve", "--systemd-accept", "--config", config],
        stdin=accepted, stdout=accepted, stderr=log)
    accepted.close()
    started = time.monotonic()
    try:
        proc.wait(timeout=12)
    except subprocess.TimeoutExpired:
        proc.kill()
        print("daemon still alive 12s after silent connect", file=sys.stderr)
        sys.exit(1)
    elapsed = time.monotonic() - started
client.close()
listener.close()
if not 4 <= elapsed <= 9:
    print(f"daemon dropped silent client after {elapsed:.1f}s, expected ~5s auth deadline", file=sys.stderr)
    sys.exit(1)
print(f"silent client dropped in {elapsed:.1f}s")
PYEOF
grep -q "event=auth_timeout" "$D/silent-log" || fail "silent client: no auth_timeout in log"

echo "ssh-beta-itest: all checks passed"
