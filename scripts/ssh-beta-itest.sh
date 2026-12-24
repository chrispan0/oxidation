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
cleanup() { kill "$SRV" 2>/dev/null; rm -rf "$D"; }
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

echo "put /etc/hostname $D/uploaded" | timeout 10 sftp -P "$PORT" -i "$D/user_key" \
    -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR -b - "$USER_NAME@127.0.0.1" >/dev/null 2>&1 \
    || fail "sftp upload"
[ -f "$D/uploaded" ] || fail "sftp uploaded file missing"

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

# Silent systemd-accepted client must be cut at the auth deadline:
# fd 0 is dup'd into a cancellable Tokio TcpStream, so the process
# exits instead of lingering on a blocking stdin read (PR #15 major).
cp "$D/config" "$D/config-silent"
printf 'auth_timeout_secs=5\n' >> "$D/config-silent"
python3 - "$BIN" "$D/config-silent" <<'PYEOF' || fail "silent systemd-accept client not cut at auth deadline"
import socket, subprocess, sys, time
bin_path, config = sys.argv[1], sys.argv[2]
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
client = socket.create_connection(listener.getsockname())
accepted, _ = listener.accept()
proc = subprocess.Popen(
    [bin_path, "serve", "--systemd-accept", "--config", config],
    stdin=accepted, stdout=accepted, stderr=subprocess.PIPE,
)
accepted.close()
client.settimeout(12)
start = time.monotonic()
try:
    while client.recv(4096):
        pass
except socket.timeout:
    proc.kill()
    sys.exit("socket still open 12s after connect (deadline was 5s)")
elapsed = time.monotonic() - start
try:
    rc = proc.wait(timeout=5)
except subprocess.TimeoutExpired:
    proc.kill()
    sys.exit("daemon process lingered after auth deadline")
if not 4 <= elapsed < 11:
    sys.exit(f"disconnect at {elapsed:.1f}s, expected about 5s")
if rc != 0:
    sys.exit(f"daemon exit {rc}: {proc.stderr.read().decode(errors='replace')}")
PYEOF

echo "ssh-beta-itest: all checks passed"
