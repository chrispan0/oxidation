#!/usr/bin/env bash
# Oxidation Pure network/SSH/firewall live proof.
#
# Exercises, end to end on loopback / in a throwaway net namespace:
#   1. russh daemon in profile=pure: key login, exec, native SFTP
#      put/get, per-source penalty ban, hash-chained audit verify.
#   2. DHCPv4 DORA against a scripted server (unicast test mode).
#   3. DNS stub resolver against a scripted server.
#   4. oxidation-guard default-deny ruleset: render + kernel check
#      + apply + dump inside `unshare -rn` (no host changes).
#   5. rtnetlink link/address/route apply inside the same namespace.
#
# Nothing here touches the host network configuration. Requires:
# cargo-built debug binaries (built by this script), ssh/sftp client,
# python3, nft, unshare, ip (proof inspection only).
set -euo pipefail
cd "$(dirname "$0")/.."

WORK="$(mktemp -d /tmp/oxidation-pure-proof.XXXXXX)"
SSH_PORT=22022
cleanup() {
    kill "${DAEMON_PID:-}" "${DHCP_PID:-}" "${DNS_PID:-}" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "== build =="
nice -n 15 cargo build -j 4 -p oxidation-ssh -p oxidation-net -p oxidation-guard 2>&1 | tail -1
SSH_BIN=target/debug/oxidation-ssh-beta
NET_BIN=target/debug/oxidation-netd
GUARD_BIN=target/debug/oxidation-guard

echo "== ssh: pure profile setup =="
ssh-keygen -q -t ed25519 -N '' -f "$WORK/host_key"
ssh-keygen -q -t ed25519 -N '' -f "$WORK/user_key"
ssh-keygen -q -t ed25519 -N '' -f "$WORK/bad_key"
cp "$WORK/user_key.pub" "$WORK/authorized_keys"
chmod 600 "$WORK/host_key" "$WORK/authorized_keys"
cat > "$WORK/config" <<EOF
admin_user=$(id -un)
profile=pure
host_key=$WORK/host_key
authorized_keys=$WORK/authorized_keys
audit_log=$WORK/audit.log
penalty_threshold=3
penalty_base_ban_secs=30
EOF
chmod 600 "$WORK/config"
"$SSH_BIN" check --config "$WORK/config"

"$SSH_BIN" serve --listen "127.0.0.1:$SSH_PORT" --config "$WORK/config" \
    >"$WORK/daemon.log" 2>&1 &
DAEMON_PID=$!
sleep 1
SSH_OPTS=(-p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o BatchMode=yes -o ConnectTimeout=5 -o LogLevel=ERROR)

echo "== ssh: key login + exec =="
ssh "${SSH_OPTS[@]}" -i "$WORK/user_key" "$(id -un)@127.0.0.1" \
    'echo pure-ssh-login-ok; id -un'

echo "== sftp: native put/get =="
echo "oxidation pure sftp proof" > "$WORK/upload.txt"
sftp -P "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -i "$WORK/user_key" "$(id -un)@127.0.0.1" <<EOF
put $WORK/upload.txt pure-proof-upload.txt
get pure-proof-upload.txt $WORK/download.txt
rm pure-proof-upload.txt
EOF
diff "$WORK/upload.txt" "$WORK/download.txt" && echo "sftp roundtrip OK"

echo "== ssh: penalty ban after repeated bad keys =="
for _attempt in 1 2 3; do
    ssh "${SSH_OPTS[@]}" -i "$WORK/bad_key" "$(id -un)@127.0.0.1" true 2>/dev/null || true
done
if ssh "${SSH_OPTS[@]}" -i "$WORK/user_key" "$(id -un)@127.0.0.1" true 2>/dev/null; then
    echo "FAIL: good key accepted during penalty ban" >&2
    exit 1
fi
echo "penalty ban OK (good key refused while source banned)"
grep -E "penalty_ban|penalty_refused" "$WORK/daemon.log" | head -3

echo "== audit: hash chain verify =="
"$SSH_BIN" verify-audit "$WORK/audit.log"
kill "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=""

echo "== dhcp: DORA against scripted server =="
python3 - "$WORK" <<'PY' &
import socket, struct, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 6767))
sock.settimeout(30)
while True:
    try:
        data, addr = sock.recvfrom(1500)
    except socket.timeout:
        break
    xid, chaddr = data[4:8], data[28:34]
    # message type option (53) in request
    msg = None
    pos = 240
    while pos < len(data):
        code = data[pos]; pos += 1
        if code == 0: continue
        if code == 255: break
        ln = data[pos]; pos += 1
        if code == 53: msg = data[pos]
        pos += ln
    reply_type = 2 if msg == 1 else 5  # OFFER / ACK
    pkt = bytearray(300)
    pkt[0] = 2; pkt[1] = 1; pkt[2] = 6
    pkt[4:8] = xid
    pkt[16:20] = bytes([192, 168, 7, 42])   # yiaddr
    pkt[20:24] = bytes([192, 168, 7, 1])    # siaddr
    pkt[28:34] = chaddr
    pkt[236:240] = bytes([99, 130, 83, 99])
    opts = b""
    opts += bytes([53, 1, reply_type])
    opts += bytes([54, 4, 192, 168, 7, 1])
    opts += bytes([1, 4, 255, 255, 255, 0])
    opts += bytes([3, 4, 192, 168, 7, 1])
    opts += bytes([6, 8, 192, 168, 7, 1, 1, 1, 1, 1])
    opts += bytes([15, 11]) + b"lan.example"
    opts += bytes([51, 4]) + struct.pack(">I", 7200)
    opts += bytes([255])
    pkt[240:240 + len(opts)] = opts
    sock.sendto(bytes(pkt), addr)
PY
DHCP_PID=$!
sleep 0.5
"$NET_BIN" dhcp --iface lo --server 127.0.0.1:6767 --bind 127.0.0.1:6868 \
    --hostname pure-proof --resolv-conf "$WORK/resolv.conf"
cat "$WORK/resolv.conf"
kill "$DHCP_PID" 2>/dev/null || true
DHCP_PID=""

echo "== dns: stub resolver against scripted server =="
python3 - <<'PY' &
import socket, struct
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 53535))
sock.settimeout(30)
try:
    data, addr = sock.recvfrom(1232)
except socket.timeout:
    raise SystemExit
qid = data[:2]
question = data[12:]
header = qid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
answer = bytes([0xC0, 0x0C]) + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([192, 0, 2, 1])
sock.sendto(header + question + answer, addr)
PY
DNS_PID=$!
sleep 0.5
"$NET_BIN" dns example.com --server 127.0.0.1:53535 --type A
kill "$DNS_PID" 2>/dev/null || true
DNS_PID=""
echo "-- live DNS query (best effort, needs egress) --"
timeout 10 "$NET_BIN" dns oxidation.me --server 1.1.1.1 --type A || echo "live DNS skipped/failed (no egress?)"

echo "== guard + rtnetlink inside throwaway net namespace =="
cat > "$WORK/guard.conf" <<EOF
allow_tcp=22,80,443
EOF
cat > "$WORK/guard-sources.conf" <<EOF
allow_tcp=22
ssh_sources=192.0.2.0/24,2001:db8::/32
EOF
"$GUARD_BIN" render --config "$WORK/guard.conf"
unshare -rn bash -euo pipefail -c "
    '$GUARD_BIN' check --config '$WORK/guard.conf'
    '$GUARD_BIN' check --config '$WORK/guard-sources.conf'
    '$GUARD_BIN' apply --config '$WORK/guard.conf'
    echo '-- ruleset dump --'
    nft list ruleset
    echo '-- rtnetlink apply --'
    '$NET_BIN' link-apply --iface lo --address 192.168.7.42/24 --gateway 192.168.7.1
    ip -brief addr show lo
    ip route show
"

echo "== proof complete =="
