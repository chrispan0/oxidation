#!/bin/sh
# Netns proof for the oxidation-guard direct nfnetlink backend.
#
# Proves, in a throwaway user+net namespace (no root, no host
# firewall touched):
#   1. `apply` loads the default-deny policy with no `nft` binary
#      executed by the guard (the backend is hand-encoded nfnetlink;
#      `nft` here is only the independent read-back oracle).
#   2. Kernel state matches the rendered ruleset applied by `nft`
#      itself, modulo nft's decompiler spelling for payload matches
#      it has no datatype userdata for (meta l4proto tcp th dport 22
#      vs tcp dport 22 — same expressions, different printout).
#   3. Packet behaviour across a veth pair: TCP 22 open, TCP 23
#      rejected, ICMP echo answered.
#   4. ssh_sources + extra ports config applies; re-apply is an
#      atomic replace; status reads back over nfnetlink; remove is
#      idempotent and status then reports not-loaded.
#
# Usage: OX_GUARD_BIN=target/release/oxidation-guard \
#          scripts/pure-guard-netns-proof.sh
set -eu

GUARD=${OX_GUARD_BIN:-target/release/oxidation-guard}
case "$GUARD" in
  /*) ;;
  *) GUARD=$(pwd)/$GUARD ;;
esac
[ -x "$GUARD" ] || { echo "guard binary not executable: $GUARD" >&2; exit 2; }
command -v nft >/dev/null || { echo "nft needed as read-back oracle" >&2; exit 2; }

if [ "${OX_GUARD_NETNS:-0}" != "1" ]; then
  exec unshare -Urnm env OX_GUARD_NETNS=1 OX_GUARD_BIN="$GUARD" "$0"
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"; ip netns del peer 2>/dev/null || true' EXIT INT TERM
say() { echo "== $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

ip link set lo up

say "apply default policy via nfnetlink"
"$GUARD" check --config /nonexistent
"$GUARD" apply --config /nonexistent
"$GUARD" status | tee "$WORK/status.txt"
grep -q "chains \[input, forward, output\]" "$WORK/status.txt" \
  || fail "status does not report the three chains"
nft list table inet oxidation_guard > "$WORK/via-nfnetlink.txt"

say "diff kernel state against rendered ruleset applied by nft"
"$GUARD" render --config /nonexistent > "$WORK/rendered.nft"
"$GUARD" remove
nft -f "$WORK/rendered.nft"
nft list table inet oxidation_guard > "$WORK/via-nft.txt"
# Normalize only decompiler spelling, never policy: strip the
# meta/payload print forms back to the rendered match names.
normalize() {
  sed -e 's/meta l4proto tcp th dport/tcp dport/g' \
      -e 's/meta l4proto udp th dport/udp dport/g' \
      -e 's/meta l4proto udp @th,0,32 0x430044/udp sport 67 udp dport 68/' \
      -e 's/meta nfproto ipv4 meta l4proto icmp @th,0,8/icmp type/g' \
      -e 's/icmp type { 0x3, 0xb, 0xc }/icmp type { destination-unreachable, time-exceeded, parameter-problem }/' \
      -e 's/meta nfproto ipv6 meta l4proto ipv6-icmp @th,0,8/icmpv6 type/g' \
      -e 's/icmpv6 type { 0x1, 0x2, 0x3, 0x4, 0x82, 0x86, 0x87, 0x88 }/icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, mld-listener-query, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }/' \
      -e 's/icmp type 0x8/icmp type echo-request/' \
      -e 's/icmpv6 type 0x80/icmpv6 type echo-request/' \
      -e 's/meta nfproto ipv4 update/update/' \
      -e 's/meta nfproto ipv6 update/update/' \
      -e 's/{ @nh,96,32 /{ ip saddr /' \
      -e 's/{ @nh,64,128 /{ ip6 saddr /' \
      "$1"
}
normalize "$WORK/via-nfnetlink.txt" > "$WORK/via-nfnetlink.norm"
normalize "$WORK/via-nft.txt" > "$WORK/via-nft.norm"
if ! diff -u "$WORK/via-nft.norm" "$WORK/via-nfnetlink.norm"; then
  fail "nfnetlink kernel state differs from rendered ruleset"
fi
echo "kernel state matches rendered policy (normalized spelling)"

say "packet behaviour across veth (22 open, 23 rejected, ping ok)"
"$GUARD" apply --config /nonexistent
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns 2>/dev/null || true
ip netns add peer
ip link add veth0 type veth peer name veth1
ip link set veth1 netns peer
ip addr add 10.99.0.1/24 dev veth0
ip link set veth0 up
ip netns exec peer sh -c \
  'ip addr add 10.99.0.2/24 dev veth1; ip link set veth1 up; ip link set lo up'
python3 - <<'PY' &
import socket, threading, time
for port in (22, 23):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(5)
    threading.Thread(target=lambda s=s: [s.accept() for _ in iter(int, 1)],
                     daemon=True).start()
time.sleep(60)
PY
LISTENER=$!
sleep 1
ip netns exec peer timeout 3 bash -c 'echo > /dev/tcp/10.99.0.1/22' \
  || fail "TCP 22 should be open through the guard"
echo "TCP 22 open"
if ip netns exec peer timeout 3 bash -c 'echo > /dev/tcp/10.99.0.1/23' 2>/dev/null; then
  fail "TCP 23 should be rejected by the guard"
fi
echo "TCP 23 rejected"
ip netns exec peer ping -c1 -W2 10.99.0.1 >/dev/null \
  || fail "ICMP echo should be answered"
echo "ICMP echo answered"
kill "$LISTENER" 2>/dev/null || true

say "ssh_sources + extra ports, re-apply, remove"
cat > "$WORK/full.conf" <<'EOF'
allow_tcp=22,9091,9092
allow_udp=53,123
ssh_sources=192.0.2.0/24,198.51.100.0/25,2001:db8::/32,2001:db9::/32
web_sources=192.168.1.0/24
EOF
"$GUARD" apply --config "$WORK/full.conf"
"$GUARD" apply --config "$WORK/full.conf"
nft list table inet oxidation_guard > "$WORK/full.txt"
# nft prints nfnetlink-loaded addresses as hex payload matches
# on some versions (0xc0000200/24), dotted on others.
grep -qE "192\.0\.2\.0/24|0xc0000200/24" "$WORK/full.txt" || fail "v4 ssh source missing"
grep -qE "2001:db8::/32|0x20010db8" "$WORK/full.txt" || fail "v6 ssh source missing"
grep -q "9091" "$WORK/full.txt" || fail "web tcp port missing"
grep -qE "192\.168\.1\.0/24|0xc0a80100/24" "$WORK/full.txt" || fail "web LAN source missing"
grep -q "web_rate4" "$WORK/full.txt" || fail "web rate meter missing"
"$GUARD" status
"$GUARD" remove
"$GUARD" remove
if "$GUARD" status 2>/dev/null; then
  fail "status should fail after remove"
fi
echo "status after remove correctly reports not-loaded"

say "ssh_rate_exempt_sources accepted before the meter"
cat > "$WORK/exempt.conf" <<'EOF'
ssh_sources=10.99.0.0/24
ssh_rate=10
ssh_rate_exempt_sources=10.99.0.2/32
EOF
"$GUARD" apply --config "$WORK/exempt.conf"
nft list table inet oxidation_guard > "$WORK/exempt.txt"
grep -qE "10\.99\.0\.2|0xa630002" "$WORK/exempt.txt" || fail "exempt source missing"
exempt_line=$(grep -nE "10\.99\.0\.2|0xa630002" "$WORK/exempt.txt" | head -1 | cut -d: -f1)
meter_line=$(grep -n "ssh_rate4" "$WORK/exempt.txt" | tail -1 | cut -d: -f1)
[ "$exempt_line" -lt "$meter_line" ] \
  || fail "exempt accept must precede meter rule"
"$GUARD" remove
echo "exempt source accepted before meter (line $exempt_line < $meter_line)"

echo "PASS: oxidation-guard nfnetlink backend (netns proof)"
