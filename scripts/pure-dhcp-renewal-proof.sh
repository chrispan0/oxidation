#!/bin/sh
# Proof for the oxidation-net DHCP renewal supervisor.
#
# A fake DHCP server (python3, loopback unicast) hands out 6-second
# leases (T1=2s, T2=4s) and then, per phase:
#   phase 1 (nak):    renew #1 ACK, renew #2 NAK -> supervisor must
#                     drop the lease, re-acquire via DORA, renew again
#                     and exit at --max-renewals 2.
#   phase 2 (rebind): unicast renewals are ignored, so at T2 the
#                     supervisor must broadcast-rebind; the server
#                     ACKs only broadcast-flagged REQUESTs.
# Phase 1 runs with --apply inside a user+net namespace and checks
# the leased address/route actually land on lo and resolv.conf is
# rewritten. No root, no host network touched.
#
# Usage: OX_NETD_BIN=target/release/oxidation-netd \
#          scripts/pure-dhcp-renewal-proof.sh
set -eu

NETD=${OX_NETD_BIN:-target/release/oxidation-netd}
case "$NETD" in
  /*) ;;
  *) NETD=$(pwd)/$NETD ;;
esac
[ -x "$NETD" ] || { echo "netd binary not executable: $NETD" >&2; exit 2; }

if [ "${OX_DHCP_NETNS:-0}" != "1" ]; then
  exec unshare -Urn env OX_DHCP_NETNS=1 OX_NETD_BIN="$NETD" "$0"
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"; kill $(jobs -p) 2>/dev/null || true' EXIT INT TERM
say() { echo "== $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

cat > "$WORK/fake-dhcp.py" <<'PY'
import socket, struct, sys

mode, port = sys.argv[1], int(sys.argv[2])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", port))
sock.settimeout(30)
renewals = 0

def options(pkt):
    opts, pos = {}, 240
    while pos < len(pkt):
        code = pkt[pos]; pos += 1
        if code == 0:
            continue
        if code == 255:
            break
        ln = pkt[pos]; pos += 1
        opts[code] = pkt[pos:pos + ln]; pos += ln
    return opts

def reply(req, kind):
    pkt = bytearray(300)
    pkt[0] = 2; pkt[1] = 1; pkt[2] = 6
    pkt[4:8] = req[4:8]                      # xid
    pkt[16:20] = socket.inet_aton("192.168.7.42")   # yiaddr
    pkt[20:24] = socket.inet_aton("127.0.0.1")      # siaddr
    pkt[28:34] = req[28:34]                  # chaddr
    pkt[236:240] = bytes([99, 130, 83, 99])
    body = b""
    def opt(code, value):
        nonlocal body
        body += bytes([code, len(value)]) + value
    opt(53, bytes([kind]))
    opt(54, socket.inet_aton("127.0.0.1"))
    opt(1, socket.inet_aton("255.255.255.0"))
    opt(3, socket.inet_aton("192.168.7.1"))
    opt(6, socket.inet_aton("192.168.7.1"))
    opt(15, b"lan.example")
    opt(51, struct.pack(">I", 6))            # lease 6s
    opt(58, struct.pack(">I", 2))            # T1 2s
    opt(59, struct.pack(">I", 4))            # T2 4s
    pkt[240:240 + len(body)] = body
    pkt[240 + len(body)] = 255
    return bytes(pkt)

while True:
    data, addr = sock.recvfrom(1500)
    if len(data) < 240:
        continue
    opts = options(data)
    kind = opts.get(53, b"\x00")[0]
    broadcast = bool(data[10] & 0x80)
    ciaddr = socket.inet_ntoa(data[12:16])
    if kind == 1:                            # DISCOVER -> OFFER
        sock.sendto(reply(data, 2), addr)
    elif kind == 3 and ciaddr == "0.0.0.0":  # initial REQUEST -> ACK
        sock.sendto(reply(data, 5), addr)
    elif kind == 3:                          # renew / rebind REQUEST
        renewals += 1
        print(f"server: renewal #{renewals} broadcast={broadcast}", flush=True)
        if mode == "nak" and renewals == 2:
            sock.sendto(reply(data, 6), addr)          # NAK
        elif mode == "rebind" and not broadcast:
            pass                                       # ignore unicast
        else:
            sock.sendto(reply(data, 5), addr)          # ACK
PY

ip link set lo up

say "phase 1: renew ACK, renew NAK -> reacquire, renew ACK (--apply in netns)"
python3 "$WORK/fake-dhcp.py" nak 16767 > "$WORK/server1.log" 2>&1 &
sleep 0.5
timeout 30 "$NETD" dhcp --iface lo \
  --server 127.0.0.1:16767 --bind 127.0.0.1:16868 \
  --supervise --max-renewals 2 --apply \
  --resolv-conf "$WORK/resolv.conf" | tee "$WORK/phase1.log"
kill %1 2>/dev/null || true
grep -q "event=acquired" "$WORK/phase1.log" || fail "no acquire event"
grep -q "event=renewed" "$WORK/phase1.log" || fail "no renew event"
grep -q "event=naked" "$WORK/phase1.log" || fail "NAK not handled"
grep -q "event=reacquired" "$WORK/phase1.log" || fail "no reacquire after NAK"
grep -q "event=supervise_done renewals=2" "$WORK/phase1.log" \
  || fail "supervisor did not finish at max-renewals"
ip addr show dev lo | grep -q "192.168.7.42/24" \
  || fail "leased address not applied to lo"
ip route show default | grep -q "192.168.7.1" \
  || fail "default route not applied"
grep -q "nameserver 192.168.7.1" "$WORK/resolv.conf" \
  || fail "resolv.conf not written from lease"
echo "phase 1 ok: address/route/resolv.conf applied, NAK reacquired"

say "phase 2: unicast renew ignored -> broadcast rebind at T2"
python3 "$WORK/fake-dhcp.py" rebind 16768 > "$WORK/server2.log" 2>&1 &
sleep 0.5
timeout 30 "$NETD" dhcp --iface lo \
  --server 127.0.0.1:16768 --bind 127.0.0.1:16869 \
  --supervise --max-renewals 1 | tee "$WORK/phase2.log"
kill %1 2>/dev/null || true
grep -q "event=renew_failed" "$WORK/phase2.log" \
  || fail "ignored unicast renew should log renew_failed"
grep -q "event=rebound" "$WORK/phase2.log" || fail "no broadcast rebind"
grep -q "broadcast=True" "$WORK/server2.log" \
  || fail "server never saw a broadcast-flagged REQUEST"
echo "phase 2 ok: T2 broadcast rebind"

echo "PASS: oxidation-net DHCP renewal supervisor (netns proof)"
