#!/bin/bash
# Oxidation Pure alpha: bridge/veth + nft guard proof with direct youki.
# Rootful, isolated subnet, no NAT, no host default-route change.
# Guard rules match only the proof bridge, so Docker/Podman forwarding
# on the host is untouched. Everything is removed on exit.
set -u
cd "$(dirname "$0")" || exit 1
BR=oxbr0; SUBNET=10.99.77; TABLE=oxguard
cleanup() {
  sudo -n nft delete table inet "$TABLE" 2>/dev/null
  for ns in oxa oxb; do sudo -n ip netns del "$ns" 2>/dev/null; done
  sudo -n ip link del "$BR" 2>/dev/null
  echo "cleanup: bridge/netns/nft removed: $(ip link show "$BR" 2>&1 | head -1)"
}
trap cleanup EXIT
ip route | grep -q "$SUBNET" && { echo "ABORT subnet $SUBNET already routed"; exit 2; }

sudo -n ip link add "$BR" type bridge
sudo -n ip addr add "$SUBNET.1/24" dev "$BR"
sudo -n ip link set "$BR" up
for pair in "oxa 2" "oxb 3"; do
  # shellcheck disable=SC2086 # pair is a fixed two-word literal
  set -- $pair; ns=$1; octet=$2
  sudo -n ip netns add "$ns"
  sudo -n ip link add veth-"$ns" type veth peer name eth0 netns "$ns"
  sudo -n ip link set veth-"$ns" master "$BR" up
  sudo -n ip -n "$ns" addr add "$SUBNET.$octet/24" dev eth0
  sudo -n ip -n "$ns" link set eth0 up
  sudo -n ip -n "$ns" link set lo up
  sudo -n ip -n "$ns" route add default via "$SUBNET.1"
done

# Guard: containers may talk to each other + gateway; no egress off-bridge,
# no unsolicited inbound from off-bridge. Counters prove hits.
sudo -n nft add table inet "$TABLE"
sudo -n nft add chain inet "$TABLE" forward '{ type filter hook forward priority -10; policy accept; }'
sudo -n nft add rule inet "$TABLE" forward iifname "$BR" oifname != "$BR" counter drop
sudo -n nft add rule inet "$TABLE" forward iifname != "$BR" oifname "$BR" ct state != established,related counter drop
# INPUT guard: forward rules do not protect the host itself. Containers may
# reach only declared gateway services; every other host address is dropped.
sudo -n nft add chain inet "$TABLE" input '{ type filter hook input priority -10; policy accept; }'
sudo -n nft add rule inet "$TABLE" input iifname "$BR" ip daddr $SUBNET.1 udp dport 53 counter accept
sudo -n nft add rule inet "$TABLE" input iifname "$BR" ip daddr $SUBNET.1 icmp type echo-request counter accept
sudo -n nft add rule inet "$TABLE" input iifname "$BR" counter drop
echo "== nft guard =="; sudo -n nft list table inet "$TABLE"

run_in() { # netns-name, shell-cmd
  python3 - "$1" "$2" <<'PY'
import json, copy, sys
cfg = json.load(open("bundle/config.json"))
cfg["process"]["terminal"] = False
cfg["process"]["args"] = ["/bin/sh", "-c", sys.argv[2]]
cfg["linux"]["namespaces"] = [n for n in cfg["linux"]["namespaces"] if n["type"] not in ("user", "network")]
cfg["linux"]["namespaces"].append({"type": "network", "path": f"/run/netns/{sys.argv[1]}"})
cfg["linux"].pop("uidMappings", None); cfg["linux"].pop("gidMappings", None)
for k in ("bounding","effective","permitted"):
    if "CAP_NET_RAW" not in cfg["process"]["capabilities"][k]:
        cfg["process"]["capabilities"][k].append("CAP_NET_RAW")
with open("/usr/share/containers/seccomp.json") as f:
    cfg["linux"]["seccomp"] = json.load(f)
json.dump(cfg, open("bundle/config.json", "w"))
PY
  sudo -n ./bin/youki run --bundle bundle "oxnet-$1-$$"
  sudo -n ./bin/youki delete --force "oxnet-$1-$$" 2>/dev/null
}
HOST_IP=$(hostname -I | awk '{print $1}')
# TCP listeners: gateway (host, bridge IP) and peer netns oxb
python3 -c "import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('$SUBNET.1',18080));s.listen(5)
import threading
def h():
 while True:
  c,_=s.accept();c.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 10\r\n\r\ngateway-ok');c.close()
threading.Thread(target=h,daemon=True).start();import time;time.sleep(30)" &
GW_PID=$!
sudo -n ip netns exec oxb python3 -c "import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('$SUBNET.3',18080));s.listen(5)
import threading
def h():
 while True:
  c,_=s.accept();c.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 7\r\n\r\npeer-ok');c.close()
threading.Thread(target=h,daemon=True).start();import time;time.sleep(30)" &
PEER_PID=$!
sleep 1
echo "== container A ($SUBNET.2): ping gateway, ping B, ping host LAN $HOST_IP (guard should drop), wget egress =="
run_in oxa "ip addr show eth0 | grep inet; grep Seccomp /proc/self/status; ping -c2 -W2 $SUBNET.1; echo ping_gw=\$?; ping -c2 -W2 $SUBNET.3; echo ping_peer=\$?; ping -c2 -W2 $HOST_IP; echo ping_host_lan=\$?; wget -qO- -T 3 http://$SUBNET.1:18080/; echo wget_gw=\$?; wget -qO- -T 3 http://$SUBNET.3:18080/; echo wget_peer=\$?; wget -qO- -T 3 http://1.1.1.1/ >/dev/null; echo wget_egress=\$?"
kill $GW_PID 2>/dev/null; sudo -n kill $PEER_PID 2>/dev/null
echo "== nft counters after =="; sudo -n nft list table inet "$TABLE"
