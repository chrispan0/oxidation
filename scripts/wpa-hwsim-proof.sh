#!/bin/bash
# mac80211_hwsim proof for oxidation-wpa, run as root inside a VM
# whose kernel ships mac80211_hwsim (Debian 13 generic image does;
# the genericcloud image and the Fedora laptop/BITSoc kernels do
# not -- modinfo mac80211_hwsim: not found, checked 2026-12-24).
# Needs hostapd, iw, dnsmasq, dhcpcd, iproute2, openssh-server and
# a built oxidation-wpa binary:
#   cargo build --release -p oxidation-wpa --features transport
#   sudo scripts/wpa-hwsim-proof.sh ./target/release/oxidation-wpa
# EAPOL_MODE=auto|control-port|af-packet selects the EAPOL
# channel (default auto); WIFI_CONFIG=/path/wifi.conf connects
# with the seed-written config instead of the passphrase file.
# The station phy is moved into a network namespace so DHCP, ping
# and SSH traffic must cross the simulated air; in one namespace
# the kernel local-routes between the AP and station addresses and
# proves nothing (measured: station TX counters did not move).
set -u
export PATH=/usr/sbin:/sbin:$PATH
BIN=${1:-/tmp/oxidation-wpa}
AP_IF=${AP_IF:-wlan1}
STA_IF=${STA_IF:-wlan0}
STA_PHY=${STA_PHY:-phy0}
SSID=OxidationPure
PASS='correct horse battery staple'
[ -x "$BIN" ] || { echo "oxidation-wpa binary not found at $BIN"; exit 2; }
echo "kernel: $(uname -r)"; hostapd -v 2>&1 | head -1
modprobe mac80211_hwsim radios=2 || { echo "modprobe mac80211_hwsim failed"; exit 1; }
sleep 1
pkill oxidation-wpa 2>/dev/null; pkill hostapd 2>/dev/null
pkill dnsmasq 2>/dev/null; pkill dhcpcd 2>/dev/null; sleep 1
ip netns del sta 2>/dev/null; sleep 1
ip netns add sta
iw phy "$STA_PHY" set netns name sta || { echo "moving $STA_PHY to netns failed"; exit 1; }
echo "--- init ns ---"; iw dev | grep -E "phy|Interface"
echo "--- sta netns ---"; ip netns exec sta iw dev | grep -E "phy|Interface|addr"
cat > /tmp/hostapd.conf <<EOF
interface=$AP_IF
driver=nl80211
ssid=$SSID
hw_mode=g
channel=6
wpa=2
wpa_passphrase=$PASS
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF
rm -f /tmp/hostapd.log /tmp/dnsmasq.log /tmp/dnsmasq.leases
hostapd -B -f /tmp/hostapd.log /tmp/hostapd.conf || { echo "hostapd failed"; exit 1; }
sleep 2
ip addr add 192.168.50.1/24 dev "$AP_IF" 2>/dev/null
ip link set "$AP_IF" up
dnsmasq --interface="$AP_IF" --bind-interfaces --port=0 --no-resolv \
  --dhcp-range=192.168.50.160,192.168.50.180,255.255.255.0,1h \
  --dhcp-leasefile=/tmp/dnsmasq.leases --log-dhcp \
  --log-facility=/tmp/dnsmasq.log || { echo "dnsmasq failed"; exit 1; }
ip netns exec sta ip link set lo up
ip netns exec sta ip link set "$STA_IF" up
printf '%s\n' "$PASS" > /tmp/psk; chmod 600 /tmp/psk
echo "--- scan (sta netns) ---"
ip netns exec sta "$BIN" scan "$STA_IF" || exit 1
echo "--- connect (sta netns, background: SOCKET_OWNER) ---"
EAPOL_MODE=${EAPOL_MODE:-auto}
echo "eapol mode: $EAPOL_MODE${WIFI_CONFIG:+ wifi-config: $WIFI_CONFIG}"
if [ -n "${WIFI_CONFIG:-}" ]; then
  nohup ip netns exec sta "$BIN" connect "$STA_IF" \
    --wifi-config "$WIFI_CONFIG" --eapol "$EAPOL_MODE" \
    > /tmp/wpa-connect.log 2>&1 &
else
  nohup ip netns exec sta "$BIN" connect "$STA_IF" "$SSID" \
    --passphrase-file /tmp/psk --eapol "$EAPOL_MODE" \
    > /tmp/wpa-connect.log 2>&1 &
fi
for _ in $(seq 1 30); do
  grep -q "connected:" /tmp/wpa-connect.log && break
  grep -q "connect failed" /tmp/wpa-connect.log && break
  sleep 1
done
cat /tmp/wpa-connect.log
grep -q "connected:" /tmp/wpa-connect.log || { echo "FAIL: connect"; exit 1; }
ip netns exec sta iw dev "$STA_IF" link
echo "--- hostapd log ---"; cat /tmp/hostapd.log
grep -q "EAPOL-4WAY-HS-COMPLETED" /tmp/hostapd.log \
  || { echo "FAIL: hostapd did not complete the 4-way handshake"; exit 1; }
echo "--- DHCP (sta netns) ---"
# -A: no ARP probe. In this same-host setup the AP side answers
# the probe for the offered address and dhcpcd falls back to
# IPv4LL despite a valid lease (measured 2026-12-24).
ip netns exec sta dhcpcd -A -w -t 25 "$STA_IF" 2>&1 | tail -5
ip netns exec sta ip -4 addr show "$STA_IF"
echo "leases:"; cat /tmp/dnsmasq.leases
STA_IP=$(ip netns exec sta ip -4 -o addr show "$STA_IF" | awk '{print $4}' | cut -d/ -f1)
case "$STA_IP" in 192.168.50.*) ;; *) echo "FAIL: no DHCP lease (STA_IP=$STA_IP)"; exit 1;; esac
echo "--- ping AP from sta netns ---"
ip netns exec sta ping -c 3 -W 2 192.168.50.1 || { echo "FAIL: ping"; exit 1; }
echo "--- station counters before SSH ---"
ip netns exec sta iw dev "$STA_IF" station dump | grep -E "rx packets|tx packets"
echo "--- SSH from sta netns to AP address ---"
# Generate only when missing: on a rerun ssh-keygen otherwise
# prompts "Overwrite (y/n)?" and hangs a non-interactive run
# (measured 2026-12-25).
[ -f /tmp/wifi_key ] || ssh-keygen -q -t ed25519 -N '' -f /tmp/wifi_key
SSH_USER=${SSH_USER:-${SUDO_USER:-root}}
SSH_HOME=$(getent passwd "$SSH_USER" | cut -d: -f6)
mkdir -p "$SSH_HOME/.ssh"
grep -q -f /tmp/wifi_key.pub "$SSH_HOME/.ssh/authorized_keys" 2>/dev/null \
  || cat /tmp/wifi_key.pub >> "$SSH_HOME/.ssh/authorized_keys"
chown -R "$SSH_USER" "$SSH_HOME/.ssh"
chmod 700 "$SSH_HOME/.ssh"; chmod 600 "$SSH_HOME/.ssh/authorized_keys"
ip netns exec sta ssh -i /tmp/wifi_key -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR -o ConnectTimeout=5 "$SSH_USER@192.168.50.1" \
  'echo ssh-over-wifi-ok; hostname' || { echo "FAIL: ssh"; exit 1; }
echo "--- station counters after SSH ---"
ip netns exec sta iw dev "$STA_IF" station dump | grep -E "rx packets|tx packets"
echo "wpa-hwsim-proof: association + 4-way + DHCP + ping + SSH over hwsim OK"
