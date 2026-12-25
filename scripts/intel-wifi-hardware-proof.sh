#!/bin/bash
# Intel Wi-Fi hardware proof for oxidation-wpa (Pure WPA2 supplicant).
#
# Real-hardware run (root, on the Pure machine or a rescue Linux with
# the same kernel/firmware):
#   sudo scripts/intel-wifi-hardware-proof.sh \
#     --ssid HomeNet --passphrase-file /root/wifi.psk \
#     [--iface wlan0] [--ssh-target user@192.168.1.10 --ssh-key ~/.ssh/id_ed25519]
#
# Steps, each bounded and logged to a report directory:
#   1. interface + driver inventory (Intel vendor check, override with
#      --allow-non-intel for lab radios)
#   2. optional Intel firmware bundle check (iwlwifi ucode +
#      regulatory.db + manifest; --firmware-optional downgrades to a
#      warning, for machines whose firmware came from elsewhere)
#   3. scan must see the SSID
#   4. wrong passphrase must fail closed (bounded, no lease, no hang)
#   5. correct passphrase: associate + 4-way (oxidation-wpa connect)
#   6. DHCP (oxidation-netd, else dhcpcd/dhclient/udhcpc), ping the
#      gateway (or --ping-target), SSH (--ssh-target, else a local
#      port-22 banner check)
#   7. reconnect: supplicant restart, fresh DHCP, ping again
#
# The passphrase is read only from a 0600 file, never argv, and is
# never printed. The wrong-passphrase probe uses a derived throwaway
# passphrase in a 0600 temp file that is shredded on exit.
#
# Lab validation without hardware (root, kernel with mac80211_hwsim,
# hostapd/iw/dnsmasq/dhcpcd installed, e.g. the Debian 13 generic
# QEMU image used by scripts/wpa-hwsim-proof.sh):
#   sudo scripts/intel-wifi-hardware-proof.sh --selftest-hwsim \
#     --wpa-bin ./target/release/oxidation-wpa
# That starts a hostapd AP on one hwsim radio, moves the station
# radio into a network namespace, and re-runs this same script
# (the real-hardware path) inside it, so DHCP/ping/SSH cross the
# simulated air. It proves the harness and the supplicant against
# hwsim; it is not Intel hardware evidence and says so in the report.
#
# Exit codes: 0 all steps pass, 1 a step failed, 2 usage/guard
# refusal, 4 missing prerequisite. --dry-run prints the plan and
# writes nothing. --check-only runs steps 1-2 only.
set -u
export PATH=/usr/sbin:/sbin:$PATH

SSID="" PSK_FILE="" IFACE="" WPA_BIN=${WPA_BIN:-oxidation-wpa}
NETD_BIN=${NETD_BIN:-oxidation-netd}
SSH_TARGET="" SSH_KEY="" PING_TARGET="" REPORT_DIR=""
ALLOW_NON_INTEL=0 FIRMWARE_OPTIONAL=0 CHECK_ONLY=0 DRY_RUN=0
SELFTEST_HWSIM=0 KEEP_CONNECTED=0 EAPOL_MODE=${EAPOL_MODE:-auto}
CONNECT_TIMEOUT=${CONNECT_TIMEOUT:-45}
WRONG_TIMEOUT=${WRONG_TIMEOUT:-35}
DHCP_TIMEOUT=${DHCP_TIMEOUT:-30}

usage() {
  cat <<'EOF'
Usage: intel-wifi-hardware-proof.sh --ssid SSID --passphrase-file FILE [options]
       intel-wifi-hardware-proof.sh --selftest-hwsim [--wpa-bin PATH]

  --ssid SSID              WPA2-PSK network to join (1-32 bytes)
  --passphrase-file FILE   0600 file with the passphrase (never argv)
  --iface IFACE            wireless interface (default: first Intel
                           wireless interface found in /sys)
  --wpa-bin PATH           oxidation-wpa binary (default: PATH lookup)
  --ssh-target USER@HOST   SSH through the Wi-Fi link to this target
                           (default: check local port 22 banner)
  --ssh-key FILE           identity for --ssh-target
  --ping-target IP         default: DHCP gateway, else first route gw
  --report-dir DIR         default: ./intel-wifi-proof-<timestamp>
  --allow-non-intel        lab radios (hwsim) only; report says so
  --firmware-optional      warn instead of fail on missing bundle
  --keep-connected         leave the supplicant running at the end
  --check-only             inventory + firmware check only
  --selftest-hwsim         full lab run against mac80211_hwsim+hostapd
  --dry-run                print the plan, write nothing
  -h, --help               this help

Environment: EAPOL_MODE=auto|control-port|af-packet,
CONNECT_TIMEOUT, WRONG_TIMEOUT, DHCP_TIMEOUT (seconds).
EOF
}

die_guard() { printf 'REFUSED: %s\n' "$*" >&2; exit 2; }
die_missing() { printf 'MISSING: %s\n' "$*" >&2; exit 4; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --ssid) SSID=${2:?--ssid needs a value}; shift 2 ;;
    --passphrase-file) PSK_FILE=${2:?--passphrase-file needs a value}; shift 2 ;;
    --iface) IFACE=${2:?--iface needs a value}; shift 2 ;;
    --wpa-bin) WPA_BIN=${2:?--wpa-bin needs a value}; shift 2 ;;
    --ssh-target) SSH_TARGET=${2:?--ssh-target needs a value}; shift 2 ;;
    --ssh-key) SSH_KEY=${2:?--ssh-key needs a value}; shift 2 ;;
    --ping-target) PING_TARGET=${2:?--ping-target needs a value}; shift 2 ;;
    --report-dir) REPORT_DIR=${2:?--report-dir needs a value}; shift 2 ;;
    --allow-non-intel) ALLOW_NON_INTEL=1; shift ;;
    --firmware-optional) FIRMWARE_OPTIONAL=1; shift ;;
    --keep-connected) KEEP_CONNECTED=1; shift ;;
    --check-only) CHECK_ONLY=1; shift ;;
    --selftest-hwsim) SELFTEST_HWSIM=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --passphrase|--passphrase=*|--psk|--psk=*)
      die_guard "passphrase via argv is refused; use --passphrase-file (0600)" ;;
    *) die_guard "unknown argument $1 (see --help)" ;;
  esac
done

case "$EAPOL_MODE" in auto|control-port|af-packet) ;; *)
  die_guard "EAPOL_MODE must be auto, control-port or af-packet" ;; esac

if [ "$DRY_RUN" = 1 ]; then
  echo "plan: inventory -> firmware bundle check -> scan -> wrong-PSK"
  echo "      fail-closed -> connect -> DHCP -> ping -> SSH -> reconnect"
  echo "ssid=${SSID:-<unset>} iface=${IFACE:-<auto Intel>} wpa-bin=$WPA_BIN"
  echo "selftest-hwsim=$SELFTEST_HWSIM check-only=$CHECK_ONLY eapol=$EAPOL_MODE"
  echo "dry-run only: nothing written, nothing connected"
  exit 0
fi

# ---------------------------------------------------------------- hwsim lab
if [ "$SELFTEST_HWSIM" = 1 ]; then
  [ "$(id -u)" = 0 ] || die_guard "--selftest-hwsim needs root (modprobe, netns)"
  for tool in hostapd iw dnsmasq ip; do
    command -v "$tool" >/dev/null || die_missing "$tool (hwsim lab AP)"
  done
  [ -x "$WPA_BIN" ] || command -v "$WPA_BIN" >/dev/null \
    || die_missing "oxidation-wpa binary ($WPA_BIN); build with --features transport"
  LAB_SSID=${LAB_SSID:-OxidationPureLab}
  LAB_PSK=${LAB_PSK:-correct horse battery staple}
  LAB_DIR=$(mktemp -d /tmp/ox-wifi-lab.XXXXXX) || exit 1
  chmod 700 "$LAB_DIR"
  # shellcheck disable=SC2317,SC2329 # Invoked by the EXIT trap.
  cleanup_lab() {
    pkill -f "hostapd.*$LAB_DIR" 2>/dev/null
    pkill -f "dnsmasq.*$LAB_DIR" 2>/dev/null
    ip netns del oxsta 2>/dev/null
    shred -u "$LAB_DIR/psk" 2>/dev/null || rm -f "$LAB_DIR/psk"
    rm -rf "$LAB_DIR"
  }
  trap cleanup_lab EXIT
  echo "hwsim lab: kernel $(uname -r); this is NOT Intel hardware evidence"
  modprobe mac80211_hwsim radios=2 \
    || { echo "FAIL: modprobe mac80211_hwsim (kernel lacks it?)"; exit 1; }
  sleep 1
  pkill oxidation-wpa 2>/dev/null; pkill hostapd 2>/dev/null
  pkill dnsmasq 2>/dev/null; pkill dhcpcd 2>/dev/null; sleep 1
  ip netns del oxsta 2>/dev/null; sleep 1
  ip netns add oxsta
  # Station phy = phy0/wlan0, AP = wlan1 (hwsim creation order; the
  # same assumption scripts/wpa-hwsim-proof.sh records).
  iw phy phy0 set netns name oxsta \
    || { echo "FAIL: moving phy0 into netns"; exit 1; }
  cat > "$LAB_DIR/hostapd.conf" <<EOF
interface=wlan1
driver=nl80211
ssid=$LAB_SSID
hw_mode=g
channel=6
wpa=2
wpa_passphrase=$LAB_PSK
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF
  chmod 600 "$LAB_DIR/hostapd.conf"
  hostapd -B -f "$LAB_DIR/hostapd.log" "$LAB_DIR/hostapd.conf" \
    || { echo "FAIL: hostapd start"; cat "$LAB_DIR/hostapd.log"; exit 1; }
  sleep 2
  ip addr add 192.168.50.1/24 dev wlan1 2>/dev/null
  ip link set wlan1 up
  dnsmasq --interface=wlan1 --bind-interfaces --port=0 --no-resolv \
    --dhcp-range=192.168.50.160,192.168.50.180,255.255.255.0,1h \
    --dhcp-leasefile="$LAB_DIR/leases" --log-dhcp \
    --log-facility="$LAB_DIR/dnsmasq.log" \
    --pid-file="$LAB_DIR/dnsmasq.pid" \
    || { echo "FAIL: dnsmasq start"; exit 1; }
  printf '%s\n' "$LAB_PSK" > "$LAB_DIR/psk"; chmod 600 "$LAB_DIR/psk"
  ip netns exec oxsta ip link set lo up
  # SSH target is the AP address; the lab host sshd must accept the
  # generated key (same arrangement as wpa-hwsim-proof.sh).
  ssh-keygen -q -t ed25519 -N '' -f "$LAB_DIR/ssh_key"
  LAB_USER=${SUDO_USER:-root}
  LAB_HOME=$(getent passwd "$LAB_USER" | cut -d: -f6)
  mkdir -p "$LAB_HOME/.ssh"
  grep -q -f "$LAB_DIR/ssh_key.pub" "$LAB_HOME/.ssh/authorized_keys" 2>/dev/null \
    || cat "$LAB_DIR/ssh_key.pub" >> "$LAB_HOME/.ssh/authorized_keys"
  chown -R "$LAB_USER" "$LAB_HOME/.ssh" 2>/dev/null
  chmod 700 "$LAB_HOME/.ssh"; chmod 600 "$LAB_HOME/.ssh/authorized_keys"
  SELF=$(readlink -f "$0")
  set +e
  ip netns exec oxsta "$SELF" --ssid "$LAB_SSID" \
    --passphrase-file "$LAB_DIR/psk" --iface wlan0 \
    --wpa-bin "$(readlink -f "$WPA_BIN" 2>/dev/null || echo "$WPA_BIN")" \
    --allow-non-intel --firmware-optional \
    --ping-target 192.168.50.1 \
    --ssh-target "$LAB_USER@192.168.50.1" --ssh-key "$LAB_DIR/ssh_key" \
    ${REPORT_DIR:+--report-dir "$REPORT_DIR"}
  rc=$?
  set -e
  echo "--- hostapd log (tail) ---"; tail -n 15 "$LAB_DIR/hostapd.log"
  if [ "$rc" = 0 ]; then
    grep -q "EAPOL-4WAY-HS-COMPLETED" "$LAB_DIR/hostapd.log" \
      || { echo "FAIL: hostapd never completed the 4-way handshake"; exit 1; }
    echo "selftest-hwsim: harness + supplicant OK against hwsim (not Intel HW)"
  fi
  exit "$rc"
fi

# ------------------------------------------------------------ real hardware
[ -n "$SSID" ] || die_guard "--ssid is required (see --help)"
if [ "${#SSID}" -lt 1 ] || [ "${#SSID}" -gt 32 ]; then
  die_guard "SSID must be 1-32 bytes"
fi
[ -n "$PSK_FILE" ] || die_guard "--passphrase-file is required"
[ -f "$PSK_FILE" ] || die_missing "passphrase file $PSK_FILE"
perm=$(stat -c '%a' "$PSK_FILE")
case "$perm" in 600|400) ;; *)
  die_guard "passphrase file must be 0600 (found $perm): $PSK_FILE" ;; esac
[ "$(id -u)" = 0 ] || die_guard "needs root (nl80211 connect, DHCP apply)"
command -v ip >/dev/null || die_missing "iproute2 (ip)"
[ -x "$WPA_BIN" ] || command -v "$WPA_BIN" >/dev/null \
  || die_missing "oxidation-wpa binary ($WPA_BIN); build with --features transport"

REPORT_DIR=${REPORT_DIR:-./intel-wifi-proof-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$REPORT_DIR" || { echo "FAIL: cannot create $REPORT_DIR"; exit 1; }
SUMMARY="$REPORT_DIR/summary.txt"
: > "$SUMMARY"
FAILURES=0
note() { printf '%s\n' "$*" | tee -a "$SUMMARY"; }
pass() { note "PASS: $*"; }
fail() { note "FAIL: $*"; FAILURES=$((FAILURES + 1)); }

WPA_PID=""
WRONG_PSK_FILE=""
# shellcheck disable=SC2317,SC2329 # Invoked by the EXIT trap.
cleanup() {
  if [ -n "$WPA_PID" ] && [ "$KEEP_CONNECTED" != 1 ]; then
    kill "$WPA_PID" 2>/dev/null
  fi
  if [ -n "$WRONG_PSK_FILE" ]; then
    shred -u "$WRONG_PSK_FILE" 2>/dev/null || rm -f "$WRONG_PSK_FILE"
  fi
}
trap cleanup EXIT

note "intel-wifi-hardware-proof: $(date -Is) kernel $(uname -r) ssid=$SSID eapol=$EAPOL_MODE"
if [ "$ALLOW_NON_INTEL" = 1 ]; then
  note "NOTE: --allow-non-intel lab run; this is not Intel hardware evidence"
fi

# 1. Interface inventory -------------------------------------------------
if [ -z "$IFACE" ]; then
  for d in /sys/class/net/*; do
    [ -d "$d/wireless" ] || [ -d "$d/phy80211" ] || continue
    vendor=$(cat "$d/device/vendor" 2>/dev/null || echo "")
    if [ "$vendor" = "0x8086" ]; then IFACE=$(basename "$d"); break; fi
    [ -z "$IFACE" ] && IFACE=$(basename "$d")
  done
fi
if [ -z "$IFACE" ] || [ ! -d "/sys/class/net/$IFACE" ]; then
  fail "no wireless interface found (pass --iface)"; note "report: $REPORT_DIR"; exit 1
fi
if [ ! -d "/sys/class/net/$IFACE/wireless" ] && [ ! -d "/sys/class/net/$IFACE/phy80211" ]; then
  fail "$IFACE is not a wireless interface"; note "report: $REPORT_DIR"; exit 1
fi
DRIVER=$(basename "$(readlink -f "/sys/class/net/$IFACE/device/driver" 2>/dev/null)" 2>/dev/null || echo unknown)
VENDOR=$(cat "/sys/class/net/$IFACE/device/vendor" 2>/dev/null || echo unknown)
DEVICE=$(cat "/sys/class/net/$IFACE/device/device" 2>/dev/null || echo unknown)
note "iface=$IFACE driver=$DRIVER vendor=$VENDOR device=$DEVICE"
if [ "$VENDOR" = "0x8086" ]; then
  pass "Intel wireless device $VENDOR:$DEVICE via $DRIVER"
elif [ "$ALLOW_NON_INTEL" = 1 ]; then
  note "WARN: vendor $VENDOR is not Intel (lab override)"
else
  fail "vendor $VENDOR is not Intel 0x8086 (use --allow-non-intel only in a lab)"
fi
if "$WPA_BIN" probe > "$REPORT_DIR/probe.log" 2>&1; then
  pass "oxidation-wpa probe (nl80211 family resolve)"
else
  fail "oxidation-wpa probe; see probe.log"
fi
if command -v rfkill >/dev/null; then
  rfkill unblock wifi 2>/dev/null || true
  rfkill list wifi > "$REPORT_DIR/rfkill.log" 2>&1 || true
fi
ip link set "$IFACE" up 2>/dev/null || true

# 2. Firmware bundle check ----------------------------------------------
FW_FOUND=""
for base in /usr/lib/firmware /lib/firmware; do
  for f in "$base"/iwlwifi-*.ucode "$base"/intel/iwlwifi/iwlwifi-*.ucode; do
    [ -e "$f" ] && FW_FOUND="$FW_FOUND $f"
  done
done
REGDB=""
for f in /usr/lib/firmware/regulatory.db /lib/firmware/regulatory.db; do
  [ -e "$f" ] && REGDB=$f
done
MANIFEST=""
if [ -e /usr/share/oxidation/firmware-intel-wifi.toml ]; then
  MANIFEST=/usr/share/oxidation/firmware-intel-wifi.toml
fi
{
  echo "ucode:$FW_FOUND"
  echo "regulatory.db: ${REGDB:-absent}"
  echo "manifest: ${MANIFEST:-absent}"
  dmesg 2>/dev/null | grep -iE 'iwlwifi|firmware.*(load|fail)' | tail -n 20
} > "$REPORT_DIR/firmware.log"
if [ -n "$FW_FOUND" ] && [ -n "$REGDB" ]; then
  pass "Intel firmware bundle present (ucode + regulatory.db${MANIFEST:+, manifest})"
elif [ "$FIRMWARE_OPTIONAL" = 1 ]; then
  note "WARN: firmware bundle incomplete (ucode='${FW_FOUND:-none}' regdb='${REGDB:-none}'); --firmware-optional"
else
  fail "Intel firmware bundle incomplete (ucode='${FW_FOUND:-none}' regdb='${REGDB:-none}'); install oxidation-firmware-intel-wifi or pass --firmware-optional"
fi

if [ "$CHECK_ONLY" = 1 ]; then
  note "check-only: stopping after inventory + firmware check"
  if [ "$FAILURES" = 0 ]; then
    note "RESULT: PASS (check-only)"
  else
    note "RESULT: FAIL ($FAILURES)"
  fi
  exit "$([ "$FAILURES" = 0 ] && echo 0 || echo 1)"
fi

# 3. Scan ----------------------------------------------------------------
if "$WPA_BIN" scan "$IFACE" "$SSID" > "$REPORT_DIR/scan.log" 2>&1 \
   && grep -q "$SSID" "$REPORT_DIR/scan.log"; then
  pass "scan sees SSID $SSID"
else
  fail "scan does not see SSID $SSID; see scan.log"
fi
cat "$REPORT_DIR/scan.log"

connect_once() {
  # $1 = passphrase file, $2 = log, $3 = timeout; echoes supplicant pid
  "$WPA_BIN" connect "$IFACE" "$SSID" --passphrase-file "$1" \
    --eapol "$EAPOL_MODE" > "$2" 2>&1 &
  echo $!
}
wait_connected() {
  # $1 = log, $2 = pid, $3 = timeout seconds
  local i=0
  while [ "$i" -lt "$3" ]; do
    grep -q "connected:" "$1" 2>/dev/null && return 0
    grep -q "connect failed" "$1" 2>/dev/null && return 1
    kill -0 "$2" 2>/dev/null || return 1
    sleep 1; i=$((i + 1))
  done
  return 1
}

# 4. Wrong passphrase must fail closed -----------------------------------
WRONG_PSK_FILE=$(mktemp /tmp/ox-wifi-wrong.XXXXXX) || exit 1
chmod 600 "$WRONG_PSK_FILE"
printf '%s\n' "wrong-passphrase-$$-not-the-real-one" > "$WRONG_PSK_FILE"
WRONG_PID=$(connect_once "$WRONG_PSK_FILE" "$REPORT_DIR/connect-wrong.log" "$WRONG_TIMEOUT")
if wait_connected "$REPORT_DIR/connect-wrong.log" "$WRONG_PID" "$WRONG_TIMEOUT"; then
  fail "wrong passphrase CONNECTED (must fail closed); see connect-wrong.log"
  kill "$WRONG_PID" 2>/dev/null; sleep 2
else
  # Bounded exit, not a hang: the process must be gone or killable.
  if kill -0 "$WRONG_PID" 2>/dev/null; then
    fail "wrong passphrase hung past ${WRONG_TIMEOUT}s; see connect-wrong.log"
    kill "$WRONG_PID" 2>/dev/null; sleep 2
  else
    pass "wrong passphrase failed closed within ${WRONG_TIMEOUT}s"
  fi
fi
cat "$REPORT_DIR/connect-wrong.log"
shred -u "$WRONG_PSK_FILE" 2>/dev/null || rm -f "$WRONG_PSK_FILE"
WRONG_PSK_FILE=""
# Let the AP deauth settle and reset the station state; connecting
# immediately after a PSK-mismatch deauth races the driver
# ("Station tried to associate before authentication", measured in
# the hwsim self-test 2026-12-25).
ip link set "$IFACE" down 2>/dev/null || true
sleep 2
ip link set "$IFACE" up 2>/dev/null || true
sleep 1

# 5-7. Connect, DHCP, ping, SSH, reconnect -------------------------------
run_dhcp() {
  # Prefer the Pure client; fall back to rescue-Linux clients.
  if command -v "$NETD_BIN" >/dev/null; then
    timeout "$DHCP_TIMEOUT" "$NETD_BIN" dhcp --iface "$IFACE" --apply \
      >> "$REPORT_DIR/dhcp.log" 2>&1 && return 0
    echo "oxidation-netd DHCP failed; trying fallbacks" >> "$REPORT_DIR/dhcp.log"
  fi
  if command -v dhcpcd >/dev/null; then
    # Exit any daemon from a previous lease first: a second dhcpcd
    # invocation only signals the running daemon ("sending commands
    # to dhcpcd process") and never re-leases after the address
    # flush (measured in the hwsim self-test 2026-12-25).
    dhcpcd -x "$IFACE" >> "$REPORT_DIR/dhcp.log" 2>&1 || true
    sleep 1
    # -A: no ARP probe (same-host lab AP answers probes; harmless on
    # real hardware, measured in the hwsim proof 2026-12-24).
    # -4: IPv4 only, no IPv6 router solicitation delay.
    timeout "$DHCP_TIMEOUT" dhcpcd -4 -A -w -t "$DHCP_TIMEOUT" "$IFACE" \
      >> "$REPORT_DIR/dhcp.log" 2>&1 && return 0
  fi
  if command -v dhclient >/dev/null; then
    dhclient -r "$IFACE" >> "$REPORT_DIR/dhcp.log" 2>&1 || true
    timeout "$DHCP_TIMEOUT" dhclient -1 -v "$IFACE" \
      >> "$REPORT_DIR/dhcp.log" 2>&1 && return 0
  fi
  if command -v udhcpc >/dev/null; then
    timeout "$DHCP_TIMEOUT" udhcpc -i "$IFACE" -n -q \
      >> "$REPORT_DIR/dhcp.log" 2>&1 && return 0
  fi
  echo "no DHCP client succeeded (oxidation-netd/dhcpcd/dhclient/udhcpc)" \
    >> "$REPORT_DIR/dhcp.log"
  return 1
}
iface_ipv4() {
  ip -4 -o addr show "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1
}
gateway_ipv4() {
  ip route show default dev "$IFACE" 2>/dev/null | awk '{print $3}' | head -1
}

connect_and_verify() {
  # $1 = label (initial|reconnect)
  local label=$1 log="$REPORT_DIR/connect-$1.log" attempt
  # Two attempts: the boot daemon retries with backoff, so one
  # bounded retry mirrors the product instead of masking it. Both
  # attempts are logged; a second failure is a FAIL.
  for attempt in 1 2; do
    WPA_PID=$(connect_once "$PSK_FILE" "$log" "$CONNECT_TIMEOUT")
    if wait_connected "$log" "$WPA_PID" "$CONNECT_TIMEOUT"; then
      pass "$label: associated + 4-way complete (attempt $attempt)"
      break
    fi
    note "$label: connect attempt $attempt failed; see $log"
    cat "$log"
    kill "$WPA_PID" 2>/dev/null; sleep 2; WPA_PID=""
    ip link set "$IFACE" down 2>/dev/null || true
    sleep 1
    ip link set "$IFACE" up 2>/dev/null || true
    sleep 1
    if [ "$attempt" = 2 ]; then
      fail "$label: connect failed after 2 attempts; see $log"
      return 1
    fi
  done
  cat "$log"
  if command -v iw >/dev/null; then
    iw dev "$IFACE" link > "$REPORT_DIR/link-$label.log" 2>&1 || true
    cat "$REPORT_DIR/link-$label.log"
  fi
  ip addr flush dev "$IFACE" 2>/dev/null || true
  if run_dhcp && [ -n "$(iface_ipv4)" ]; then
    pass "$label: DHCP lease $(iface_ipv4)"
  else
    fail "$label: no DHCP lease; see dhcp.log"; return 1
  fi
  local target=${PING_TARGET:-$(gateway_ipv4)}
  if [ -n "$target" ] && ping -c 3 -W 2 "$target" > "$REPORT_DIR/ping-$label.log" 2>&1; then
    pass "$label: ping $target 3/3"
  else
    fail "$label: ping ${target:-<no gateway>} failed; see ping-$label.log"
    return 1
  fi
  return 0
}

if connect_and_verify initial; then
  if [ -n "$SSH_TARGET" ]; then
    SSH_ARGS=(-o IdentitiesOnly=yes)
    [ -n "$SSH_KEY" ] && SSH_ARGS+=(-i "$SSH_KEY")
    if ssh "${SSH_ARGS[@]}" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o ConnectTimeout=10 "$SSH_TARGET" \
        'echo ssh-over-wifi-ok; hostname' > "$REPORT_DIR/ssh.log" 2>&1 \
       && grep -q ssh-over-wifi-ok "$REPORT_DIR/ssh.log"; then
      pass "SSH through Wi-Fi to $SSH_TARGET"
    else
      fail "SSH through Wi-Fi to $SSH_TARGET; see ssh.log"
    fi
  else
    banner=$(timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/22; head -c 64 <&3' 2>/dev/null || true)
    echo "$banner" > "$REPORT_DIR/ssh.log"
    case "$banner" in SSH-*) pass "local SSH banner on port 22 ($banner)" ;;
      *) fail "no local SSH banner on port 22 (pass --ssh-target to test through the link)" ;;
    esac
  fi
  # Reconnect: drop the supplicant (SOCKET_OWNER drops association),
  # then prove a fresh association + lease without operator help.
  kill "$WPA_PID" 2>/dev/null; sleep 3; WPA_PID=""
  connect_and_verify reconnect || true
fi

if [ -n "$WPA_PID" ] && [ "$KEEP_CONNECTED" = 1 ]; then
  note "supplicant left running (pid $WPA_PID) per --keep-connected"
fi
note "report: $REPORT_DIR (contains BSSIDs/IPs; redact before sharing)"
if [ "$FAILURES" = 0 ]; then
  note "RESULT: PASS"
  exit 0
fi
note "RESULT: FAIL ($FAILURES failing step(s))"
exit 1
