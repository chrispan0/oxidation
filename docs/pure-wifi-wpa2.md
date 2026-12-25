# Oxidation Pure Wi-Fi: Rust WPA2 supplicant

Decision (Chris, 2026-12-24): **no iwd exception.** Pure does not
ship iwd or wpa_supplicant (both C) in any profile, contained or
otherwise. Wi-Fi, when it ships, is `oxidation-wpa`, a Rust
supplicant written for Pure. Until the gates below pass, Pure is
wired-only and says so; the absence of Wi-Fi is a stated alpha
limit, not a silent failure. This page replaces the "decide
(2) vs (3)" Wi-Fi section in pure-network-ssh.md: option (3) was
chosen, option (2) is closed.

## Alpha scope (implemented, `crates/oxidation-wpa`)

- WPA2-PSK, CCMP only. PMK = PBKDF2-HMAC-SHA-1(passphrase, SSID,
  4096, 32); PTK via the 802.11 PRF (KCK/KEK/TK); EAPOL-Key
  4-way handshake (M1-M4), MIC = HMAC-SHA-1-128, GTK delivered
  AES-key-wrapped (RFC 3394) in M3, group rekey (group M1/M2).
- Pure state machine: bytes + monotonic clock in, actions out
  (`SendEapol`, `InstallPairwiseKey`, `InstallGroupKey`,
  `SetPortAuthorized`, `Connected`, `Failed`). No sockets, no
  threads, deterministic under test.
- Replay-counter monotonicity, retransmitted-M1 resend, MIC
  failure / unwrap failure / missing-GTK / timeout all fail
  closed with the port deauthorized. Descriptor versions 1
  (WPA/TKIP/RC4) and 3 (WPA3/AES-CMAC) are refused, not
  negotiated down.
- Zero `unsafe` (`#![forbid(unsafe_code)]`, workspace lint) and
  **zero dependencies**: SHA-1/HMAC/PBKDF2 and AES-128 key wrap
  are in-tree safe Rust. Hand-rolled crypto is a deliberate
  trade: no dependency-unsafe in the most exposed path, in
  exchange for owing external review before beta (gate below).
  Key material is never logged (`Action` Debug is redacted);
  scrub-on-drop is best-effort and not compiler-guaranteed.
- nl80211 codec (`nl80211.rs`): generic-netlink builders/parsers
  for GETFAMILY resolution (incl. multicast groups), CONNECT
  (WPA2/CCMP/PSK, RSN IE, `SOCKET_OWNER` so a crashed supplicant
  drops the connection; control-port variant), TRIGGER_SCAN /
  GET_SCAN dump + BSS parsing, CONTROL_PORT_FRAME, NEW_KEY
  (pairwise + group, RSC), SET_KEY default, SET_STATION
  port-authorized, DISCONNECT, ACK/error parsing. Constants
  verified against the kernel UAPI header `linux/nl80211.h`.

Test evidence (2026-12-24, staging): 26 unit tests pass, clippy
clean under workspace lints. Vectors: FIPS 180-1 SHA-1,
RFC 2202 HMAC, RFC 6070 PBKDF2, FIPS 197 AES-128, RFC 3394 key
wrap, published IEEE PMK vectors (`password`/`IEEE`,
`ThisIsAPassword`/`ThisIsASSID`), a PTK vector computed
independently (Python hashlib/hmac), and a full 4-way exchange
against an in-test authenticator that verifies M2/M4 MICs the
way an AP would, plus group rekey, wrong-passphrase MIC
failure, replay regression and timeout.

## Transport (implemented, staging 2026-12-24)

- Session driver (`transport.rs`, library, zero-dependency):
  family resolve (CTRL_CMD_GETFAMILY incl. multicast group ids),
  scan/mlme group join, TRIGGER_SCAN + GET_SCAN dump with BSS
  parsing (BSSID/frequency/signal/SSID from IEs), CONNECT,
  connect-result wait (status code on failure, BSSID on success),
  then the 4-way handshake applying supplicant actions to
  nl80211 (NEW_KEY pairwise+group, SET_KEY default, SET_STATION
  port-authorized) and EAPOL out the control port. Events racing
  ACKs queue instead of dropping; kernel rejections report their
  errno; every failure path disconnects. Mock kernel +
  authenticator tests assert the exact command sequence
  (resolve, connect, M2, NEW_KEY, SET_KEY, NEW_KEY, M4,
  SET_STATION) and the EOPNOTSUPP / association-status failures.
- EAPOL rides **nl80211 control-port frames**
  (`ATTR_CONTROL_PORT_OVER_NL80211` + `CMD_CONTROL_PORT_FRAME`),
  not AF_PACKET. Measured reason: `nix` 0.31.4 has no public
  `LinkAddr` constructor and `rustix` 1.1.6 has no sockaddr_ll
  type, so AF_PACKET bind/sendto is not reachable from safe Rust
  and Oxidation code is zero-unsafe. Consequence, stated plainly:
  drivers without control-port-over-nl80211 support reject the
  CONNECT (loud errno, no silent fallback). mac80211 (hwsim,
  Intel iwlwifi) supports it; the AF_PACKET fallback remains a
  gap until a safe sockaddr_ll route exists upstream or a
  reviewed exception is recorded.
- Real socket: binary only, `--features transport`, workspace
  `nix =0.31.4` pin (same as oxidation-net/guard, dependency-
  unsafe ledger entry unchanged). Nonblocking AF_NETLINK /
  NETLINK_GENERIC; multicast join swaps in a socket bound with
  the group mask (nix wraps no NETLINK_ADD_MEMBERSHIP). CLI:
  `probe` (sysfs + read-only family resolve), `scan <iface>
  [ssid]`, `connect <iface> <ssid> --passphrase-file PATH
  [--bssid MAC]`. Passphrase file must be 0600, never argv.
  Non-wireless interfaces are refused.
- Proof so far: unit/mock only, plus family resolve against a
  real kernel via `probe`. **No association, key-install or
  DHCP-over-Wi-Fi proof yet, and no hardware claim.**
  `mac80211_hwsim` is not present on the laptop or BITSoc
  kernels checked 2026-12-24 (`modinfo mac80211_hwsim`:
  not found on both), so the hwsim run below is still owed.

### hwsim proof steps (owed, exact)

In a VM (or a host whose kernel ships the module; needs root):

```sh
modprobe mac80211_hwsim radios=2
iw dev            # wlan0 (AP) + wlan1 (station), or similar
# AP side: hostapd with a WPA2-PSK/CCMP config on wlan0
cat > /tmp/hostapd.conf <<'EOF'
interface=wlan0
driver=nl80211
ssid=OxidationPure
hw_mode=g
channel=6
wpa=2
wpa_passphrase=correct horse battery staple
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF
hostapd /tmp/hostapd.conf &
ip link set wlan1 up
printf 'correct horse battery staple\n' > /tmp/psk && chmod 600 /tmp/psk
cargo build -p oxidation-wpa --features transport
sudo ./target/debug/oxidation-wpa scan wlan1
sudo ./target/debug/oxidation-wpa connect wlan1 OxidationPure \
  --passphrase-file /tmp/psk
# Expect: scan lists OxidationPure; connect prints
# "connected: OxidationPure via <bssid> (4-way complete, port
# authorized)". Then, with the AP side bridged or running a DHCP
# server, prove DHCP + SSH over wlan1 before claiming beta.
```

Record: kernel version, hostapd version, scan output, connect
output, DHCP lease, SSH session. A connect that fails with
EOPNOTSUPP on hwsim means the control-port assumption is wrong
for that kernel and AF_PACKET stops being deferrable.

## Not done yet (honest gaps)

1. **Association proof.** hwsim run above, then one real AP +
   one Intel card. Until then Pure is wired-only and says so.
2. **AF_PACKET fallback** for drivers without
   control-port-over-nl80211 (see above).
3. **Roaming, PMK caching, FT (802.11r), MFP (802.11w),
   WPA3-SAE, EAP/802.1X**: not implemented, not claimed. SAE is
   the known hard part (dragonfly); it is a post-beta decision,
   not an alpha promise. Scan/AP selection beyond "list BSSes,
   connect to named SSID/BSSID" is likewise not done.
4. **Config surface.** The CLI takes a 0600 passphrase file;
   wiring into pure.conf / oxidation-netd, raw 64-hex PSK, and
   reconnect-on-drop are integration work, not done here. The
   connect CLI holds the connection in the foreground
   (SOCKET_OWNER); there is no daemon mode yet.
5. **Regulatory domain** (wireless-regdb) and **firmware**
   (Intel bundle, docs/pure-firmware-intel.md) are separate
   pieces; a supplicant without them still cannot light a card.

## Gates

- **Alpha (this landing):** crate + vectors + codec + probe.
  Wired-only claim unchanged.
- **Beta:** transport wired; hwsim association + 4-way + DHCP +
  SSH over Wi-Fi in VM proof; one real AP + one Intel card
  interop run recorded; passphrase config surface; fuzz targets
  for EAPOL/nl80211 parsers; external review of the in-tree
  crypto or a swap to an audited RustCrypto stack behind the
  same state machine (decision recorded either way).
- **Final:** WPA3-SAE decision with evidence, roaming/MFP scope
  decided, soak across AP vendors. No "Wi-Fi supported" claim
  in README/site before the beta gate passes.
