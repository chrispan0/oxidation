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
  negotiated down. Message 3's RSN IE (after MIC verification
  and key unwrap) must byte-match the association RSN IE --
  the AP's scan IE when the transport recorded one, else the
  WPA2-PSK/CCMP element we associated with -- and a missing
  or duplicated element fails the same way (downgrade
  protection). EAPOL-Key `key_length` is range-checked at
  parse (only 16/32 are legal RSN TK/GTK lengths), pinned to
  the 16-byte CCMP TK on pairwise messages, and must equal
  the delivered GTK length on group rekey.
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
  parsing (BSSID/frequency/signal/SSID from IEs), then userspace
  SME -- AUTHENTICATE + ASSOCIATE, not CMD_CONNECT (kernel SME
  timed out on mac80211_hwsim for every spelling tried, below)
  -- then the 4-way handshake applying supplicant actions to
  nl80211 (NEW_KEY pairwise+group, SET_KEY default, SET_STATION
  port-authorized) and EAPOL out the control port. Events racing
  ACKs queue instead of dropping; kernel rejections report their
  errno; every failure path disconnects. Mock kernel +
  authenticator tests assert the exact command sequence
  (resolve, scan, dump, authenticate, associate, M2, NEW_KEY,
  SET_KEY, NEW_KEY, M4, SET_STATION), M1 racing the associate
  result, and the EOPNOTSUPP / association-status failures.
- EAPOL rides **nl80211 control-port frames**
  (`ATTR_CONTROL_PORT_OVER_NL80211` + `CMD_CONTROL_PORT_FRAME`)
  when the driver supports it, with an **AF_PACKET fallback**
  (`crates/oxidation-wpa/src/packet.rs`, landed 2026-12-25) for
  drivers that do not: ASSOCIATE keeps `ATTR_CONTROL_PORT` +
  ethertype 0x888e but drops the over-nl80211 attr, and EAPOL
  travels as Ethernet frames on a packet socket bound before
  association. `--eapol auto` (default) tries the control port
  first and retries the whole authenticate/associate/handshake
  on AF_PACKET when ASSOCIATE is rejected with EOPNOTSUPP or
  when association succeeds but no EAPOL is delivered within
  4 s; `--eapol control-port|af-packet` pins one channel. A
  wrong passphrase (MIC failure after EAPOL flowed) never
  falls back. Safe-Rust route, measured 2026-12-25: `nix`
  0.31.4 and 0.32.0 keep the `LinkAddr` field private
  (`pub(in super::super)`) with a sealed `SockaddrLike` trait,
  `rustix` 1.1.7 has no `sockaddr_ll` type and its
  `SocketAddrArg` is an unsafe trait, `socket2` 0.6.7 has no
  packet address, and `af_packet` is GPL-3.0/unmaintained since
  2020 -- so the binary (only, behind `transport`) uses
  `smoltcp` 0.13.0 `phy::RawSocket` (0BSD, minimal features) as
  the frame socket. Oxidation code stays zero-unsafe; unsafe
  lives inside smoltcp/libc, same ledger shape as nix.
  Exposure, stated plainly: smoltcp binds ETH_P_ALL, so the
  fallback socket receives every frame on the interface while
  open (filtered to EAPOL for us from the authenticator before
  it reaches the supplicant, opened only for the handshake --
  in auto mode only after the control-port attempt failed --
  and CAP_NET_RAW is required). A nix `LinkAddr` constructor
  upstream would let this bind ETH_P_PAE only and drop the
  smoltcp dependency; that remains the preferred end state.
  smoltcp also panics on socket errors other than WouldBlock:
  the supplicant dies, SOCKET_OWNER drops the association,
  fail-closed if inelegant.
- Real socket: binary only, `--features transport`, workspace
  `nix =0.31.4` pin (same as oxidation-net/guard, dependency-
  unsafe ledger entry unchanged). Nonblocking AF_NETLINK /
  NETLINK_GENERIC; multicast join swaps in a socket bound with
  the group mask (nix wraps no NETLINK_ADD_MEMBERSHIP). CLI:
  `probe` (sysfs + read-only family resolve), `scan <iface>
  [ssid]`, `connect <iface> <ssid> --passphrase-file PATH
  [--bssid MAC]`. Passphrase file must be 0600, never argv.
  Non-wireless interfaces are refused.
- Proof: unit/mock, family resolve via `probe`, and the hwsim
  run below (2026-12-24). **Still no hardware claim**: one real
  AP + one Intel card interop run is owed before beta.

### hwsim proof (done 2026-12-24, scripted)

`mac80211_hwsim` is not present on the laptop or BITSoc kernels
(`modinfo mac80211_hwsim`: not found on both, Fedora ships it in
kernel-modules-extra, not installed; root disk there is also
95% full), nor in Debian's genericcloud image (cloud kernel).
Route that worked: Debian 13 **generic** cloud image
(`debian-13-generic-amd64.qcow2`, full kernel) in QEMU/KVM on
BITSoc, cloud-init seed, `apt install hostapd iw dnsmasq
dhcpcd-base`, oxidation-wpa built in a rust:slim-bookworm
container. Reproduce with `scripts/wpa-hwsim-proof.sh` inside
such a VM (station phy in a network namespace, so DHCP/ping/SSH
must cross the simulated air -- in one namespace the kernel
local-routes and the station TX counters do not move).

Recorded run: kernel 6.12.122+deb13-amd64, hostapd v2.10,
WPA2-PSK/CCMP channel 6, AP wlan1 02:00:00:00:01:00, station
wlan0 in netns `sta`:

- scan: `02:00:00:00:01:00 2437 MHz -30.0 dBm OxidationPure`
- connect: `connected: OxidationPure via 02:00:00:00:01:00
  (4-way complete, port authorized)`; hostapd log
  `authenticated`, `associated (aid 1)`, `AP-STA-CONNECTED`,
  `WPA: pairwise key handshake completed (RSN)`,
  `EAPOL-4WAY-HS-COMPLETED`
- DHCP: lease 192.168.50.162/24 from dnsmasq on the AP side
  (dhcpcd needs `-A` here: the AP host answers the ARP probe
  for the offered address in this same-host setup)
- ping AP 3/3 (~0.2 ms), SSH from the station netns to the AP
  address OK, station counters TX packets 15 -> 43 across the
  SSH session

AF_PACKET fallback proof (2026-12-25, same VM shape, cloned
disk on BITSoc, musl-static binary): `EAPOL_MODE=af-packet
WIFI_CONFIG=/tmp/wifi.conf scripts/wpa-hwsim-proof.sh` --
association without the over-nl80211 attr, 4-way over the
packet socket with the seed-written `wifi.conf` (SSID + PMK
hex, 0600) as the credential, hostapd
`EAPOL-4WAY-HS-COMPLETED`, DHCP lease 192.168.50.162/24, ping
3/3, SSH over the simulated air, station TX 18 -> 41 packets
across SSH. `EAPOL_MODE=auto` with the passphrase file (the
control-port path) re-ran green in the same VM as a
regression check. The run found one real bug, invisible to
the mock: with the pairwise key installed before message 4,
mac80211 encrypts M4 on the AF_PACKET channel, the AP drops
it, and deauthenticates on handshake timeout while the
supplicant locally reports connected -- the driver now defers
the pairwise install until after M4 on AF_PACKET (the
control-port spelling carries NO_ENCRYPT instead).

Re-proof on landed main (2026-12-25, `47f272e`, musl-static
binary, fresh lab SSID): auto/control-port and AF_PACKET +
seed `wifi.conf` both re-ran green (association, hostapd
`EAPOL-4WAY-HS-COMPLETED`, DHCP, ping 3/3, SSH over the
simulated air). Wrong passphrase, measured the same night:
hostapd logged `AP-STA-POSSIBLE-PSK-MISMATCH` four times and
deauthenticated; the supplicant exited 1 in 9 s with
`connect failed: disconnected during handshake` -- no hang,
no panic, no AF_PACKET fallback loop, station left
unconnected -- and a correct-passphrase reconnect immediately
afterwards passed the full proof again. The rerun also found
the proof script hanging on an `ssh-keygen` overwrite prompt
when `/tmp/wifi_key` already existed; it now generates the
key only when missing.

Three bugs the run found and fixed, each invisible to the mock:
CMD_CONNECT kernel SME times out on mac80211 (status 1 +
TIMED_OUT, no auth frame reaches the AP; `iw connect` and a
raw-netlink replica fail identically) so the driver does
userspace SME; NEW_KEY needs the 6-byte CCMP PN, not the
8-byte EAPOL RSC field (EINVAL); message 4 must set
CONTROL_PORT_NO_ENCRYPT or mac80211 encrypts it with the
just-installed TK, hostapd drops it, and the AP deauthenticates
reason 15 seconds after a locally-"connected" handshake.

## Not done yet (honest gaps)

1. **Hardware association proof.** hwsim done (above); one real
   AP + one Intel card still owed. Until then Pure is wired-only
   in its claims and says so. The run is scripted:
   `scripts/intel-wifi-hardware-proof.sh` (inventory, firmware
   bundle check, scan, wrong-passphrase fail-closed, connect,
   DHCP, ping, SSH, reconnect; `--selftest-hwsim` validates the
   same steps against hwsim, which is harness evidence, not
   Intel evidence). Phase D of
   [pure-bare-metal-test-plan.md](pure-bare-metal-test-plan.md)
   is the checklist around it. The harness also exposed a stale
   blanket wireless refusal in `oxidation-netd dhcp`, now gated
   on carrier (associated) instead.
2. **AF_PACKET fallback** for drivers without
   control-port-over-nl80211: implemented and hwsim-proven
   (see Transport and the proof record above); real-driver
   proof still rides on item 1, and the ETH_P_ALL bind stays
   until a nix `LinkAddr` constructor exists upstream.
3. **Roaming, PMK caching, FT (802.11r), MFP (802.11w),
   WPA3-SAE, EAP/802.1X**: not implemented, not claimed. SAE is
   the known hard part (dragonfly); it is a post-beta decision,
   not an alpha promise. Scan/AP selection beyond "list BSSes,
   connect to named SSID/BSSID" is likewise not done.
4. **Config surface / boot wiring (landed 2026-12-25).** The
   CLI takes a 0600 passphrase file, a 0600 64-hex PMK file, or
   the seed-written 0600 `wifi.conf` (`--wifi-config`, from the
   seed `[wifi]` table -- see pure-installer.md). PID 1 now
   wires it at boot: after firstboot/guard, before DHCP, it
   gates on `/var/lib/oxidation/wifi.conf` (absent, malformed,
   group/world-readable, `wifi=off`/`ox.wifi=off`, fail-closed
   boot, or no wireless interface = wired-only, one loud log
   line, no retry storm) and otherwise spawns
   `oxidation-wpa boot` (SELinux `wpa_t` when transitions are
   active), waits up to 45 s for association, then runs the
   existing DHCP path on the wireless interface. The daemon
   writes `/run/oxidation/wifi-ready` (`iface=`/`ssid=`, no
   credentials) on association and removes it on drop; PID 1
   re-runs DHCP on a fresh association only when no lease is
   settled or the lease lives on Wi-Fi (a wired lease is never
   disturbed). Reconnect-on-drop is bounded: the daemon watches
   for nl80211 disconnect/deauth events plus sustained carrier
   loss, retries at 1/2/5/10/20/40/60 s capped, gives up after
   8 consecutive failures (a >=120 s association resets the
   count), and PID 1 restarts a dead daemon at most 3 times
   (5/15/45 s); exit 0 is the wired-only gate decision and is
   never restarted. Policy is pure logic in
   `crates/oxidation-wpa/src/boot.rs`, unit-tested (gate matrix,
   backoff, give-up, stable reset); the rootfs/CI builds now
   ship `oxidation-wpa` with `--features transport` (before
   this it was not in the image at all). Still owed: group
   rekey while holding (a rekey-driven drop reconnects, but
   the rekey itself is not answered), DHCP lease renewal
   (one-shot client; a reconnect re-DHCPs, expiry does not),
   and the hardware gate in item 1 -- the wired-only claim is
   unchanged.
5. **Regulatory domain** (wireless-regdb) and **firmware**
   (Intel bundle, docs/pure-firmware-intel.md) are separate
   pieces; a supplicant without them still cannot light a card.

## Gates

- **Alpha (this landing):** crate + vectors + codec + probe.
  Wired-only claim unchanged.
- **Beta:** transport wired; hwsim association + 4-way + DHCP +
  SSH over Wi-Fi in VM proof (done 2026-12-24); one real AP +
  one Intel card interop run recorded; passphrase config
  surface; fuzz targets for EAPOL/nl80211 parsers; external
  review of the in-tree
  crypto or a swap to an audited RustCrypto stack behind the
  same state machine (decision recorded either way).
- **Final:** WPA3-SAE decision with evidence, roaming/MFP scope
  decided, soak across AP vendors. No "Wi-Fi supported" claim
  in README/site before the beta gate passes.
