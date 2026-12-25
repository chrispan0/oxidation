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
  for GETFAMILY resolution, CONNECT (WPA2/CCMP/PSK, RSN IE,
  `SOCKET_OWNER` so a crashed supplicant drops the connection),
  NEW_KEY (pairwise + group, RSC), SET_KEY default, SET_STATION
  port-authorized, DISCONNECT, ACK/error parsing. Constants
  verified against the kernel UAPI header `linux/nl80211.h`.

Test evidence (2026-12-24, staging): 18 unit tests pass, clippy
clean under workspace lints. Vectors: FIPS 180-1 SHA-1,
RFC 2202 HMAC, RFC 6070 PBKDF2, FIPS 197 AES-128, RFC 3394 key
wrap, published IEEE PMK vectors (`password`/`IEEE`,
`ThisIsAPassword`/`ThisIsASSID`), a PTK vector computed
independently (Python hashlib/hmac), and a full 4-way exchange
against an in-test authenticator that verifies M2/M4 MICs the
way an AP would, plus group rekey, wrong-passphrase MIC
failure, replay regression and timeout.

## Not done yet (honest gaps)

1. **Transport.** Opening AF_NETLINK (nl80211) and AF_PACKET
   `ETH_P_PAE` (0x888e) EAPOL sockets needs the workspace
   syscall layer. Plan: reuse the exact `nix` pin oxidation-net
   already carries (flagged dependency-unsafe, same ledger entry),
   in the binary only; the library stays socket-free. The alpha
   binary therefore ships `probe` (sysfs wireless inventory) and
   `selftest`, and `connect` exits non-zero saying exactly this.
2. **Association proof.** No wireless device exists in the build
   VM (`/sys/class/ieee80211` empty, probe says so), so there is
   no association, key-install or DHCP-over-Wi-Fi proof yet.
   `mac80211_hwsim` + hostapd in a VM is the first proof target;
   a real AP + Intel card is the beta target.
3. **Scan / AP selection, roaming, PMK caching, FT (802.11r),
   MFP (802.11w), WPA3-SAE, EAP/802.1X**: not implemented, not
   claimed. SAE is the known hard part (dragonfly); it is a
   post-beta decision, not an alpha promise.
4. **Config surface.** Passphrase must arrive via a root-only
   file on `/var` (0600) or installer answer file, never argv
   (visible in `ps`), never the image. Raw 64-hex PSK accepted
   as an alternative to passphrase. Wiring into pure.conf /
   oxidation-netd is integration work, not done here.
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
