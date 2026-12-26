# Fuzzing

cargo-fuzz (libFuzzer) targets for the parsers that eat untrusted or
operator-supplied input. Added 2026-12-24 after the OpenSSF Scorecard
fuzzing check scored 0 and Reddit asked, fairly, where the evidence is.

Targets:

- `telemetry_payload` - public telemetry ingest JSON, delete JSON,
  config, and store lines, with a serialize/re-parse round-trip assert.
- `web_mutation` - oxidation-web mutation body and allowlist parsers.
- `init_parsers` - unit/spec/timer/condition parsers, sd_notify
  payloads, the supervisor control-socket line protocol, and
  the console getty's capped strict-UTF-8 line reader (accepted
  lines within cap, over-long/non-UTF-8 refused whole) plus
  the console shadow parser's user/name caps.
- `log_parsers` - journal export and JSON log parsers.
- `fw_export` - firewall zone export parser.
- `ssh_privsep` - monitor/worker claim wire parser + monitor
  decision (invariant: approval only for an authorized fingerprint,
  never root, never on replay).
- `ssh_authfiles` - authorized_keys / trusted-CA parsers
  (unknown option rejects the whole file).
- `web_auth` - session-cookie verification + header credential
  parsing (unauthenticated input never authorizes).
- `contain_dns` - compose gateway DNS packets (zone-only answers)
- `contain_unpack` - OCI layer tar/gzip validation (traversal
  paths, symlink farms, decompression bombs under tight caps).
- `oxpkg_parsers` - signed extra-package index/manifest
  parsers (verified under a fixed test key, plus the
  structural body parses a signature gate would starve),
  trusted-keys file, repository URL, and HTTP response
  framing under a tight body cap.
- `net_parsers` - DHCPv4 packet codec (accepted packets
  round-trip), DNS stub-resolver response parser, and the
  rtnetlink ACK / MAC parsers.
- `contain_pull` - OCI registry manifest/index/image-config
  JSON, image reference (canonical form re-parses), compose
  YAML (start order covers every service, dependencies
  first), and the contain rtnetlink ACK parser.
- `contain_idmap` - setuid newuidmap/newgidmap argument,
  subuid and passwd parsers (accepted extents positive,
  in-range, non-overlapping; allowed mappings reach only
  granted ids or the self id), seccomp/capability allowlist
  validators, and the compose guard plan encoder (accepted
  plans encode well-formed nlmsg batches).
- `wpa_parsers` - WPA2 supplicant untrusted-frame parsers:
  EAPOL-Key codec (accepted frames re-serialize to the exact
  wire prefix, so MICs cover received bytes), GTK KDE / RSN IE
  walks (duplicate elements and trailing garbage refuse the
  whole key data),
  AES key unwrap, AF_PACKET Ethernet filter, nl80211
  message/attr/BSS/family parsers, the supplicant state
  machine fed raw frames, and the boot wifi.conf parser.
- `pure_wizard` - oxidation-pure console wizard: the raw
  byte line editor (escapes/controls swallowed, over-cap and
  non-UTF-8 lines refused, secret echo empty) and the wizard
  state machine over scripted answers (accepted identities
  are valid, within the key cap, and render no escapes).
- `pure_parsers` - oxidation-pure first-boot/update parsers:
  NoCloud meta-data/user-data and Oracle metadata JSON (user/key
  caps, single-admin seed mapping), the `oxidation-seed.toml`
  USB seed (credential always present, network/wifi render
  round-trips), the signed A/B update manifest (accepted bodies
  are byte-identical to their canonical form; verified parse
  under the unit-test key), and the ESP slot state (fixed-width
  render re-parses).
- `pure_disk` - oxidation-pure disk-image writers and ESP bounds:
  GPT layout/head/tail bytes and newc cpio archives checked by
  independent structural checkers, degenerate sizes (zero/huge
  partitions, >128 entries) refused or saturated, and the ESP
  `RegionFile` read/write/seek bounds driven against a model.
  No GPT/cpio parser exists in the crate, so this covers the
  disk-facing code we own; the FAT parser is `pure_esp_fat`.

- `installer_gpt` - legacy installer GPT writer and verifier
  (extracted from `disposable::verify_gpt` and its inline
  writer into separable pure logic): canonical-image mutations
  with optional CRC repair and backup-copy, sampled
  single-byte flips all refused, raw hostile regions/plans
  (>128 entries, degenerate totals), and checked MiB-to-LBA
  plan conversion. Header-claimed LBAs are compared, never
  seeked to. Every iteration also round-trips the writer: a
  conforming efi/boot/root plan is accepted, deterministic,
  and verifies clean under the parser, while arbitrary plans
  (wrong count, unknown/duplicate roles, zero/huge/
  overlapping/out-of-usable ranges, degenerate totals,
  zero/duplicate/disk-equal GUIDs) are refused with a bounded
  problem list or independently satisfy the gate shape.

- `pure_esp_fat` - hostile-FAT parsing through the exact ESP
  entry points the updater uses (`read_esp_file` /
  `write_esp_file`): BPB pre-validation (claimed volume fits
  the region, FAT large enough for the cluster count,
  root/active-FAT indices in range) in front of third-party
  fatfs, raw hostile images, byte mutations of a valid
  formatted FAT32 ESP biased to boot/FAT/root-dir, and an
  exact clean round-trip. Reads are asserted no larger than
  the region.

Run one (nightly required by cargo-fuzz):

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run telemetry_payload -- -max_total_time=60
```

CI (`.github/workflows/fuzz.yml`) runs every target for a short,
fixed budget on push/PR touching crates or fuzz, and longer weekly.
A crash fails the run and uploads the reproducer as an artifact.
Short CI runs are a smoke gate, not proof of parser safety; the seed
corpus in `corpus/` is committed, generated corpus is not.
