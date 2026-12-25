# Oxidation Pure firmware: optional Intel Wi-Fi bundle

Firmware blobs are not Rust, not source, and not in the base
image. Pure's rule: **the base rootfs carries no proprietary
firmware.** Hardware that needs blobs gets them from an
explicit, optional, separately-signed bundle the operator (or
installer, with the operator's yes) opts into. This page designs
the first one: Intel Wi-Fi (`iwlwifi`), because that is the card
class the Rust WPA2 supplicant (docs/pure-wifi-wpa2.md) will meet
first. The same shape applies to other vendors later; each gets
its own bundle and licence review, never a silent merge into
base.

## Bundle: `oxidation-firmware-intel-wifi`

Contents, and only these:

- `iwlwifi-*.ucode` files for the supported card generations,
  taken from a **pinned linux-firmware commit** (recorded in the
  manifest; no floating "latest").
- The Intel firmware licence text from that same tree
  (`LICENCE.iwlwifi_firmware` or successor name in the pinned
  tree), shipped verbatim in the bundle and installed beside
  the blobs. Redistribution follows that licence; if a future
  licence revision changes terms, the bundle does not ship
  until reviewed.
- `wireless-regdb` regulatory database (`regulatory.db` +
  signature) from a pinned release, because a card without a
  regulatory domain is either illegal to transmit with or
  crippled to a world domain. Kernel loads it directly; no
  CRDA/userspace helper.
- `manifest.toml`: bundle name/version, source repo + pinned
  commit, per-file sha256 + size, licence file name, supported
  PCI IDs (from the iwlwifi modalias table at build time).

Install layout: blobs under `/usr/lib/firmware/` at the paths
the kernel requests (`iwlwifi-*.ucode` at the firmware root;
newer trees also use `intel/iwlwifi/` — the bundle installs the
real file once and a symlink at the other path, decided from
the pinned kernel's request names, recorded in the manifest).
Licence at `/usr/share/licenses/oxidation-firmware-intel-wifi/`.
Manifest at `/usr/share/oxidation/firmware-intel-wifi.toml`.

## Delivery and trust

- Built by `packaging/firmware-intel-wifi/build-bundle.sh` from
  a local linux-firmware checkout at the pinned commit. The
  script refuses to run without the licence file present, and
  emits the manifest with hashes; it never downloads.
- Shipped as a signed artifact through the same keyless
  cosign/SBOM/provenance pipeline as other Pure artifacts
  (docs/pure-signed-artifacts.md). The bundle is data, so the
  SBOM lists blobs + licence, not code.
- Installer: opt-in checkbox, default **off**, wording names
  Intel proprietary firmware plainly. Post-install: `oxpkg
  install oxidation-firmware-intel-wifi` (or the Pure-native
  equivalent when it lands). Removal deletes blobs + licence +
  manifest and nothing else; base image hash is unchanged
  either way, which is the point.
- Updates: new pinned commit -> new bundle version -> same
  signed-artifact path. No firmware auto-update outside the
  normal OS update policy.

## Loading path (what must be true in init)

1. Rootfs (with `/usr/lib/firmware`) mounted before the iwlwifi
   module loads, or firmware search path pointed at the bundle
   location; the kernel firmware fallback timeout must not be
   the mechanism that "works".
2. Modalias coldplug loads `iwlwifi` + `iwlmvm` for present
   hardware only; absent hardware loads nothing.
3. If the bundle is not installed and an Intel card is present,
   boot logs say exactly that ("Intel Wi-Fi present, firmware
   bundle not installed") instead of a cryptic driver timeout.
   Wired networking is unaffected.

## Gates

- **Alpha:** this design + build script + manifest format.
  No bundle published, no Wi-Fi claim.
- **Beta:** bundle built from a pinned commit, signed, installer
  opt-in wired, one Intel card associates via oxidation-wpa
  with the bundle installed and fails with the clear log line
  without it. Licence text verified present in the artifact.
- **Final:** per-generation card matrix recorded, update cadence
  tied to kernel track, other vendors only via their own
  reviewed bundles.
