# Oxidation Pure bare-metal and Ventoy test plan

Status: **plan plus QEMU rehearsals; first physical attempts
made, retest pending.** ThinkPad E490 Ventoy attempts on
2026-12-25 exposed an ISO9660 initrd-name bug (fixed in 2.1),
a serial-only console bug (fixed in 2.2), and first-boot
wizard/login and AVC-spam bugs (fixed in 2.3.0-alpha). No
successful bare-metal boot to login is claimed yet. This
page is the exact procedure for the physical runs so
they produce evidence (logs, timings, photos of firmware screens)
instead of anecdotes, and it states plainly which steps are still
blocked on code, not just on a human with a spare machine.
[bare-metal.md](bare-metal.md) is the legacy 1.1 appliance audit;
this page is Pure. Direction and claims live in [pure.md](pure.md):
Pure is wired-only in its claims until the Intel Wi-Fi gate in
[pure-wifi-wpa2.md](pure-wifi-wpa2.md) passes on hardware.

## What exists today, and what each boot path is

Two different boot paths, do not confuse them in test notes:

| Artifact | Bootloader | State |
|---|---|---|
| Keyless ISO (`scripts/pure-build-iso.sh`) | GRUB standalone interim (`BOOTX64.EFI`, unsigned), kernel+initramfs at `/boot` | Boots in QEMU/OVMF to login; with an OXSEED seed disk to SSH; no seed fails closed ([pure.md](pure.md)). Live entry ephemeral; Install entry / wizard Install runs the hub installer (docs/pure-installer.md). |
| Installed disk (`oxidation-pure-install`) | Rust `oxidation-boot` reading `EFI/oxidation/slot.conf`, chainloading the slot kernel | Proven in QEMU (image install proof, live-ISO hub install proof, A/B rollback proof). Block devices need `--erase-block-device` / typed disk-name confirmation; boot, mounted, seed disks excluded. |
| Installed disk, Secure Boot layout | Microsoft-signed shim as `BOOTX64.EFI`, `mmx64.efi` beside it, signed `oxidation-boot` as `grubx64.efi`, public cert at `EFI/oxidation/oxidation-sb.der` | Installer support landed 2026-12-25 (`--shim/--mokmanager/--sb-cert`, all-or-none). MokManager enrollment rehearsed in QEMU with a throwaway key (below). No signed Pure artifact exists yet, so this path cannot be run end to end until release signing produces one. |

Known gaps that bound what a hardware run can prove:

- **Real-disk install from the live ISO ships, QEMU-proven;
  bare-metal mileage owed.** Hub excludes boot/install media,
  mounted/swap and seed disks, requires typing the disk name
  to erase. Image-file route (build elsewhere, write from a
  rescue OS, Phase B) still works. Both wipe the target.
- **Initrd and `slot.conf` are unsigned.** Shim verifies
  `grubx64.efi`; `oxidation-boot` then load-images the slot
  kernel (firmware/shim verification applies to that PE), but the
  initramfs it points at and the A/B state file have no signature.
  A UKI (kernel+initrd+cmdline in one signed PE) is the fix shape;
  until then Secure Boot on Pure proves bootloader+kernel origin,
  not initrd integrity. Say exactly that in any result.
- **No `mokutil` in the Pure rootfs.** MOK staging
  (`mokutil --import`) must run from a rescue/installer Linux or
  the MokManager "Enroll key from disk" picker against
  `EFI/oxidation/oxidation-sb.der` on the ESP. A Pure-native
  enrollment tool is owed before beta.
- **Wi-Fi firmware is an optional bundle**, never in the base
  image ([pure-firmware-intel.md](pure-firmware-intel.md)). An
  Intel card without the bundle will not light up; that failure
  must be a clear log line, and Phase D checks it.
- **Legacy BIOS is not a Pure path.** UEFI only, x86-64. Secure
  Boot off for run 1, on for run 2; never debug both at once.

## Hardware matrix

Record every run in the table at the bottom. Minimum coverage
before any "bare metal works" claim, in priority order:

| # | Machine class | Why it is in the matrix |
|---|---|---|
| 1 | Recent Intel laptop (AX200/AX210/AX211 Wi-Fi, NVMe, UEFI+SB) | The Wi-Fi gate card class and the likeliest first tester machine. |
| 2 | Desktop/server board, wired Intel or Realtek NIC, SATA + NVMe | Server-enterprise target; storage controller diversity. |
| 3 | AMD Ryzen system (integrated graphics, NVMe) | Non-Intel CPU/firmware path, microcode, console display. |
| 4 | Older UEFI machine (pre-2020 firmware, SATA SSD, USB 2/3 mix) | Firmware quirks: fallback boot path, Ventoy enumeration, slow ESP reads. |
| 5 | Machine with Intel Wi-Fi + no wired NIC | Forces the seed-Wi-Fi first-boot path with no wired fallback. |

Per machine record: make/model, firmware vendor+version, CPU,
RAM, disk model/type/size, NIC and Wi-Fi PCI IDs, Secure Boot
state, TPM presence. `scripts/hw-report.sh` from a rescue ISO
captures most of it redacted (no serials/MACs/hostname/IPs).

## Safety rules (read before touching a disk)

- **Spare machine, spare disk.** Alpha, one maintainer, no support
  promise. Anything on the target disk is gone in Phase B.
- **Identify the target disk by model + serial + size, twice**,
  once in firmware setup and once in the rescue OS (`lsblk -o
  NAME,MODEL,SERIAL,SIZE`). The `dd` in Phase B has no undo and
  no confirmation prompt. If two disks look alike, disconnect the
  one that must survive.
- **Back up firmware settings** (photos of the boot/Secure Boot
  pages) before changing them; restore is manual.
- **Verify hashes before booting anything.** ISO/disk image
  SHA-256 against the release or build log. Debugging an
  unverified image wastes the run.
- **Seed media is credential-equivalent.** The OXSEED stick
  carries an SSH public key and, with `[wifi]`, a PMK hash that
  joins the network. Treat it like a key: create it on a trusted
  machine, remove it after first boot, wipe it after the run.
- **Never enroll a MOK whose fingerprint you did not verify**
  out of band ([secure-boot.md](secure-boot.md)). The rehearsal
  script's throwaway cert must never be enrolled on hardware.

## Phase A: Ventoy live boot (no install, nothing wiped)

Goal: firmware enumerates the stick, Ventoy sees the ISO, the
live system reaches login/SSH with a seed, wired DHCP works.

Prepare the sticks (on a trusted machine):

```sh
sha256sum oxidation-pure.iso        # compare with the release hash
# Ventoy stick: GPT partition style, Secure Boot support enabled
# in Ventoy if Phase C will reuse the stick. Copy the ISO on.
# Add a known-good Fedora/Debian live ISO as rescue/control.
```

Seed USB (separate stick or partition labelled `OXSEED`, FAT32):

```toml
admin_user = "chris"
hostname = "pure-hw1"
ssh_authorized_keys = ["ssh-ed25519 AAAA... laptop"]

[network]
# omit for DHCP; static example:
# address = "192.168.1.50/24"
# gateway = "192.168.1.1"
# dns = ["1.1.1.1"]
```

Generate the PMK on the trusted machine, never type the
passphrase into the seed:

```sh
printf '%s\n' 'the wifi passphrase' > /tmp/wifi.psk && chmod 600 /tmp/wifi.psk
oxidation-wpa pmk HomeNet --passphrase-file /tmp/wifi.psk
# [wifi] ssid = "HomeNet", pmk_hex = "<64 hex from the command>"
shred -u /tmp/wifi.psk
```

Run:

- [ ] Firmware: Secure Boot **off**, UEFI mode, USB boot enabled.
      Note firmware version and any "boot from file" requirement.
- [ ] Boot Ventoy; record whether the menu lists the Pure ISO and
      the rescue ISO. Photograph any firmware error verbatim.
- [ ] Boot the Pure ISO **without** the seed stick first: it must
      fail closed (no network login, console wizard offered).
      Record the exact console text. This is a pass condition,
      not a failure.
- [ ] Reboot with OXSEED inserted and wired Ethernet attached.
      Time power-on to SSH answering from another machine.
- [ ] SSH in as the seed admin. Capture: `uname -a`, interface
      list, DHCP lease, guard state, failed services, PID 1 log
      tail, `hw-report.sh` output. Confirm the seed file was
      wiped and the marker recorded.
- [ ] Remove the seed stick. Reboot: live var is ephemeral, so
      identity must **not** persist; record that it does not
      (installed-disk persistence is Phase B).
- [ ] Boot the rescue ISO from the same stick. If rescue does
      not boot, stop: the recovery plan is broken on this
      firmware and Phase B must not start.

Failure capture: exact firmware/GRUB/console text (photo),
Ventoy version, ISO hash, whether the seed stick was present,
wired link state, and the PID 1 log if reachable. "It didn't
boot" without the screen text is not a report.

## Phase B: installed disk (destructive)

Goal: installed system boots from internal disk, identity
persists, A/B rollback drill, rescue mount drill.

Build the image on another machine (keyless plus seed, or
installer-staged identity), verify its hash, then from the
rescue ISO:

```sh
lsblk -o NAME,MODEL,SERIAL,SIZE     # identify target, twice
sudo dd if=oxidation-pure-disk.img of=/dev/<target> bs=4M \
  status=progress conv=fsync        # WIPES THE TARGET DISK
sync
```

- [ ] Remove Ventoy/rescue media. Boot from internal disk,
      Secure Boot still off. Record GRUB/bootloader screen,
      time to SSH, slot booted (`oxidation.slot=` in the log).
- [ ] First boot generates the host key on var; record the
      fingerprint. Reboot; fingerprint must be identical and
      the admin key must still work (var persistence).
- [ ] First-boot checks: hostname, DHCP/static address, guard
      default-deny (external port scan shows only SSH), web UI
      loopback-only, console login if a password was staged,
      SELinux mode as logged (enforcing is alpha-try with
      permissive fallback; record which), failed services = 0
      or list them.
- [ ] Grow check: var partition size vs disk size; record
      whether first boot grew anything (today: it does not;
      image size is disk size until grow support lands — record
      the waste, it is a known gap).
- [ ] Rollback drill: stage slot B if an update payload exists,
      reboot into it, mark good or let tries expire, confirm
      fallback to slot A. If no payload exists, record the drill
      as still owed; do not fake it by editing `slot.conf`
      without noting that is what you did.
- [ ] Rescue drill: boot rescue ISO, mount ESP + var read-only,
      confirm `slot.conf`, slot kernels, and var identity files
      are visible. This is the recovery path; prove it here.
- [ ] Power-loss drill (optional, spare disk only): pull power
      during boot once, confirm next boot reaches SSH or the
      fallback slot. Record, do not repeat on a disk you need.

Rollback if Phase B bricks the boot: rescue ISO, restore
firmware boot order, re-`dd` the image or reinstall the previous
OS. There is no in-place uninstaller.

## Phase C: Secure Boot and MokManager (separate run)

Prerequisite: a signed `oxidation-boot` artifact and an image
built with the shim ESP layout. Until release signing exists,
the QEMU rehearsal is the evidence (below) and this phase is
blocked on signing, not on hardware time.

- [ ] Verify the production cert fingerprint out of band
      ([secure-boot.md](secure-boot.md)); confirm the ESP carries
      `EFI/oxidation/oxidation-sb.der` with that fingerprint.
- [ ] From rescue Linux: `mokutil --import
      /path/to/oxidation-sb.der`, set a one-time password.
- [ ] Reboot with Secure Boot **on**. MokManager appears:
      press a key within the prompt window, **Enroll MOK →
      Continue → Yes**, enter the one-time password, **Reboot**.
      Measured in QEMU: letting the prompt expire consumes the
      staged request and "Enroll MOK" disappears; if that
      happens on hardware, re-stage from rescue and retry, and
      record it — the docs previously claimed the request stays
      staged, which the rehearsal disproved for shim 15.8.
- [ ] Signed system boots; in-guest `mokutil --sb-state` and
      `--list-enrolled` confirm state (from rescue if Pure has
      no mokutil yet).
- [ ] Negative control: an unsigned `grubx64.efi` (rename the
      signed one aside from rescue, drop in an unsigned build)
      must be rejected with `Verification failed: (0x1A)
      Security Violation`. Restore the signed file after.
- [ ] Rescue ISO still boots with Secure Boot on (its own signed
      shim). If not, the rescue plan needs a signed entry before
      this machine is trusted.
- [ ] Removal drill (optional): `mokutil --delete`, confirm in
      MokManager, confirm the signed bootloader is then rejected.

### QEMU rehearsal record (2026-12-25)

`scripts/mokmanager-qemu-rehearsal.sh --run` on bitsoc-svr
(Fedora 42, QEMU 9.2.4, KVM q35/SMM, secboot OVMF, shim-x64
15.8 + mmx64 from the Fedora package, tools extracted from
signature-verified RPMs, host kernel + busybox UKI fixtures,
throwaway RSA-2048 cert, key shredded after):

| Case | Result |
|---|---|
| Signed UKI via shim, before enrollment | rejected, `Verification failed: (0x1A) Security Violation` |
| Guest `mokutil --import` staging (SB off for that boot only) | `OX_MOK_STAGE_OK`, `--list-new` shows the throwaway cert |
| MokManager UI enrollment (sendkey + screendump per screen) | Enroll MOK → Continue → Yes → password → Reboot |
| Signed UKI after enrollment | boots, SecureBoot efivar `6 0 0 0 1`, `mokutil --sb-state` enabled, `--list-enrolled` shows the cert, marker reached |
| Unsigned UKI after enrollment | rejected, same `Verification failed` |
| VARS template | checksum unchanged; enrollment lived in the copy |

Limits: staging guest was unsigned (SB toggled in the VARS copy;
on hardware staging runs under the vendor chain), UKI fixtures
are not Pure artifacts, shim 15.8 is older than the laptop's
16.1, and physical firmware is unproven. The production key was
not touched.

## Phase D: Intel Wi-Fi on hardware

Prerequisite: Phase A or B booting, Intel card present, optional
firmware bundle installed (or deliberately absent for the
negative check), a WPA2-PSK/CCMP AP (WPA3-only and
802.1X are out of scope and must fail, not half-join).

```sh
printf '%s\n' 'the wifi passphrase' > /root/wifi.psk
chmod 600 /root/wifi.psk
sudo scripts/intel-wifi-hardware-proof.sh \
  --ssid HomeNet --passphrase-file /root/wifi.psk \
  --ssh-target user@<lan-host> --ssh-key ~/.ssh/id_ed25519
shred -u /root/wifi.psk
```

The harness checks, in order: Intel device + driver inventory,
firmware bundle (ucode + regulatory.db + manifest), scan sees
the SSID, wrong passphrase fails closed within a bound, correct
passphrase associates (4-way complete), DHCP lease, ping,
SSH through the link, supplicant-restart reconnect with fresh
DHCP. It writes a report directory; redact BSSIDs/IPs before
sharing. `--check-only` runs inventory + firmware only.

- [ ] Bundle absent first (if removable): boot log says Intel
      Wi-Fi present but bundle not installed; wired unaffected.
- [ ] Bundle installed: full harness PASS, report attached.
- [ ] Seed-provisioned boot: `[wifi]` in OXSEED, no wired cable,
      machine reaches SSH over Wi-Fi from power-on (boot wiring,
      not just the harness connect path).
- [ ] AP reboot / out-of-range walk: bounded reconnect, no
      retry storm, wired lease never disturbed if both present.
- [ ] Record card PCI ID, firmware file actually loaded
      (`dmesg | grep iwlwifi`), AP vendor/model, band/channel,
      signal, and whether EAPOL needed the AF_PACKET fallback
      (`eapol=` in the connect log; Intel drivers are expected
      to take the control-port path — record either way).

Harness validation without hardware:
`scripts/intel-wifi-hardware-proof.sh --selftest-hwsim` runs the
same steps against mac80211_hwsim + hostapd in a network
namespace. That validates the harness and supplicant; it is not
Intel evidence and the report says so.

## Recording results

Append one row per run; fix this page in the same change as the
test notes wherever reality disagreed with it.

| Date | Machine / firmware | Phase | Result | Evidence |
|---|---|---|---|---|
| 2026-12-25 | QEMU/OVMF on bitsoc-svr (not hardware) | C rehearsal | PASS (throwaway key) | `scripts/mokmanager-qemu-rehearsal.sh`, table above |
|  |  | A/B/C/D |  |  |

A phase is proven for a machine class only when its checklist
ran there with evidence attached. Until the matrix has real
rows: VM/QEMU is the supported beta path, bare metal is an
experiment on a spare machine with a rescue stick in hand, and
Wi-Fi stays wired-only in every claim.
