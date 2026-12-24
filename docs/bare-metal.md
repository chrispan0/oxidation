# Bare metal: what is proven, what is not, and how to test it

Oxidation is a server OS. A VM or cloud image is the tested path.
Bare metal (a real machine, not a VM) is the beta goal that is
**not proven yet**: as of 2026-12-24 no Oxidation ISO has been
booted or installed on physical hardware by the project. QEMU
proofs exist (BIOS and UEFI installer boot, installed-system boot,
Secure Boot with a prepopulated MOK list). Hardware is where
firmware, Wi-Fi, storage controllers and GPUs stop being polite.

This page is the checklist for closing that gap, plus an honest
audit of what the image carries for real hardware.

## Driver and firmware audit (2026-12-24)

Checked inside `localhost/oxidation:dev` (1.0.0-era image, 545
packages; the 1.1 package set is the same shape). Method:
`podman run --rm IMAGE rpm -qa` plus `du -sh /usr/lib/firmware`.
Re-run it on any new image before quoting this table.

Present, inherited from the AlmaLinux 10 bootc base:

| Area | What ships |
|---|---|
| Kernel | EL10 6.12-family `kernel-core`, generic (non-hostonly) initramfs |
| Firmware | `linux-firmware` (326 MiB in `/usr/lib/firmware`), `amd-ucode-firmware`, `microcode_ctl`, `amd/intel/nvidia-gpu-firmware`, `atheros/brcmfmac/mt7xxx/nxpwireless/realtek/tiwilink-firmware`, `intel/cirrus-audio-firmware` |
| Boot | `shim-x64`, `grub2-efi-x64`, `grub2-pc` (legacy BIOS), `efibootmgr`, `mokutil` |
| Storage | `lvm2`, `mdadm`, `cryptsetup`, `nvme-cli`, `libblockdev-nvme`, `cloud-utils-growpart` |
| Firmware updates | `fwupd` + `fwupd-efi` |
| Network | `NetworkManager` + `NetworkManager-wifi`, `wpa_supplicant` (D-Bus activated by NetworkManager, not boot-enabled), `iw`, `wireless-regdb`, `ethtool`, `iproute`, `bluez`, `dracut-network` |
| Recovery bits | `kexec-tools` (kdump), `ostree`, `rpm-ostree`, `bootc`, `dnf-bootc` |

Missing, and what that means on real hardware:

| Missing | Consequence |
|---|---|
| `pciutils`, `usbutils`, `dmidecode` | No `lspci`/`lsusb`/`dmidecode` for debugging. [scripts/hw-report.sh](../scripts/hw-report.sh) reads `/sys` and `/proc` instead, which is why it exists. |
| `smartmontools` | No `smartctl` disk-health checks. `nvme-cli` covers NVMe only. |
| `mesa-dri-drivers`, `libinput`, `alsa-utils` | Console only. Fine for a server; a GPU is a display adapter here, not an accelerator. No NVIDIA proprietary driver. |
| `tuned`, `thermald`, `bolt`, `ModemManager` | No power-profile tuning, no Thunderbolt authorization tool, no cellular modems. Defaults are whatever the kernel and systemd choose. |

None of these are hidden: the image is a server image and some
omissions are deliberate size choices. Wi-Fi association ships as
of 2026-12-24 (`wpa_supplicant` + `NetworkManager-wifi`, 7.2 MiB
installed with `iw`/`wireless-regdb`/`pkcs11-provider`): connect
with `nmcli device wifi connect <ssid> --ask` after first boot.
The supplicant is D-Bus activated by NetworkManager, never
enabled at boot, and association on real hardware is still
untested. The installer itself remains a wired/offline path.

EL10 also needs an x86-64-v3 CPU (`avx2 bmi2 fma movbe popcnt`).
Pre-2013-ish CPUs will not boot the payload. The preflight in
[host-readiness.md](host-readiness.md) checks this, and so does
the hardware report.

## Ventoy USB checklist (physical test, needs a human)

Ventoy is the intended test path because one stick can carry the
Oxidation ISO next to a known-good rescue ISO. This checklist is
written so the first physical run produces evidence, not vibes.
Nothing here has been run on hardware yet.

Before:

- [ ] Verify the ISO hash against the release SHA-256
      (`sha256sum oxidation-1.1.0-x86_64.iso`). Do not test an
      unverified image and then debug the wrong thing.
- [ ] Put the ISO on a Ventoy stick (GPT partition style if the
      target is UEFI-only). Add a second, known-good live ISO
      (Fedora or Debian) as the rescue/control boot.
- [ ] Pick a machine you can reinstall. Beta, one maintainer,
      no support promise. Back up anything on the target disk.
- [ ] Note the machine: make/model, CPU, RAM, disk type
      (NVMe/SATA), NIC (wired model if known), firmware version.
      `scripts/hw-report.sh` from the rescue ISO captures this.
- [ ] Decide Secure Boot for run 1: **off** first. Get a plain
      boot and install proven before adding the MOK variable.
      Run 2 is Secure Boot on, following [secure-boot.md](secure-boot.md).

Boot and install:

- [ ] Boot Ventoy, select the Oxidation ISO. Record: does the
      Ventoy menu see it, does GRUB show
      "Install Oxidation OS 1.1 Azure", any firmware error text
      (photograph it; exact text beats memory).
- [ ] Installer reaches its first screen. Record time from
      power-on to installer, and whether keyboard, display
      resolution and wired network work in the installer.
- [ ] If the disk is not offered as an install target, stop and
      capture `scripts/hw-report.sh` output from the rescue ISO.
      A missing NVMe/SATA controller driver is exactly the class
      of bug this test exists to find.
- [ ] Install to the whole disk. Record install wall-clock
      (this is also the missing ISO-install benchmark phase; see
      [benchmarks.md](benchmarks.md)).
- [ ] First boot from disk: GRUB title, Plymouth splash, login
      prompt, time to SSH answering from another machine.
- [ ] Log in, run `scripts/hw-report.sh --output hw-report.txt`,
      `systemctl --failed`, `bootc status`. Attach the report
      to the test notes. It is redacted by design (no serials,
      MACs, hostname or IPs).
- [ ] Reboot once more and confirm it comes back clean.
- [ ] Rollback drill: stage an update if one is available,
      reboot into it, then `bootc rollback` and reboot back.
      If no update exists yet, record that the drill is still
      owed. Rollback is manual; nothing rolls back by itself.
- [ ] Rescue drill: boot the rescue ISO from the same stick,
      mount the installed root read-only, confirm `/etc/os-release`
      and the ostree deployments are visible. This proves the
      "boot rescue USB and restore" plan in
      [installer.md](installer.md) on this hardware.

Secure Boot run (run 2, separate day is fine):

- [ ] Follow the MOK enrollment guide in
      [secure-boot.md](secure-boot.md): `mokutil --import`, reboot,
      MokManager blue screen, Enroll MOK, one-time password,
      verify with `mokutil --list-enrolled` and `--sb-state`.
      Interactive MokManager enrollment is untested in QEMU and
      on hardware; this run is the first proof either way.
- [ ] Confirm an unsigned or wrongly signed image is rejected.
      A Secure Boot setup that boots everything proves nothing.
- [ ] Confirm the rescue ISO still boots with Secure Boot on
      (it carries its own signed shim; if it does not boot, the
      rescue plan needs a signed entry before this machine is
      trusted).

Report back: machine, firmware version, Secure Boot state,
install time, boot-to-SSH time, failed units, hardware report,
and every place the checklist above did not match reality.
Fix the checklist in the same change as the test notes.

## Rescue mode: what exists today

There is no Oxidation-branded rescue mode. The rescue story is:

1. **Previous deployment.** `bootc rollback` / picking the old
   deployment in GRUB undoes a bad update. It does not help if
   the disk or bootloader itself is broken.
2. **Installer ISO as rescue.** The ISO boots an Anaconda
   environment; a shell is available from the installer
   (Ctrl+Alt+F2 on the graphical installer). From there the
   installed ostree sysroot can be inspected and repaired with
   standard EL10 tools.
3. **Any signed live ISO.** Fedora/Debian live media can mount
   the sysroot read-only for data recovery.

QEMU proof status: the 1.1 ISO boots to the installer
environment under UEFI and legacy BIOS in QEMU (see
[beta-readiness.md](beta-readiness.md) and
`scripts/iso-boot-test.sh`). Re-run 2026-12-24 on
`oxidation-1.1.0-x86_64.iso` (SHA-256
`a076fbffd4d367cd9f172c7af0f4d675dae8feb80a959535e01506e19769085a`):
GRUB shows "Install Oxidation OS 1.1 Azure", and the timeout
screendump shows the graphical installer at its language screen
with Oxidation branding. The script still reports INCONCLUSIVE
because a GUI installer emits no serial or SSH marker; the
screendump, not the exit code, is the evidence. That proves the
image layout and installer start. It does not prove the rescue
shell flow end-to-end, and it says nothing about physical
firmware quirks.
A scripted QEMU rescue proof (boot ISO, get shell, mount an
installed disk, read os-release) is still owed; the Ventoy
checklist above is the hardware version of the same drill.

## Why this matters for the reason to use it

[why-oxidation.md](why-oxidation.md) says bare-metal testing is
thin and Secure Boot is proven in QEMU only. That stays true
until a checklist run above is recorded here with a date and a
machine. Until then: VM and cloud image are the supported beta
paths, bare metal is an experiment you run on a spare machine
with a rescue stick in hand.
