# Oxidation Pure: A/B upgrade + rollback design (track 3 input, 2026-12-24)

> **Status: design input and proof record, not the contract.**
> Where this note conflicts with
> [pure-boot-update.md](pure-boot-update.md) — bootloader
> (systemd-boot/GRUB here vs `oxidation-boot`), update manifest
> (JSON + cosign here vs canonical `manifest.txt` + ed25519),
> and slot layout (ESP-held payloads here vs root-a/root-b
> partitions) — pure-boot-update.md wins. What stays canonical
> here is the track-3 static-musl proof record and its sizes.
> Release-artifact signing is [pure-signed-artifacts.md](pure-signed-artifacts.md).

At design time Pure was called Oxidation 2.0 BETA (Chris,
2026-12-24 evening); the current version is 2.4.0-alpha
Bronze. It is a fully Rust userspace on a
well-kept Linux kernel. The AlmaLinux/bootc/systemd appliance is donor
code only. This note designs Pure's atomic update story without
bootc/ostree, and records what the track-3 QEMU proof does and does
not establish. Nothing here is shipped product yet.

## Image shape

One signed, content-addressed bundle per release:

- `vmlinuz` (upstream LTS/stable kernel, distro-maintained config;
  building our own kernel is out of scope) + modules for that kernel
- `initramfs.cpio.zst` = the whole Rust userspace in the proof slice;
  later split: stage-1 initramfs (mounts, slot selection, dm-verity
  check) + read-only rootfs image (erofs/squashfs) for the full system
- manifest (JSON): version, kernel version, SHA-256 of every part,
  slot compatibility, minimum bootloader version; cosign-signed,
  SBOM attached, same supply-chain bar as the appliance publish

## A/B slots

Disk layout (GPT): ESP (FAT, both slots' kernel+initramfs+manifest,
bootloader entries) + rootfs-A + rootfs-B (read-only images) +
`/var` (persistent state, never touched by updates) + optional swap.

- Bootloader (systemd-boot or GRUB; bootloader is firmware-side, not
  userspace) reads a boot-counting state file on the ESP:
  `slot=A tries=3` style, the systemd-boot boot-counting scheme.
- Update writes the *inactive* slot only, verifies manifest hashes
  (and dm-verity root hash where used), fsyncs, then flips the
  default entry with tries=3. The running slot is never modified,
  so a power cut mid-update leaves a bootable system.
- Stage-1 (`oxidation-pure-init`) reports `ox.slot=`/`ox.version=`
  from the kernel cmdline; the supervisor's health gate (agent
  /healthz 200 + no failed services) marks the boot good and clears
  the try counter. Three failed tries and the bootloader falls back
  to the previous slot automatically: rollback needs no userspace
  cooperation from the broken slot.
- Manual rollback = flip the default entry back; the old slot is
  intact until the next update overwrites it. That is the whole
  mechanism: no ostree repo, no layer deltas, no package manager on
  the device. Update download is the full bundle (kernel+userspace);
  delta updates (e.g. casync-style chunking of the rootfs image) are
  a later optimization, measured before claimed.
- `/var` schema migrations must be backward-compatible one release,
  because rollback boots old code against new state. Config lives in
  `/var`, defaults in the read-only rootfs.

## What the track-3 proof establishes (and does not)

Track-3 proof (2026-12-24, independent of milestone 1 in
docs/pure.md, which supersedes its stage-1): static musl Rust
userspace (stage-1 exec'ing oxidation-init as PID 1, agent, web,
oxctl; no shell/coreutils/systemd/glibc) as an initramfs on Fedora
kernels, booted in QEMU BIOS (SeaBIOS direct kernel) and UEFI
(OVMF + systemd-boot ESP entry), selftest = agent /healthz 200
over loopback raised by rtnetlink, then reboot. Results:
BITSoc (Xeon E5-2690 v3, kernel 6.19.14) BIOS PASS ready at guest
uptime 1.27 s, UEFI PASS 1.33 s; ptasvr (Xeon E5-2670 v1, no
x86-64-v3, kernel 7.2.15) BIOS PASS 1.39 s. Sizes: initramfs
2,030,443 B gzip / rootfs 4,186,501 B uncompressed (init 533,272 B,
oxidation-init 967,512 B, agent 803,848 B, web 1,045,320 B, oxctl
836,424 B), kernel 18,233,704 B. That is the static-musl data point
for the libc gap in docs/pure.md: roughly half milestone 1's
4.4 MiB gzipped initramfs, without SSH/shell/modules, so not
feature-equivalent. Slot/version are cmdline-reported only.

Not established: real disk install, slot flipping, boot counting,
dm-verity, Secure Boot signing chain, networking beyond loopback
(no DHCP/NIC driver config in userspace yet), kernel module loading
(initramfs carries no modules; QEMU virtio is built into the Fedora
kernel config used), bare metal, arm64. Each is a named next step,
not a claim.

## Size honesty

Pure proof sizes are recorded in the track-3 report with exact
bytes: kernel, initramfs gzip, rootfs uncompressed. Comparisons:
appliance image ~2.0 GB uncompressed / ~1.14 GB gzip oci-dir
(2026-12-24 round-4 measure, full firmware) and Debian 13 cloud
image 0.32 GiB (benchmarks/vm-compare). The Pure proof is not a
feature-equivalent system (no SSH login path, no package ecosystem,
no drivers/firmware, no installer), so the size gap is a budget
signal, not a superiority claim.
