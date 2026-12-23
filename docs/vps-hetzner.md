# Oxidation on Hetzner Cloud

Read [vps.md](vps.md) first: no Oxidation image exists for Hetzner, and the
bootc-image-builder (BIB) qcow2 used below has booted only in QEMU, in CI,
with a test key ([gate record](release-gates.md#qcow2-boot-proof)). The rootless proof qcow2 that booted locally
on 2026-12-22 is a test artifact; do not deploy it. This is the intended
route, untested on Hetzner.

## Why this route

Hetzner Cloud has no custom-image import/upload endpoint. The community-
documented route is: create a plain VM from a stock image, boot it into
Hetzner's rescue system, write your raw disk image onto its disk with `dd`,
reboot, and snapshot the result if you want a reusable image. Hetzner
community tutorial: <https://community.hetzner.com/tutorials/deploy-img-to-cloud-server/>

## Steps (untested on Hetzner)

1. Build and convert. qcow2 cannot be `dd`'d directly; convert to raw and
   checksum both files:

   ```sh
   scripts/build-image.sh
   sudo scripts/build-qcow2.sh        # output/qcow2/disk.qcow2
   qemu-img convert -f qcow2 -O raw output/qcow2/disk.qcow2 oxidation.raw
   sha256sum oxidation.raw
   ```

2. Create a plain Hetzner Cloud server (any stock image; it will be
   overwritten), x86_64 type, disk at least as large as `oxidation.raw`,
   with your SSH key attached for rescue access. Add a Hetzner Cloud
   firewall allowing only SSH (22) from your address, plus Cockpit (9090)
   from your address only if you want it reachable at all.
3. Enable the rescue system for the server in the console (or
   `hcloud server enable-rescue <server>`), note the one-time root
   password if you did not attach a key, and reset/power-cycle into rescue.
4. Stage the raw image somewhere that is not the target disk: an attached
   Hetzner volume, or stream it over SSH. Verify the checksum in rescue
   before writing anything.
5. Identify the target disk in rescue (`lsblk`; typically `/dev/sda`).
   Writing to the wrong device destroys the volume copy instead. Then:

   ```sh
   dd if=oxidation.raw of=/dev/sda bs=4M status=progress conv=fsync
   sync
   ```

   This erases the plain VM's stock OS. There is no undo except recreating
   the server.
6. Disable rescue, reboot, and watch the console. First boot should run
   cloud-init, regenerate SSH host keys, and come up with firewalld
   allowing SSH + Cockpit only.
7. Log in as `oxidation` with your key (key-only; root and password SSH are
   disabled in the image) and run the verification checklist in
   [vps.md](vps.md#first-boot-verification-checklist).
8. If it verifies, snapshot the server to get a reusable Hetzner image.
   Name it with the source image digest/date; a snapshot of an unverified
   boot is not a release.

## Caveats specific to Hetzner

- **Cloud-init datasource:** the shipped `datasource_list` includes
  `Hetzner` (see [vps.md](vps.md#cloud-init-datasources)), so user-data
  and key injection from Hetzner metadata should be recognised; this is
  unverified on Hetzner, so keep rescue/console access for first boot.
  [`examples/cloud-init.yaml`](../examples/cloud-init.yaml) is the shape
  to use.
- **Firmware:** newer Hetzner server types boot UEFI by default; the image
  needs an EFI system partition that the firmware finds. Unverified until
  first boot. If the console drops to a UEFI shell, that is the first
  suspect, not the network.
- **Architecture:** an x86_64 image needs an x86 server type; do not try to
  `dd` it onto an Arm (CAX) server.
- Updates are automatic by default (staged daily, reboot in the
  configured window; opt out in `/etc/oxidation/update.conf`):
  `bootc upgrade --check`, stage, reboot
  manually. Hetzner snapshots are your provider-level rollback; `bootc
  rollback` is the in-OS one. Neither has been exercised on Hetzner yet.
