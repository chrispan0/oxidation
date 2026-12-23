# Oxidation on DigitalOcean

Read [vps.md](vps.md) first: no Oxidation image exists for DigitalOcean,
and the bootc-image-builder (BIB) qcow2 used below has booted only in QEMU,
in CI, with a test key ([gate record](release-gates.md#qcow2-boot-proof)). The rootless proof qcow2 that
booted locally on 2026-12-22 is a test artifact; do not upload it. This is
the intended route, untested on DigitalOcean.

## Why this route

DigitalOcean Custom Images accept uploaded qcow2 and raw (`.img`) images
(also VHDX/VDI/VMDK, gzip/bzip2-compressed), up to 100 GB uncompressed,
requiring cloud-init and sshd configured to run on boot. Official docs:
<https://docs.digitalocean.com/products/custom-images/how-to/upload/>

## Cloud-init datasource order

DigitalOcean requires that the image's cloud-init configuration does **not**
list `NoCloud` before `ConfigDrive`, and warns Droplets "will not
function properly" otherwise. Oxidation ships
`[ ConfigDrive, DigitalOcean, Hetzner, Vultr, OpenStack, Ec2, GCE, Azure, NoCloud, None ]`
(`rootfs/etc/cloud/cloud.cfg.d/99-oxidation.cfg`), which meets that
requirement and includes the `DigitalOcean` datasource. Run
`cloud-init clean` before imaging so first boot re-detects. Key/user-data
injection on DigitalOcean is still unverified; do not work around a
failure by enabling password SSH: the image is key-only on purpose,
and DigitalOcean likewise requires an SSH key for Droplets from custom
images (password auth disabled, no panel root-password reset).

## Steps (untested on DigitalOcean)

1. Build the qcow2 and checksum it:

   ```sh
   scripts/build-image.sh
   sudo scripts/build-qcow2.sh        # output/qcow2/disk.qcow2
   sha256sum output/qcow2/disk.qcow2
   ```

   DigitalOcean also requires ext3/ext4 filesystem support in the image;
   confirm what bootc-image-builder produced before uploading, since the
   installer plan uses xfs for the immutable root. If DigitalOcean rejects
   or mishandles it, that is a real incompatibility to record, not to paper
   over.
2. Upload via Control Panel (Images -> Custom Images, upload or import from
   URL), `doctl compute image create`, or the API. Pick the region; the
   image is only available where you put it. Custom-image storage is billed
   per GB-month by DigitalOcean.
3. Create a Droplet from the custom image: x86_64 plan, disk at least the
   image size, **add your SSH key** (required), and paste
   [`examples/cloud-init.yaml`](../examples/cloud-init.yaml) as user data
   with your real public key and hostname substituted.
4. Apply a DigitalOcean Cloud Firewall: inbound SSH (22) from your address,
   Cockpit (9090) from your address only or not at all (SSH tunnel
   instead). The in-OS firewalld already allows only ssh + cockpit; the
   provider firewall is the outer layer.
5. Log in as `oxidation` with your key and run the verification checklist
   in [vps.md](vps.md#first-boot-verification-checklist). Confirm the
   datasource that was actually used with `cloud-init status --long`:
   its `detail:` line should name `DataSourceDigitalOcean` (or
   `DataSourceConfigDrive`). Plain `cloud-init status` prints only
   the run state and cannot show this; equivalently,
   `cloud-init status --format json` reports it in the `datasource`
   key (lowercased, e.g. `digitalocean`).
6. Snapshot the verified Droplet if you want a reusable image, named with
   the source digest/date.

## Caveats specific to DigitalOcean

- No marketplace listing exists or is planned in this guide; Custom Images
  are private to your account.
- If first boot has no key and no user data applied, check which
  datasource cloud-init selected before debugging anything else; use the
  Droplet console/rescue or rebuild rather than weakening sshd.
- Updates are automatic by default (staged daily, reboot in the
  configured window; opt out in `/etc/oxidation/update.conf`):
  `bootc upgrade --check`, stage, reboot
  manually in your window. DigitalOcean snapshots/backups are the
  provider-level rollback; `bootc rollback` is the in-OS one. Neither has
  been exercised on DigitalOcean yet.
