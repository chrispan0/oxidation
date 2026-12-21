# Oxidation on DigitalOcean

Read [vps.md](vps.md) first: no Oxidation image exists for DigitalOcean,
and the qcow2 is not yet boot-proven (rootful-podman/sudo blocker on the
build laptop). This is the intended route, untested against Oxidation.

## Why this route

DigitalOcean Custom Images accept uploaded qcow2 and raw (`.img`) images
(also VHDX/VDI/VMDK, gzip/bzip2-compressed), up to 100 GB uncompressed,
requiring cloud-init and sshd configured to run on boot. Official docs:
<https://docs.digitalocean.com/products/custom-images/how-to/upload/>

## Blocker to fix in the image first

DigitalOcean requires that the image's cloud-init configuration does **not**
list `NoCloud` before `ConfigDrive`; their example order is
`[ ConfigDrive, OpenNebula, DigitalOcean, Azure, AltCloud, OVF, MAAS, GCE,
OpenStack, CloudSigma, SmartOS, None, NoCloud ]`, and they warn Droplets
"will not function properly" otherwise. Oxidation currently ships
`[ NoCloud, ConfigDrive, OpenStack, Ec2, GCE, Azure, None ]` with no
`DigitalOcean` datasource at all
(`rootfs/etc/cloud/cloud.cfg.d/99-oxidation.cfg`). **As shipped, expect
key/user-data injection to fail on DigitalOcean.** A DigitalOcean variant
must reorder/trim `datasource_list` (and run `cloud-init clean` before
imaging) before this guide can work. That is image work outside this guide;
do not work around it by enabling password SSH — the image is key-only on
purpose, and DigitalOcean likewise requires an SSH key for Droplets from
custom images (password auth disabled, no panel root-password reset).

## Steps (once the qcow2 boots and the datasource is fixed)

1. Build the qcow2 and checksum it:

   ```sh
   scripts/build-image.sh
   sudo scripts/build-qcow2.sh        # output/qcow2/disk.qcow2
   sha256sum output/qcow2/disk.qcow2
   ```

   DigitalOcean also requires ext3/ext4 filesystem support in the image;
   confirm what bootc-image-builder produced before uploading, since the
   installer plan uses xfs for the immutable root — if DigitalOcean rejects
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
   in [vps.md](vps.md#first-boot-verification-checklist). Confirm
   `cloud-init status` shows the DigitalOcean/ConfigDrive datasource was
   actually used.
6. Snapshot the verified Droplet if you want a reusable image, named with
   the source digest/date.

## Caveats specific to DigitalOcean

- No marketplace listing exists or is planned in this guide; Custom Images
  are private to your account.
- If first boot has no key and no user data applied, assume the datasource
  gap above before debugging anything else; use the Droplet console/rescue
  or rebuild rather than weakening sshd.
- Updates stay staged and opt-in: `bootc upgrade --check`, stage, reboot
  manually in your window. DigitalOcean snapshots/backups are the
  provider-level rollback; `bootc rollback` is the in-OS one. Neither has
  been exercised on DigitalOcean yet.
