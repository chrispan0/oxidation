# Oxidation on Vultr

Read [vps.md](vps.md) first: no Oxidation image exists for Vultr, and
neither the bootc-image-builder (BIB) qcow2 nor the BIB ISO is boot-proven
(both need rootful podman via sudo or CI). The rootless proof ISO that
installed and booted locally on 2026-12-22 is a test artifact; do not upload
it. This is the intended route, untested on Vultr.

## Why this route

Vultr does not import qcow2 disk images. Its bring-your-own-OS routes are a
**custom ISO** (upload by public URL, under 10 GB, `.iso` filename, direct
link with no auth/query/redirects, at most two stored ISOs per account) and
**snapshots** of instances you already built. Vultr also supports cloud-init
user data on instances. Vultr guide (PDF):
<https://docs.vultr.com/public/doc-assets/pdfs/article/how-to-upload-and-use-custom-isos-on-vultr.pdf>

So on Vultr, Oxidation arrives one of two ways, both unproven on Vultr today:

1. **Custom ISO install** — build an Oxidation ISO (`scripts/build-iso.sh`
   exists; no BIB ISO has been boot-tested), upload it, deploy an instance from
   it, and complete installation via the Vultr console. Installing from a
   custom ISO disables the default credentials Vultr shows for the
   instance; your only login is what the installer/cloud-init set up
   (key-only SSH as `oxidation`).
2. **Snapshot** — build Oxidation on a Vultr instance some other way first
   (for example the ISO route once it works), verify it, snapshot it, and
   deploy further instances from that snapshot. A snapshot of an unverified
   boot is not a release.

There is no third route where you upload `disk.qcow2` and Vultr runs it.
Do not rename a qcow2 to `.iso`; it will not boot.

## Steps (once a BIB ISO boots locally)

1. Build the ISO, checksum it, and host it at a direct public URL Vultr can
   fetch (object storage with a public link works; the URL must end in
   `.iso` with no query string). Remember the hosted ISO is public to
   anyone with the link — it must contain no private keys or secrets.
2. In the Vultr console (Orchestration -> ISOs -> Add ISO), or with
   `vultr-cli iso create --url <ISO_URL>`, add it and wait for status
   `completed`.
3. Deploy a Cloud Compute instance from the custom ISO: x86_64 plan, disk
   sized for the install, your SSH key selected, and
   [`examples/cloud-init.yaml`](../examples/cloud-init.yaml) as cloud-init
   user data with your real public key and hostname substituted.
4. Attach a Vultr firewall group: inbound SSH (22) from your address,
   Cockpit (9090) from your address only or not at all (SSH tunnel
   instead). In-OS firewalld already allows only ssh + cockpit.
5. Complete any installer steps in the Vultr console, detach the ISO when
   installation is done so the instance boots from disk, then log in as
   `oxidation` with your key and run the verification checklist in
   [vps.md](vps.md#first-boot-verification-checklist).
6. Snapshot the verified instance for reuse, named with the source
   digest/date, and delete the uploaded ISO if you no longer need it (two-
   ISO account limit).

## Caveats specific to Vultr

- **Cloud-init datasource:** the shipped `datasource_list` includes
  `Vultr` (see [vps.md](vps.md#cloud-init-datasources)), so Vultr user
  data and key injection should be recognised; this is unverified on
  Vultr, so plan on console access for first boot. Never fix a lockout
  by enabling password SSH in a rebuilt image without recording why.
- The ISO route depends on the installer actually installing to disk;
  `oxidation-installer` destructive installation is still unimplemented
  (dry-run/Kickstart only, see [installer.md](installer.md)), so today
  there is nothing honest to upload to Vultr yet.
- Updates stay staged and opt-in: `bootc upgrade --check`, stage, reboot
  manually. Vultr snapshots/backups are the provider-level rollback;
  `bootc rollback` is the in-OS one. Neither has been exercised on Vultr.
