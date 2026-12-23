# Oxidation on Vultr

Read [vps.md](vps.md) first: no Oxidation image exists for Vultr. A
bootc-image-builder (BIB) ISO installed and booted in QEMU in CI on
2026-12-22 ([gate record](release-gates.md#ci-iso-proof)), never on Vultr.
That ISO and the local rootless proof ISO are test artifacts. Do not upload
either. This is the intended route, untested on Vultr.

## Why this route

Vultr does not import qcow2 disk images. Its bring-your-own-OS routes are a
**custom ISO** (upload by public URL, under 10 GB, `.iso` filename, direct
link with no auth/query/redirects, at most two stored ISOs per account) and
**snapshots** of instances you already built. Vultr also supports cloud-init
user data on instances. Vultr guide (PDF):
<https://docs.vultr.com/public/doc-assets/pdfs/article/how-to-upload-and-use-custom-isos-on-vultr.pdf>

So on Vultr, Oxidation arrives one of two ways, both unproven on Vultr today:

1. **Custom ISO install**: build an Oxidation ISO (`scripts/build-iso.sh`
   works in the CI proof), upload it, deploy an instance from
   it, and complete installation via the Vultr console. Installing from a
   custom ISO disables the default credentials Vultr shows for the
   instance; your only login is what the installer/cloud-init set up
   (key-only SSH as `oxidation`).
2. **Snapshot**: build Oxidation on a Vultr instance some other way first
   (for example the ISO route once it works), verify it, snapshot it, and
   deploy further instances from that snapshot. A snapshot of an unverified
   boot is not a release.

There is no third route where you upload `disk.qcow2` and Vultr runs it.
Do not rename a qcow2 to `.iso`; it will not boot.

## Steps (untested on Vultr)

1. Build the ISO, checksum it, and host it at a direct public URL Vultr can
   fetch (object storage with a public link works; the URL must end in
   `.iso` with no query string). Follow
   [option C](operator-guide.md#option-c-installer-iso-with-your-own-settings),
   and leave out any password hash because the file will be public. Remember the hosted ISO is public to
   anyone with the link. It must contain no private keys or secrets.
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
- The ISO route installs through Anaconda and your Kickstart, which erases
  the instance disk. `oxidation-installer` itself does not install
  ([installer.md](installer.md)).
- Updates are automatic by default (staged daily, reboot in the
  configured window; opt out in `/etc/oxidation/update.conf`):
  `bootc upgrade --check`, stage, reboot
  manually. Vultr snapshots/backups are the provider-level rollback;
  `bootc rollback` is the in-OS one. Neither has been exercised on Vultr.
