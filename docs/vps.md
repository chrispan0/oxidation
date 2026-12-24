# Oxidation on a VPS

Status, stated plainly first, because everything below depends on it:

- **No Oxidation provider image exists.** There is no Hetzner, DigitalOcean,
  or Vultr marketplace/catalogue image, no published qcow2/raw/ISO download,
  and no signed release to upload. Anyone offering one is not us.
- **The qcow2 has booted only in QEMU, with a test key.** The
  `scripts/build-qcow2.sh` (bootc-image-builder, BIB) proof passed in CI on
  commit `4250336`. Your upload must not embed that key, so login depends on
  cloud-init, which is unproven. See
  [release-gates.md](release-gates.md#qcow2-boot-proof) and
  [build.md](build.md).
- **ISO installs have booted in QEMU, on no provider.** A BIB ISO passed in
  CI on 2026-12-22 ([gate record](release-gates.md#ci-iso-proof)). The same
  day a rootless
  proof ISO installed the image in QEMU, and a qcow2 installed the same way
  booted standalone, with key-only SSH and SELinux Enforcing. The proof qcow2 embeds a throwaway SSH key: do not upload
  it. Its login came from the Kickstart, so it says nothing about provider
  cloud-init. See
  [beta-readiness.md](beta-readiness.md#rootless-qcow2-boot-proof-2026-12-22).
- What does exist today: the bootc container image builds from source
  (`scripts/build-image.sh` -> `localhost/oxidation:dev`, AlmaLinux 10 bootc
  base pinned by digest), and a plain provider VM (a stock image you rent
  as a throwaway/rescue host) works as the staging point described in the
  Hetzner guide. That plain VM is not Oxidation.

These guides are therefore **the intended path, not a tested one**, written
now so the first real deployment is a checklist, not improvisation. Treat
every provider step as untested against Oxidation until a boot on that
provider is recorded.

## Provider guides

- [Hetzner Cloud](vps-hetzner.md): no image-import endpoint; rescue system
  plus `dd` of a raw image, then snapshot.
- [DigitalOcean](vps-digitalocean.md): Custom Images accept qcow2/raw;
  the image meets DigitalOcean's cloud-init datasource ordering
  requirement, provider boot still unverified.
- [Vultr](vps-vultr.md): custom ISO upload or snapshot; no qcow2 import.

## Common shape, whichever provider

1. Build the image yourself from this repo and record its digest/checksum.
   Do not upload an image someone else built for you.
2. Get the disk image onto the provider by that provider's route above.
3. Create the smallest plain VM that fits (x86_64; EL10 needs x86-64-v3, so
   check the provider CPU generation if boot fails early; disk at least as
   large as the uncompressed image; 2 GiB RAM is a starting guess, not a
   measured minimum).
4. Inject your SSH public key and hostname via cloud-init user-data
   ([`examples/cloud-init.yaml`](../examples/cloud-init.yaml),
   [`examples/cloud-init-minimal.yaml`](../examples/cloud-init-minimal.yaml)).
   Replace every placeholder key before use.
5. Verify before trusting it (checklist below), then snapshot.

## Access model (as shipped in the image)

- **Key-only SSH.** `rootfs/etc/ssh/sshd_config.d/01-oxidation.conf` sets
  `PermitRootLogin no`, `PasswordAuthentication no`,
  `AuthenticationMethods publickey`. There is no password fallback over SSH;
  if cloud-init does not inject your key, you are locked out and must use
  the provider console/rescue or rebuild. The cloud-init default user is
  `oxidation` (wheel, locked password). Because the password is locked
  and root login is disabled, sudo is passwordless for this user:
  a password-required rule could never authenticate and would leave
  no path to root. **The injected key is therefore root-equivalent**
  (the example user-data files restate the same grant). Protect it
  like root. To require a password, set one first
  (`passwd oxidation`), then change `NOPASSWD` to `PASSWD` in
  `/etc/sudoers.d/90-cloud-init-users`. See [security.md](security.md).
- **Firewall: SSH + Cockpit only.** The shipped firewalld public zone allows
  the `ssh` and `cockpit` (TCP 9090) services and nothing else. Cockpit is
  an admin web UI: also restrict 9090 at the provider firewall to your own
  address, or remove the `cockpit` service and reach it over an SSH tunnel
  (`ssh -L 9090:localhost:9090 oxidation@<host>`). Do not leave 9090 open to
  the world on an unproven image.
- **SELinux enforcing, immutable `/usr`.** You do not `dnf install` into a
  running system; changes go into a new image and arrive via `bootc upgrade`
  with `bootc rollback` as the way back.
- **Background staging is on by default; reboot is your choice.**
  The staging timer stages daily, gated by shipped `auto_update=true`
  in `/etc/oxidation/update.conf`; shipped `auto_reboot=false` and
  the reboot-window timer is disabled, so nothing reboots the host
  for you. A local image origin stages nothing. Opt out of staging
  in that file (the cloud-init example does). See
  [update.md](update.md) and [first-boot.md](first-boot.md).

## Cloud-init datasources

The shipped datasource list is
`[ ConfigDrive, DigitalOcean, Hetzner, Vultr, Oracle, OpenStack, Ec2, GCE, Azure, NoCloud, None ]`
(`rootfs/etc/cloud/cloud.cfg.d/99-oxidation.cfg`). It includes the
`DigitalOcean`, `Hetzner`, `Vultr`, and `Oracle` (OCI) datasources,
and `ConfigDrive` precedes `NoCloud` as DigitalOcean requires for
Droplets from custom images. `Oracle` precedes `OpenStack` because
OCI's metadata service mimics OpenStack's; without that order an OCI
instance is claimed by the OpenStack datasource. OCI boot/key
injection is still unverified, like the other providers. Trim the
list per deployment to the one metadata source you use. Provider
user-data/SSH-key injection is still unverified on all providers: plan for console/rescue access on first boot, and do
not report a provider as "working" until key injection is seen
working there.

## First-boot verification checklist

Run these over SSH (or the provider console) and record the output with the
image digest before calling a deployment good:

```sh
cloud-init status --wait        # done, no errors
getenforce                      # Enforcing
sudo sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|authenticationmethods'
sudo firewall-cmd --list-all    # services: cockpit ssh (nothing else)
oxctl status                    # read-only probe; may report untested paths
sudo bootc status               # deployed image ref/digest, rollback present
systemctl --failed              # no failed units you cannot explain
```

Also confirm from outside: SSH works with your key only, password login is
refused, Cockpit answers only where you intended, and no other ports are
open (`nmap` from your own machine is enough).

## Licence

Oxidation is licensed under Apache-2.0 only (see `LICENSE` in the
repository); the base image and upstream packages keep their own
licences. See [faq.md](faq.md).
Deploying on a VPS does not change any of that.
