# Oxidation on a VPS

Status, stated plainly first, because everything below depends on it:

- **No Oxidation provider image exists.** There is no Hetzner, DigitalOcean,
  or Vultr marketplace/catalogue image, no published qcow2/raw/ISO download,
  and no signed release to upload. Anyone offering one is not us.
- **The bootc qcow2 is not yet boot-proven.** `scripts/build-qcow2.sh`
  (bootc-image-builder) needs rootful podman via sudo on the build laptop;
  that step has not been run end to end, so no Oxidation disk image has
  booted anywhere yet, locally or on a provider. See
  [getting-started.md](getting-started.md) and [build.md](build.md).
- What does exist today: the bootc container image builds from source
  (`scripts/build-image.sh` -> `localhost/oxidation:dev`, AlmaLinux 10 bootc
  base pinned by digest), and a plain provider VM (a stock image you rent
  as a throwaway/rescue host) works as the staging point described in the
  Hetzner guide. That plain VM is not Oxidation.

These guides are therefore **the intended path once the qcow2 boots**, written
now so the first real deployment is a checklist, not improvisation. Treat
every provider step as untested against Oxidation until a boot is recorded.

## Provider guides

- [Hetzner Cloud](vps-hetzner.md) — no image-import endpoint; rescue system
  plus `dd` of a raw image, then snapshot.
- [DigitalOcean](vps-digitalocean.md) — Custom Images accept qcow2/raw, with
  a cloud-init datasource ordering requirement Oxidation does not meet yet.
- [Vultr](vps-vultr.md) — custom ISO upload or snapshot; no qcow2 import.

## Common shape, whichever provider

1. Build the image yourself from this repo and record its digest/checksum.
   Do not upload an image someone else built for you.
2. Get the disk image onto the provider by that provider's route above.
3. Create the smallest plain VM that fits (x86_64; EL10 needs x86-64-v3 —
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
  `oxidation` (wheel, locked password, NOPASSWD sudo), so the injected key
  is root-equivalent — protect it like root. See [security.md](security.md).
- **Firewall: SSH + Cockpit only.** The shipped firewalld public zone allows
  the `ssh` and `cockpit` (TCP 9090) services and nothing else. Cockpit is
  an admin web UI: also restrict 9090 at the provider firewall to your own
  address, or remove the `cockpit` service and reach it over an SSH tunnel
  (`ssh -L 9090:localhost:9090 oxidation@<host>`). Do not leave 9090 open to
  the world on an unproven image.
- **SELinux enforcing, immutable `/usr`.** You do not `dnf install` into a
  running system; changes go into a new image and arrive via `bootc upgrade`
  with `bootc rollback` as the way back.
- **Staged updates are opt-in.** A staged bootc deployment never reboots
  automatically by default (`auto_reboot=false` in
  `rootfs/etc/oxidation/update.conf`). Check with `bootc upgrade --check`
  (or `oxctl update-check`), stage with `bootc upgrade`, reboot manually in
  your own window. Only set `auto_reboot=true` plus the reboot-window timer
  if you deliberately want unattended reboots. See [first-boot.md](first-boot.md).

## Known cloud-init gap

The shipped datasource list is
`[ NoCloud, ConfigDrive, OpenStack, Ec2, GCE, Azure, None ]`
(`rootfs/etc/cloud/cloud.cfg.d/99-oxidation.cfg`). It does **not** include
the `DigitalOcean`, `Hetzner`, or `Vultr` datasources, and DigitalOcean
explicitly warns that listing `NoCloud` before `ConfigDrive` breaks Droplets
from custom images. So provider user-data/SSH-key injection may not be
picked up at all on these three providers until a per-provider variant trims
and reorders `datasource_list`. That fix is image work, not something a
user-data file can do for itself. Plan for console/rescue access on first
boot, and do not report a provider as "working" until key injection is seen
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

The Rust workspace declares MIT OR Apache-2.0 (so Apache-2.0 terms are
available); the base image and upstream packages keep their own licences,
and a final project licence decision is still open. See [faq.md](faq.md).
Deploying on a VPS does not change any of that.
