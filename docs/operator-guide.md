# Operator guide

How to build Oxidation, install it in a test VM, check the first boot,
and what upgrade, rollback, and recovery look like. Oxidation is
staging / pre-alpha and not for production. Open gates are tracked in
[beta-readiness.md](beta-readiness.md); tool-level troubleshooting is in
[beta-runbook.md](beta-runbook.md#9-troubleshooting).

## What is proven and what is not

| Step | State |
|---|---|
| Build the bootc container image | Works; `bootc container lint` is clean in CI |
| Rootless proof ISO install | 2026-12-22, QEMU: unattended Anaconda install in 115s; the installed disk booted with key-only SSH, systemd `running` (0 failed units), SELinux Enforcing |
| Rootless qcow2 install | 2026-12-22, QEMU: install in 135s, qcow2 booted standalone, `qemu-img check` clean |
| bootc-image-builder (BIB) ISO and qcow2 | **Not boot-tested.** Needs rootful Podman (sudo locally, or CI) |
| Upgrade and rollback on a booted host | **Unproven** |
| Recovery steps below | **Unproven**; written from the code and the mechanism, not from a drill |
| GUI installer | **Not done.** The live GUI gate failed on 2026-12-22: the kernel append was present, the installer binary was missing from the proof ISO. Real `--live-gui` BIB builds stay refused |
| Published image | **None.** Nothing is on GHCR or Docker Hub, and there is no signed release |
| Real hardware, Secure Boot | Not tested with these installs |

The rootless proofs are installer-produced test artifacts, not BIB
artifacts. They embed a throwaway SSH key. Do not publish them and do not
use them as production installs. The evidence is in
[beta-readiness.md](beta-readiness.md#rootless-qcow2-boot-proof-2026-12-22)
and [installer-live.md](installer-live.md#rootless-proof-iso-non-sudo-not-bootc-image-builder).

What you are running:

- systemd is PID 1. `oxidation-init` is a prototype, not the shipped init.
- The kernel, glibc, systemd, and OpenSSH are upstream C from the
  AlmaLinux 10 base. The Oxidation Rust crates contain no `unsafe` code
  (workspace lint `unsafe_code = "deny"`).
- Telemetry is opt-in only, disabled by default, with no default endpoint
  ([telemetry.md](telemetry.md)).
- Oxidation is licensed under Apache-2.0 only; upstream packages keep
  their own licenses.

## Prerequisites

For the rootless path, on an x86_64 Linux host:

- A checkout of this repository, and rootless Podman.
- `skopeo`, `curl`, `python3`, `xorriso`, `sha256sum`, and `ssh-keygen`.
- `qemu-system-x86_64`, `qemu-img`, an SSH client, and OVMF firmware
  (set `OX_OVMF_CODE` if it is not found).
- Writable `/dev/kvm`. Without it QEMU falls back to slow emulation and
  the install can exceed its timeout.
- Free disk for the container image, the OCI export, the ISO, and a
  sparse 20 GiB target. [build.md](build.md) budgets roughly 20 GB.
- Network access for the image build and the AlmaLinux boot ISO, which is
  checked against a pinned SHA-256.
- Free local ports 2223 (SSH) and 9091 (Cockpit), or set `OX_SSH_PORT`
  and `OX_COCKPIT_PORT`.

Run the scripts from the repository root, without sudo.

## Build the image

```sh
scripts/build-image.sh
podman run --rm localhost/oxidation:dev bootc container lint
podman run --rm localhost/oxidation:dev oxctl status
```

This produces `localhost/oxidation:dev`. It stays in your local Podman
storage; nothing is pushed.

## Install

These are the only install paths that have been run end to end. Both
install to a disk file in QEMU. The Kickstart they use erases its target
disk (`/dev/vda`) without asking, so **do not boot the proof ISO on a
real machine or attach a disk you care about.**

### Option A: rootless qcow2 (one command, keeps the disk)

```sh
scripts/build-qcow2-rootless.sh --dry-run
scripts/build-qcow2-rootless.sh
```

The script generates a throwaway key, builds the proof ISO, installs it
to `output/qcow2-rootless/disk.qcow2`, checks the installed system over
SSH, boots the qcow2 standalone, and writes `disk.qcow2.sha256` and
`manifest.txt` (`mode=rootless-iso-install-not-bib`). It never overwrites
an earlier result. To run it again, pass a new `--output-dir` or move the
old directory aside.

### Option B: rootless proof ISO, step by step

Make a key for the test rather than using a personal one:

```sh
mkdir -p output/proof-key
ssh-keygen -t ed25519 -N '' -f output/proof-key/id_ed25519
scripts/build-iso-rootless-proof.sh --ssh-pubkey-file output/proof-key/id_ed25519.pub
scripts/iso-install-test.sh --key output/proof-key/id_ed25519 \
  --target output/rootless-proof/installed.qcow2 \
  output/rootless-proof/oxidation-proof.iso
```

A `--target` you supply is kept; without it the scratch disk is deleted.
Exit 0 means installed and booted with every probe passing, 1 is a
failure, 2 a usage error, and 3 is inconclusive (still installing at the
timeout), which proves nothing either way.

### Paths that are not ready

- **BIB qcow2 and ISO** (`scripts/build-qcow2.sh`, `scripts/build-iso.sh`,
  or `scripts/boot-proof.sh` for the whole sequence): need rootful Podman
  and are not boot-tested. Procedure: [build.md](build.md) and
  [release-gates.md](release-gates.md#qcow2-boot-proof).
- **`oxidation-installer`**: dry-run only; it cannot install to a disk.
  A Kickstart it renders can erase a disk through Anaconda. Read
  [installer-safety.md](installer-safety.md) and run `--safety-check`
  before using one.

## Verify the first boot

Both scripts check user, PID 1, deployment, and systemd state before
reporting success. They print the SELinux mode without requiring
Enforcing, so read that line. To look yourself, boot a copy so the
recorded checksum of the original stays valid:

```sh
cp --reflink=auto output/qcow2-rootless/disk.qcow2 output/qcow2-rootless/work.qcow2
OX_SSH_PORT=2223 OX_COCKPIT_PORT=9091 \
  scripts/boot-test.sh output/qcow2-rootless/work.qcow2
```

The serial console takes over that terminal; Ctrl-A then `x` quits QEMU.
From a second terminal in the repository root:

```sh
ssh -i output/qcow2-rootless/throwaway-key -o IdentitiesOnly=yes \
  -o UserKnownHostsFile=output/qcow2-rootless/known_hosts \
  -p 2223 oxidation@127.0.0.1
```

For option B, use its target disk and key instead. Then, in the guest:

| Check | Command | Expect |
|---|---|---|
| Init | `cat /proc/1/comm` | `systemd` |
| systemd state | `systemctl is-system-running` | `running` |
| Failed units | `systemctl --failed --no-pager` | none |
| SELinux | `getenforce` | `Enforcing` |
| Deployment | `rpm-ostree status` | one booted deployment |
| Image mode | `ls /run/ostree-booted` | the file exists |
| Summary | `oxctl status`, `oxctl doctor` | see below |

To see which login methods the server offers, connect from the host
without any. It must be refused, and the error lists the methods:

```sh
ssh -F /dev/null -o PreferredAuthentications=none \
  -o UserKnownHostsFile=output/qcow2-rootless/known_hosts \
  -p 2223 oxidation@127.0.0.1
```

A password cannot work on a proof install even if the method is listed,
because the Kickstart locks the passwords of both `root` and `oxidation`.

**For the same reason, the proof login cannot become root**: `sudo` has
no password to accept. `bootc status` needs root, which is why the table
uses `rpm-ostree status`. Expect `oxctl doctor` to report its `bootc`
check as failed and exit 1 for this user; judge the other checks on their
own lines.

`oxidation-firstboot` is a separate tool that stages files under a root
directory. It does not configure the running host and is not part of these
installs. See [first-boot.md](first-boot.md).

## Upgrade

**Unproven on a booted host, and not possible on a proof install as
built.** The proof login has no root access. The installed deployment also
records its source as a path on the install media
(`/run/install/repo/container`), not a registry, and no published image
exists to upgrade to.

The rest of this section applies to a host where you have root and the
booted image comes from a registry you control. It describes what the
tools do, tested so far only against fake `bootc` and `systemctl`
executables.

1. Take a [backup](#backups) and store it off the host.
2. Check and preview. Neither command stages anything:

   ```sh
   sudo oxctl update-check
   sudo oxpkg update
   ```

3. Stage the new deployment:

   ```sh
   sudo oxpkg update --apply
   ```

   `oxpkg` refuses if units have already failed or a deployment is already
   staged. It checks again after staging and runs `bootc rollback` itself
   if that check fails. `sudo oxctl update --apply` is a thinner wrapper
   around `bootc upgrade` without those checks.
4. Reboot when you are ready (`sudo systemctl reboot`). The staged image
   takes effect only then. Nothing reboots on its own: `auto_reboot`
   defaults to false ([update.md](update.md)).
5. Repeat the first-boot checks, and run `sudo bootc status`.

Exit codes for `oxpkg update` and `oxpkg rollback`: 0 ok, 1 refused or
failed, 2 usage, **3 the automatic rollback failed or could not be
verified, so inspect the host before rebooting.**

The image has no signature policy, so the host does not check that an
update is signed. Verification is manual
([supply-chain.md](supply-chain.md#host-side-bootc-policy)).

## Roll back

**Unproven on a booted host.** Rollback needs an earlier deployment. A
fresh install has only one, so there is nothing to roll back to until an
upgrade has been booted.

```sh
sudo oxctl rollback-list
sudo oxpkg rollback
sudo oxpkg rollback --apply
sudo systemctl reboot
```

The second command is a preview. `sudo oxctl rollback --apply` is the
thinner wrapper around `bootc rollback`. After the reboot, repeat the
first-boot checks.

`/var` persists across deployments, so rolling back the OS does not undo
changes to data there. Use a backup for that. If `oxpkg` refuses, read
the reason and run `sudo oxpkg status` before considering `--force`. Do
not edit `/var/lib/oxidation` or OSTree state to get past a refusal.

## Recovery

### The host does not boot

1. Read the console. For a test VM, run the command below, which leaves
   the disk unmodified, then read the log. Install runs also leave
   `serial-install.log` and `serial-boot.log` in their log directory
   (`output/qcow2-rootless/install-test` or `output/iso-install-test`).

   ```sh
   OX_SSH_PORT=2223 OX_COCKPIT_PORT=9091 scripts/boot-test.sh --check \
     --log output/boot-debug.log output/qcow2-rootless/disk.qcow2
   ```

2. If the failure followed an upgrade, the previous deployment should be
   selectable in the boot menu. This has not been tested on Oxidation.
   Picking it there may not change the default, so read
   `sudo bootc status` before you roll back or reboot again.
3. On a fresh proof install there is no earlier deployment and no root
   login. Reinstall.

### SSH access is lost

1. Rule out the client side: right port, right key, key mode 600, and a
   stale `known_hosts` entry after a reinstall.
2. If you have another way in (the provider console or Cockpit, with an
   account that has a password and sudo), check `systemctl status sshd`,
   `sudo firewall-cmd --list-all`, and the account's
   `~/.ssh/authorized_keys`.
3. On a proof install there is no such path, because both passwords are
   locked. If the throwaway key is lost, reinstall.

On any host you intend to keep, arrange and test a second way in before
you need it.

### Reinstall

A reinstall erases the target disk. There is no in-place repair installer.

1. Copy off anything you need and [verify the backup](#backups).
2. Install to a **new** disk file: option A with a new `--output-dir`, or
   option B's install command with a new `--target`. Keep the old disk
   until the new system is checked.
3. Repeat the first-boot checks.
4. Restore data into a separate directory first, as below.

### Backups

`oxidation-backup` is a prototype. The `Containerfile` installs it at
`/usr/libexec/oxidation-backup` (not on `PATH`), with no timer, so nothing
is backed up unless you run it. Reading all of `/etc` and `/var/lib` needs
root, which a proof install does not offer.

```sh
sudo /usr/libexec/oxidation-backup snapshot --source /etc --source /var/lib --dest /mnt/backup/host-a
sudo /usr/libexec/oxidation-backup snapshot --source /etc --source /var/lib --dest /mnt/backup/host-a --apply
sudo /usr/libexec/oxidation-backup verify --snapshot /mnt/backup/host-a
```

The first command is a dry run. Put `--dest` on separate storage: the
default destination is on the same disk and does not survive a reinstall.

Restore into an empty directory, then inspect it:

```sh
sudo /usr/libexec/oxidation-backup restore --snapshot /mnt/backup/host-a --target-root /mnt/recovery
sudo /usr/libexec/oxidation-backup restore --snapshot /mnt/backup/host-a --target-root /mnt/recovery --apply
```

Ownership, ACLs, xattrs, and SELinux labels are **not** restored, and
snapshots are not encrypted. Reapply ownership and labels before using
restored files. Stop databases or use their own dump tools before a
snapshot. Limits and the full runbook: [backup.md](backup.md).

## Getting help

GitHub issues are the only support channel, with no response-time promise
([SUPPORT.md](../SUPPORT.md)). Include the commit, the exact command, its
output and exit code, and the serial log. Remove keys, tokens, and
addresses first. Report vulnerabilities through
[SECURITY.md](../SECURITY.md), not a public issue.
