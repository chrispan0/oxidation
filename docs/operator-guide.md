# Operator guide

How to install Oxidation (VM, cloud, or bare metal), check the first
boot, and what upgrade, rollback, and recovery look like. Oxidation
1.1 Azure is a beta and not for production. Open gates are tracked in
[beta-readiness.md](beta-readiness.md); tool-level troubleshooting is in
[beta-runbook.md](beta-runbook.md#9-troubleshooting).

## What is proven and what is not

| Step | State |
|---|---|
| Build the bootc container image | Works; `bootc container lint` is clean in CI |
| Rootless proof ISO install | 2026-12-22, QEMU: unattended Anaconda install in 115s; the installed disk booted with key-only SSH, systemd `running` (0 failed units), SELinux Enforcing |
| Rootless qcow2 install | 2026-12-22, QEMU: install in 135s, qcow2 booted standalone, `qemu-img check` clean |
| bootc-image-builder (BIB) ISO | Passed in CI on 2026-12-22 on commit `c217443` ([run 51201791866](https://github.com/chrispan0/oxidation/actions/runs/51201791866)): unattended install in QEMU, then key-only SSH and systemd `running` on the installed disk. Needs a passing run on the release commit |
| BIB qcow2 | Passed in CI on 2026-12-23 UTC on commit `4250336` ([run 51230267833](https://github.com/chrispan0/oxidation/actions/runs/51230267833)): booted in QEMU with key-only SSH and a booted image in `bootc status`. Needs a passing run on the release commit |
| Upgrade and rollback on a booted host | Unsigned local KVM lab passed on older commits ([scope](release-gates.md#local-upgrade-and-rollback-proof)); signed release path **unproven** |
| Recovery steps below | **Unproven**; written from the code and the mechanism, not from a drill |
| GUI installer | **Cannot install.** It checks answers and exports a file. On 2026-12-22 it started inside the installer environment of a rootless proof ISO, but real `--live-gui` BIB builds stay refused |
| Published image | v1.1.0 on GHCR and Docker Hub, cosign-signed with SBOM and provenance; ISO and keyless qcow2 on the [release page](https://github.com/chrispan0/oxidation/releases/tag/v1.1.0) with `.sha256` sidecars |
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
- Telemetry is opt-in only and disabled by default: the shipped weekly
  timer sends nothing unless you said yes at install or ran
  `oxidation-telemetry opt-in` ([telemetry.md](telemetry.md)).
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

Pick the path that matches where the machine is:

| Where | Use | Notes |
|---|---|---|
| Test VM, fastest | Release ISO attached to a VM, or the release qcow2 as its disk | Check the `.sha256` first. ISO in a VM wants 4 GiB RAM or more; the qcow2 is tested at 1 GiB. The qcow2 has no key or password baked in: cloud-init injects your key, so a plain VM needs a NoCloud seed or provider metadata |
| Cloud / VPS | Release qcow2 imported as a custom image | Keyless; cloud-init (including the Oracle datasource) injects your key on first boot. Provider notes: [vps.md](vps.md) |
| Bare metal | Release ISO on a Ventoy stick | BIOS + UEFI. The installer never picks or erases a disk by itself; you choose the disk and create the first account. Bare-metal testing is thin and Secure Boot is QEMU-proven only, so use a machine you can reinstall |
| Build it yourself | Options A-C below | Proof builds embed a throwaway SSH key. Test artifacts only, never publish or deploy them |

Release downloads and hashes: [v1.1.0 release](https://github.com/chrispan0/oxidation/releases/tag/v1.1.0)
and [release notes](release-notes-v1.1.0.md). An ISO install starts
from a local image, so it stages no updates until you point it at the
registry once; see [Upgrade](#upgrade).

Options A and B install to a disk file in QEMU, need no sudo, and have been
run end to end. The Kickstart they use erases its target disk (`/dev/vda`)
without asking, so **do not boot the proof ISO on a real machine or attach a
disk you care about.** Option C builds an installer ISO with your own
settings and needs sudo.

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

### Option C: installer ISO with your own settings

CI has proven this ISO builder with its own Kickstart, in QEMU. The
Kickstart that `oxidation-installer` renders has no recorded install, so try
it in a VM first.

1. On the build host, use a private directory under `output/`, excluded
   from both Git and the image build context:

   ```sh
   umask 077
   mkdir -p output
   work=$(mktemp -d "$PWD/output/installer.XXXXXXXX") || exit 1
   answers="$work/answers.toml"
   cargo build --release -p oxidation-installer
   target/release/oxidation-installer --print-example > "$answers"
   ```

   Boot a trusted live or rescue system **on the machine whose disk will
   be erased**, not the build host. Copy the binary there and run
   `./oxidation-installer --check`. On the build host, edit `"$answers"`.
   Set the hostname, real SSH public key, image and target disk. Pin the
   disk using the target's serial and exact byte count. Fill in the
   [wipe phrase, verified off-disk backup and rollback plan](installer-safety.md#guard-layers).
   For sudo, [add a crypt hash](installer.md#password-backed-sudo) to the
   private file before the final checks. Never put plaintext in the file.

   ```sh
   target/release/oxidation-installer --answer-file "$answers" --validate-only
   target/release/oxidation-installer --answer-file "$answers" --dry-run
   ```

2. **On that same target**, use a private copy of the final answer file
   and the installer binary from step 1. Run this before booting the
   unattended ISO:

   ```sh
   ./oxidation-installer --answer-file ./answers.toml --safety-check
   ```

   This is a read-only check of the **local** disk, mounts and swap. It
   compares the pins and wipe phrase, checks the backup and rollback
   declarations and tests whether the partition plan fits. It neither
   checks the backup contents nor authorizes a wipe. **Stop on failure**,
   including a missing disk serial. Neither `--dry-run` nor `--kickstart`
   runs this probe. Anaconda will not repeat it. Recheck if anything changes.

3. Back on the build host, render **one** Kickstart from the checked
   file. The default gives SSH access but no root access. It omits
   `[user].password_hash` even when present. Without
   `--output` this locked version goes to stdout:

   ```sh
   ks="$work/locked.ks"
   target/release/oxidation-installer --kickstart --answer-file "$answers" --output "$ks"
   ```

   For sudo instead, explicitly embed the admin hash:

   ```sh
   ks="$work/private.ks"
   target/release/oxidation-installer --kickstart --answer-file "$answers" \
     --use-password-hash --output "$ks"
   ```

   Both commands create a new file (0600) and refuse to overwrite it.
   The private form requires `--output` and never prints the Kickstart.
   The ISO builder refuses to preview this file with `--dry-run`.
   Keep the answer file, private Kickstart,
   builder `config.toml` and ISO private. Remove the target's copy of the
   answer file when done.

   Create the fresh output directory as your own user, before running
   `sudo`, so you can reach the finished ISO with `umask 077`:

   ```sh
   mkdir -m 700 "$work/iso"
   ```

4. Review `"$ks"` privately. **`clearpart` erases the
   named disk without asking.** Build with at least 20 GB free:

   ```sh
   scripts/build-image.sh
   podman save localhost/oxidation:dev | sudo podman load
   sudo scripts/build-iso.sh --kickstart "$ks" --output-dir "$work/iso"
   (cd "$work/iso/bootiso" && sha256sum -c install.iso.sha256)
   ```

5. Boot `"$work/iso/bootiso/install.iso"` in the same UEFI VM with only
   the checked disk attached. After installation, eject the ISO, boot from
   disk and [check root access](#root-access-on-an-installed-host).
   The proof script in Option B creates a new scratch disk, so it would
   not use the disk you just checked.

### Root access on an installed host

The proof and default Kickstarts lock both passwords. An SSH key alone
gives **no root access**, even if the answer file contains a hash.
For password-backed sudo, set `password_hash` under `[user]` and use
`--kickstart --answer-file FILE --use-password-hash --output NEWFILE`
as in [Option C](#option-c-installer-iso-with-your-own-settings). Only the
`wheel` admin gets `--iscrypted --password=HASH`. Root stays locked and SSH
remains key-only. This is a local account password, not a sudo-only secret.

**Password-backed sudo is unproven on an installed VM.** Test each mode on
a fresh VM without a cloud-init datasource:

1. Log in as the admin by SSH key. From the host, retry with
   `ssh -o PreferredAuthentications=password,keyboard-interactive USER@HOST`.
   Expect refusal without a password prompt in both modes.
2. In the key session, run `sudo -k`, then `sudo -n id -u`. It must fail
   in both modes. Run `sudo -v`. The locked login should not gain root.
   On the private install, enter the admin password
   at the prompt, then check that `sudo id -u` prints `0`, `sudo passwd -S root`
   reports a locked password and `sudo bootc status` shows the deployment.
3. On the private VM, test [upgrade](#upgrade) from an updatable image
   source, reboot, then [roll back](#roll-back) and reboot. Verify the
   booted deployment and sudo after each reboot. A fresh install has no
   previous deployment, and sudo cannot make a local ISO source updatable.

The image does not grant passwordless sudo. Separately supplied
[VPS user-data](vps.md) can override that policy and make an SSH key
as powerful as root.

### Install from the release image

The published container image is `ghcr.io/chrispan0/oxidation:v1.1.0`
(mirror `docker.io/cpan0/oxidation:v1.1.0`), cosign-signed with an
SBOM and provenance. Most people should use the release ISO or qcow2
above. This route is for turning the image into your own installer, or
verifying what you downloaded. You need
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/).

1. Fetch the image and note its digest:

   ```sh
   sudo podman pull ghcr.io/chrispan0/oxidation:v1.1.0
   digest=$(sudo podman image inspect ghcr.io/chrispan0/oxidation:v1.1.0 --format '{{ .Digest }}')
   echo "$digest"
   ```

   The mirror `docker.io/cpan0/oxidation:v1.1.0` should show the same digest.
2. Verify who built it. **Stop if this fails:**

   ```sh
   cosign verify \
     --certificate-identity 'https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@refs/tags/v1.1.0' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     "ghcr.io/chrispan0/oxidation@$digest"
   ```

   SBOM and provenance checks are in
   [supply-chain.md](supply-chain.md#verifying-a-published-image).
3. Follow option C, with this command in place of its build step.
   `--allow-stale` is needed once the image is more than 24 hours old:

   ```sh
   sudo scripts/build-iso.sh --allow-stale --kickstart "$ks" --output-dir "$work/iso" \
     ghcr.io/chrispan0/oxidation:v1.1.0
   ```

### Paths that are not ready

- **Self-built BIB qcow2** (`scripts/build-qcow2.sh`): proof builds
  embed a throwaway key and must never be published. For a real disk,
  use the keyless release qcow2, which cloud-init provisions with your
  key. Procedure: [build.md](build.md) and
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

**Unproven end to end from the signed release image.** An ISO install
records its source as a path on the install media
(`/run/install/repo/container`), not a registry, so it stages no
updates until you `bootc switch` it to the registry once (below). A
proof install cannot upgrade at all: its login has no root access. An
unsigned local KVM lab used `bootc switch` to a
loopback registry on older commits
([scope](release-gates.md#local-upgrade-and-rollback-proof)); it did not
prove `bootc upgrade` following a published reference or
`oxpkg update --apply`.

The rest of this section applies to a host where you have
[root access](#root-access-on-an-installed-host) and the image comes from a
registry. Apart from that lab, the tools are tested against fake
`bootc` and `systemctl` executables.

Run `sudo bootc status` first and read the image reference. `bootc upgrade`
follows that reference. If it is a local path or a `localhost/` name, there
is nothing to follow. Once a release exists, verify it as
[above](#install-from-the-release-image), then point the
host at it. This stages the image for the next reboot:

```sh
sudo bootc switch ghcr.io/chrispan0/oxidation:v1.1
```

The `v1.1` tag moves with patch releases in that stream (`latest` moves
across streams). An exact tag such as `v1.1.0` or
a digest does not, so a host that tracks one sees no updates.

For a host that already follows the right image:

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
4. Reboot when you are ready (`sudo systemctl reboot`): reboot is
   your choice, never forced. The staged image takes effect only
   then. Background staging is on by default for registry-following
   hosts; a local image origin stages nothing ([update.md](update.md)).
5. Repeat the first-boot checks, and run `sudo bootc status`.

Exit codes for `oxpkg update` and `oxpkg rollback`: 0 ok, 1 refused or
failed, 2 usage, **3 the automatic rollback failed or could not be
verified, so inspect the host before rebooting.**

The image has no signature policy, so the host does not check that an
update is signed. Verification is manual
([supply-chain.md](supply-chain.md#host-side-bootc-policy)).

## Roll back

**Proven only in the unsigned local KVM lab** on older commits, where
`oxpkg rollback --apply` returned the guest to the baseline deployment
([scope](release-gates.md#local-upgrade-and-rollback-proof)); rollback
from a signed release image is unproven. Rollback needs an earlier
deployment. A fresh install has only one, so there is nothing to roll
back to until an upgrade has been booted.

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
   selectable in the boot menu, on the serial or provider console. This
   has not been tested on Oxidation.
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
is backed up unless you run it. Backup scope for a normal account is
user files only: with no `--source` it snapshots your home directory,
and whole-`/var` (or `/etc`, `/var/lib`) snapshots need a root shell,
which a proof install does not offer. No sudo/doas ships, by decision.

```sh
/usr/libexec/oxidation-backup snapshot --dest /mnt/backup/host-a
/usr/libexec/oxidation-backup snapshot --dest /mnt/backup/host-a --apply
/usr/libexec/oxidation-backup verify --snapshot /mnt/backup/host-a
```

The first command is a dry run. Put `--dest` on separate storage: the
default destination is on the same disk and does not survive a reinstall.

Restore into an empty directory, then inspect it:

```sh
/usr/libexec/oxidation-backup restore --snapshot /mnt/backup/host-a --target-root /mnt/recovery
/usr/libexec/oxidation-backup restore --snapshot /mnt/backup/host-a --target-root /mnt/recovery --apply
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
