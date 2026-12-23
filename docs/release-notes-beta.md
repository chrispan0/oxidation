# Oxidation OS beta release notes — Azure

**Beta, not for production.** First beta codename **Azure** (alphabetical-colour codename system). This is the first public download: a
beta installer ISO for trying Oxidation in a virtual machine.
`v1.0.0` remains the future stable release and is not this release.

## What this beta is

- A Rust-first layer on an AlmaLinux 10 bootc base, pinned by digest:
  image-mode updates with atomic rollback, immutable `/usr`,
  three-way-merged `/etc`, persistent `/var`.
- Upstream Linux kernel, glibc, and systemd as PID 1 from the
  EL10-family base. The kernel is not rewritten in Rust, and this is
  not a RHEL rebuild or RHEL-certified.
- Server / VPS target, not a desktop distribution.
- SELinux enforcing, firewalld allowing SSH and Cockpit, Cockpit,
  podman, cloud-init, and qemu-guest-agent in the image.
- Rust tooling written for Oxidation (`oxctl`, `oxpkg`,
  `oxidation-agent`, installer and web UI prototypes). Several
  mutation paths are opt-in or dry-run only; see the
  [operator guide](operator-guide.md).

## Evidence behind this beta

- CI installer ISO and qcow2 proofs passed on 2026-12-22/23:
  unattended install in QEMU, installed disk booted with key-only
  SSH and systemd running. See [beta readiness](beta-readiness.md)
  and [release gates](release-gates.md).
- A test UKI signed with the production Secure Boot key booted under
  QEMU/OVMF via shim with the production certificate in MokList on
  2026-12-23; unsigned and no-MOK cases were rejected. See
  [Secure Boot](secure-boot.md).

## Known limits

- No signed container image is published yet; the GHCR / Docker Hub
  publish path is not part of this beta ISO release.
- Interactive MokManager enrollment and Secure Boot on physical
  hardware are untested. Test in a VM first.
- The signed release upgrade/rollback path is unproven; a local
  unsigned lab passed on older commits.
- Updates stage daily in the background for hosts following a
  registry reference; reboot is your choice, never forced. A
  local-ISO install stages nothing until switched to a registry
  ref. Opt out of staging in `/etc/oxidation/update.conf`.
- The GUI installer is held to the next beta. Telemetry is asked
  during install (default no, turn-off explained); no feedback form. There is no post-boot
  watchdog: a deployment that breaks after boot is not rolled back
  automatically. See [update.md](update.md).
- ARM64 builds in CI, but this beta ISO is x86_64 only.
- No support window has started; the two-year EOL policy applies
  from the future `v1.0.0` stable stream. See
  [EOL policy](eol-policy.md).

## Trying it

Use UEFI firmware (OVMF in virt-manager/QEMU), at least 4 GB RAM,
2 vCPUs, and at least 20 GB of disk. Verify the ISO against the
SHA-256 checksum published with the release before installing.

The installer is interactive and embeds no account, password or SSH
key: you choose the disk and partitioning, and you create the first
admin account (make it an administrator so sudo works) during
installation. Root stays locked. Log in on the VM console or in
Cockpit (`https://<host>:9090`) with the password you set; SSH
password login is disabled, so add your SSH key after first login
before relying on SSH.
