# Oxidation OS 1.1 Azure (beta)

Oxidation 1.1.0 is a point release of the Azure stream. It is a beta:
test it in a VM or on a machine you can reinstall. It is not for
production.

## Downloads

- `oxidation-1.1.0-x86_64.iso` — interactive installer ISO
  (BIOS + UEFI, Ventoy-ready). It embeds no user, password, or SSH
  key, and it never picks or erases a disk by itself: you choose the
  disk and create the first account in the installer.
- `oxidation-1.1.0-azure-x86_64.qcow2` — keyless cloud disk image.
  It embeds no SSH key and no password. cloud-init injects your key
  from provider metadata (including the Oracle datasource) or a
  NoCloud seed on first boot.
- `.sha256` sidecars for both. Check them before you boot anything.
- Container image: `ghcr.io/chrispan0/oxidation:v1.1.0` and the
  mirror `docker.io/cpan0/oxidation:v1.1.0`, cosign-signed with SBOM
  and provenance. The SBOM attestation has no Rekor entry (it is
  oversized); verify by digest and workflow identity as documented
  in `docs/supply-chain.md`.

## What changed since 1.0.0

- A public qcow2 at last, and it is keyless. The 1.0 qcow2 was
  withdrawn because it embedded a personal SSH key; do not use it if
  you still have a copy. This one was built with no key in the
  environment and its manifest proves `ssh_key_embedded=no`.
- cloud-init covers the Oracle datasource, and the provisioned
  `oxidation` user can administer the box: the account password is
  locked, SSH is key-only, and sudo is NOPASSWD for that user. That
  means the injected SSH key is root-equivalent. Guard it like a
  root key.
- kdump skips cleanly on small-RAM shapes (tested at 1 GiB) instead
  of leaving a failed unit.
- No baked identity: no proof hostname, no baked NIC profile, no
  SSH host keys, machine-id reset.
- chrony uses `time.nrc.ca` in the image and the installer.
- Installer script fonts render (Amharic, Assamese, Bangla, and the
  rest of the Anaconda language list), and both BIOS and UEFI boot
  to the installer with the 1.1 Azure title. No base-distro branding
  is visible in the installer or the installed system.
- Telemetry stays off unless you opt in during install (default
  no), and it reports the real Oxidation version (1.1.0, Azure),
  never the EL platform version.

## Limits, honestly

- Secure Boot signing is proven in QEMU/OVMF only. Physical
  hardware and interactive MokManager enrollment are untested.
- The kernel, glibc, systemd, and OpenSSH are upstream C. The parts
  written for Oxidation are Rust with zero unsafe code.
- x86_64 only for this release. ARM64 builds in CI but has no
  release image yet.
- Minimum RAM actually tested for the qcow2: 1 GiB. For the
  installer ISO in a VM, 4 GiB or more is comfortable.
