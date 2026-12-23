# Oxidation OS v1.0.0 release notes (draft)

**Draft, not released.** Staging / pre-alpha, not for production. `v1.0.0`
will be the first public release, once the [release gates](release-gates.md)
pass. These draft notes are reviewed against the release gates; evidence
below is dated per item, most recently 2026-12-23 UTC. No release or
download exists yet,
and the signed release upgrade path is unproven. A
[local unsigned upgrade and rollback lab](release-gates.md#local-upgrade-and-rollback-proof)
passed on older commits, not the release commit.

## What it is

- A Rust-first layer on AlmaLinux 10 bootc, pinned by digest.
  Image-mode updates with atomic rollback; immutable `/usr`,
  three-way-merged `/etc`, persistent `/var`.
- Upstream Linux kernel, glibc, and systemd as PID 1 from the
  EL10-family base. The kernel is not rewritten in Rust.
- Server / VPS target. Not a desktop distribution, not a RHEL
  rebuild, not RHEL-certified, and no FIPS claim.
- SELinux enforcing in config, with the Oxidation policy module
  (0.2.0) wired into the image; firewalld allowing SSH and Cockpit;
  Cockpit, podman, cloud-init, and qemu-guest-agent enabled. SELinux
  Enforcing, key-only SSH, and systemd `running` were observed on the
  2026-12-22 proof installs (below); Cockpit login and cloud-init
  provisioning were not checked.
- The kernel, glibc, systemd, and OpenSSH are C. The kernel is the stock
  AlmaLinux 10 kernel, which cannot load Rust modules.
- Plymouth `oxidation` theme wired in (`rhgb quiet` kernel args).
  The branded splash has not been visually verified.

## Rust tooling in the image

- `oxctl`: read-only probes (`status`, `doctor`, `update-check`,
  `rollback-list`, `service`, `log`, `metrics`, `disk`, `net`,
  `user`); `--json` on `status`, `doctor`, `metrics`, `disk`, `net`
  and `user` only (`update-check`/`rollback-list` take no arguments).
  `update` and `rollback` only mutate with
  `--apply` (root plus bootc) and are untested on a booted host.
- `oxpkg`: dnf/rpm query wrapper. It refuses package install, remove,
  and upgrade on the immutable rootfs and explains the image model. Its
  `update` and `rollback` commands preview by default, change deployments
  only with `--apply` as root. `oxpkg rollback --apply` ran in the
  unsigned local KVM lab on older commits; `oxpkg update --apply` and
  the signed release path are untested on a booted host.
- `oxidation-agent`: health and metrics on `127.0.0.1:9109`
  (`/healthz`, `/metrics`), hardened systemd unit.
- `oxidation-installer`: answer-file parsing and validation,
  hardware checks, interactive prompts, dry-run plan. It does not
  partition, format, or install anything.
- `oxidation-web`: status UI, disabled by default and read-only unless
  authenticated mutations are switched on
  ([web-ui-mutations.md](web-ui-mutations.md)).
- `oxidation-init`: research container-mode supervisor. Not PID 1.
- Rust userspace from the base repos: uutils-coreutils, fish,
  ripgrep, fd, bat, duf, git-delta, helix, lsd, atuin. Self-built
  in the image builder: sudo-rs, starship, zoxide, bottom.
  `sudo-rs` is not the default `/usr/bin/sudo`; the EL sudo stays
  until SELinux labels/transitions and PAM are tested enforcing.

## Build, CI, and measured numbers

- The bootc image builds at about 1.8 GB. `bootc container lint`
  has run clean (14 passed, 1 skipped, 0 warnings) and, in a later
  benchmark run, with 1 warning about `/var` SELinux module state
  (13 passed, 1 skipped). Both results are recorded; neither is
  hidden. See [benchmarks.md](benchmarks.md) and
  [phase2-build-report.md](phase2-build-report.md).
- CI gates: `cargo fmt --check`, clippy with `-D warnings`, build,
  test, binary smoke probes, ShellCheck, and a podman image build
  with lint and smoke (no push).
- A publish workflow exists (GHCR push with a Docker Hub mirror,
  cosign keyless signing in both registries,
  Syft SPDX SBOM, provenance attestation). No signed release is
  claimed here: nothing has been published and verified as a
  release yet. See [supply-chain.md](supply-chain.md).
- Measured on the build laptop, in a container, under parallel
  load: `oxctl status` about 3 ms, agent `/metrics` about 11 ms,
  `/healthz` about 143 ms and load-sensitive because it shells out
  per request. ripgrep and fd beat grep and find on the test
  corpus; uutils coreutils was at parity or slower than GNU. The
  case for uutils is memory safety, not speed.
- Boot time is not measured. No boot-speed claim is made.

## Boot evidence (2026-12-22 to 2026-12-23 UTC)

- A bootc-image-builder (BIB) ISO built in CI from `c217443` installed
  unattended in QEMU. The installed disk booted with key-only SSH and
  systemd `running` ([run 51201791866](https://github.com/chrispan0/oxidation/actions/runs/51201791866)). The release
  commit needs its own passing run.
- A BIB qcow2 built in CI from `4250336` booted in QEMU with key-only SSH
  and a booted image in `bootc status` ([run 51230267833](https://github.com/chrispan0/oxidation/actions/runs/51230267833)). The release commit needs its
  own passing run.

Two local runs used a rootless proof ISO, not BIB:

- A rootless proof ISO (a remastered AlmaLinux boot ISO embedding the
  Oxidation image) installed unattended in QEMU in 115s. The installed
  disk booted with key-only SSH, systemd `running` with 0 failed units,
  and SELinux Enforcing.
- The same route installed to a qcow2 in 135s and passed the same guest
  checks. That qcow2 then booted standalone to an SSH banner.
- These are test artifacts, not downloads. None of these runs proves
  Secure Boot, a GUI-driven install, or upgrade and rollback from a
  signed release image. Records:
  [beta-readiness.md](beta-readiness.md#rootless-qcow2-boot-proof-2026-12-22)
  and [installer-live.md](installer-live.md#rootless-proof-iso-non-sudo-not-bootc-image-builder).

## Known blockers

- Real hardware, the Plymouth splash, Cockpit login, and cloud-init first
  boot are unverified end to end.
- Signed release upgrades remain unproven. The local unsigned KVM lab
  passed using `bootc switch` and `oxpkg rollback --apply`, not
  `oxpkg update --apply` or the release commit.
- Proof and default Kickstarts give key-only SSH access without `sudo`.
  The [private admin password option](operator-guide.md#root-access-on-an-installed-host)
  still needs an installed VM test.
- The GUI can check answers and export a file, but it cannot install. It
  has started in the installer environment of a rootless proof ISO only.
- The installer's destructive path is not implemented. Installs go through
  Anaconda and a Kickstart.
- Hosts do not check image signatures on update. Verification is manual
  ([supply-chain.md](supply-chain.md#verifying-a-published-image)).
- Secure Boot: a production public certificate is published, but no image,
  kernel, or UKI is signed with it ([secure-boot.md](secure-boot.md)).
- ARM64 images build in CI. ARM64 disk images and ISOs are unverified.
- Auto-rollback health checks, UKI, TPM attestation, and staged rollouts
  are roadmap items ([roadmap.md](roadmap.md)), not features.

## Brand

Flat two-tone only, no gradients: Rust `#C75124`, Turquoise
`#2E8B7A`, Charcoal `#0E1514`, Bone `#F4E9DC` ([../brand/BRAND.md](../brand/BRAND.md)).
