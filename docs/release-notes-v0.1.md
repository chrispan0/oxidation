# Oxidation OS pre-release notes

Draft dated 2026-12-20, boot evidence updated 2026-12-22. Staging / pre-alpha. Not for production.
The first public release will be `v1.0.0` when the
[release gates](release-gates.md) pass. These notes record what a fresh
build from source contains today. No release or download exists yet,
and the upgrade path is unproven.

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
- Plymouth `oxidation` theme wired in (`rhgb quiet` kernel args).
  The branded splash has not been visually verified.

## Rust tooling in the image

- `oxctl`: read-only probes (`status`, `doctor`, `update-check`,
  `rollback-list`, `service`, `log`, `metrics`, `disk`, `net`,
  `user`); `--json` on `status`, `doctor`, `metrics`, `disk`, `net`
  and `user` only (`update-check`/`rollback-list` take no arguments).
  `update` and `rollback` only mutate with
  `--apply` (root plus bootc) and are untested on a booted host.
- `oxpkg`: read-only dnf/rpm wrapper. It refuses install, remove,
  and upgrade on the immutable rootfs and explains the image model.
- `oxidation-agent`: health and metrics on `127.0.0.1:9109`
  (`/healthz`, `/metrics`), hardened systemd unit.
- `oxidation-installer`: answer-file parsing and validation,
  hardware checks, interactive prompts, dry-run plan. It does not
  partition, format, or install anything.
- `oxidation-web`: read-only status UI plus Cockpit plugin source.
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

## Boot evidence (2026-12-22, rootless proof, not BIB)

- A rootless proof ISO (a remastered AlmaLinux boot ISO embedding the
  Oxidation image) installed unattended in QEMU in 115s. The installed
  disk booted with key-only SSH, systemd `running` with 0 failed units,
  and SELinux Enforcing.
- The same route installed to a qcow2 in 135s and passed the same guest
  checks. That qcow2 then booted standalone to an SSH banner.
- These are local test artifacts. They do not prove a
  bootc-image-builder (BIB) ISO or qcow2, Secure Boot, the live GUI
  installer, or upgrade and rollback. Records:
  [beta-readiness.md](beta-readiness.md#rootless-qcow2-boot-proof-2026-12-22)
  and [installer-live.md](installer-live.md#rootless-proof-iso-non-sudo-not-bootc-image-builder).

## Known blockers

- No BIB qcow2 disk image: bootc-image-builder needs rootful podman,
  and the build laptop's sudo needs a password, so the step cannot
  run unattended. Unblock: run the rootful build once by hand
  (see [getting-started.md](getting-started.md)).
- No BIB artifact has been boot-tested. Real hardware, the Plymouth
  splash, Cockpit login, and cloud-init first boot are unverified end
  to end.
- Upgrade to a new image and rollback are unproven on a booted host.
- The live GUI installer gate failed on 2026-12-22: Anaconda's
  `install.img` contains no Oxidation GUI, so no ISO boots into it.
- The installer's destructive path is not implemented.
- ARM64 disk-image and BIB ISO build scripts exist and are unverified.
- Auto-rollback health checks, own Secure Boot key / UKI / TPM
  attestation, and staged rollouts are roadmap items
  ([roadmap.md](roadmap.md)), not features.

## Brand

Flat two-tone only, no gradients: Rust `#C75124`, Turquoise
`#2E8B7A`, Charcoal `#0E1514`, Bone `#F4E9DC` ([../brand/BRAND.md](../brand/BRAND.md)).
