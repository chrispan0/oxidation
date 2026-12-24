<p align="center"><img src="brand/logo.svg" alt="Oxidation OS logo: a ring of rust hexagons with one turquoise hexagon on charcoal" width="160"></p>

# Oxidation OS

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2E8B7A?style=flat)](LICENSE)
[![Security scans](https://github.com/chrispan0/oxidation/actions/workflows/security.yml/badge.svg)](https://github.com/chrispan0/oxidation/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/chrispan0/oxidation/badge)](https://scorecard.dev/viewer/?uri=github.com/chrispan0/oxidation)

**A server Linux you install once and mostly leave alone.** Oxidation
updates as one whole image: the new version downloads beside the running
one, nothing changes until you reboot, and if the new version breaks
something you roll back to the previous deployment. That is the problem
it exists to solve: boring server updates that half-finish, packages
that fight, defaults that start unsafe.

Debian is smaller and finishes booting faster; that is measured,
not hidden. Why use Oxidation anyway:
[docs/why-oxidation.md](docs/why-oxidation.md).

**Status: 2.0 Bronze beta. Not for production.** Oxidation Pure, a
fully Rust userspace on a Linux kernel, replaces the 1.x
AlmaLinux/bootc/systemd appliance, which is frozen donor code.
Milestone 1 (VM boot: kernel, Rust PID 1, services, console shell,
key-only SSH) is proven; there is no Pure download yet and the root
filesystem does not persist across reboot. Plan, inventory, honest
gaps, and timeline: [docs/pure.md](docs/pure.md). The 1.1 Azure
appliance below remains downloadable as the legacy beta.

| Try it | |
|---|---|
| Download | [v1.1.0 release](https://github.com/chrispan0/oxidation/releases/tag/v1.1.0): installer ISO (BIOS + UEFI, Ventoy-ready) and a keyless cloud qcow2, both with `.sha256` sidecars. Check the hash before you boot anything |
| Container image | `ghcr.io/chrispan0/oxidation:v1.1.0` (mirror `docker.io/cpan0/oxidation:v1.1.0`), cosign-signed with SBOM and provenance; [verify it](docs/supply-chain.md#verifying-a-published-image) |
| Install guide | [Operator guide](docs/operator-guide.md) for VM, cloud and bare metal; [getting started](docs/getting-started.md) to build from source |
| Website | [oxidation.me](https://oxidation.me), including the benchmark table where Oxidation loses |

**What is Rust, and what is not.** The tools written for Oxidation
(`oxctl`, `oxpkg`, the agent, installer and first-boot logic, the
telemetry client, a web UI) are Rust with zero `unsafe` code
(workspace lint `unsafe_code = "deny"`). The kernel, glibc, systemd
(PID 1) and OpenSSH are upstream C from the AlmaLinux 10 bootc base,
pinned by digest. This is not a kernel rewritten in Rust, and
"Rust-first" describes the layer on top, not the whole system.

**Limits, up front.** x86_64 only in the release (ARM64 builds in CI).
Secure Boot is proven in QEMU only; physical hardware and MokManager
enrollment are untested. Upgrade and rollback worked in an unsigned
local test; the signed release path end to end is still unproven
([release gates](docs/release-gates.md)). Benchmarks published
2026-12-24 do not show Oxidation faster or smaller than Debian, and no
such claim is made here ([benchmarks](docs/benchmarks.md)). Security
scans run in public CI and their first results, ugly parts included,
are in [docs/security-scans.md](docs/security-scans.md). Telemetry is
off unless you opt in at install (default no;
[policy](docs/telemetry.md)). One maintainer, best effort
([support](SUPPORT.md)). Security scanning
(CodeQL, cargo-audit, Trivy, Grype, OpenSSF Scorecard) and its limits
are in [docs/security-scans.md](docs/security-scans.md). Benchmarks against
Debian, Fedora, Ubuntu, and AlmaLinux were run on 2026-12-24 and
Oxidation loses on size, idle RAM, and boot-finish time; the table,
method, and raw data are in [docs/benchmarks.md](docs/benchmarks.md)
and [`benchmarks/vm-compare/`](benchmarks/vm-compare/README.md).

## What Oxidation is

- A bootc/OSTree OCI image built `FROM` AlmaLinux 10 bootc, pinned by digest
  ([docs/base-image.md](docs/base-image.md)). Updates are new images, applied
  atomically, with rollback to the previous deployment.
- Immutable `/usr`, three-way-merged `/etc`, persistent `/var`.
- Upstream Linux kernel, glibc, systemd (PID 1), SELinux in enforcing mode,
  firewalld, NetworkManager, Cockpit, cloud-init, and podman from the
  EL10-family base.
- Rust userspace tooling written for Oxidation: `oxctl` (read-only probes
  plus `--json`; `update`/`rollback` mutate only with `--apply`, untested
  on a booted host), `oxpkg` (package queries, plus `update`/`rollback`
  under the same `--apply` rule), `oxidation-agent` (`/healthz`,
  `/metrics` on localhost), a dry-run-only `oxidation-installer`, and a
  `oxidation-web` status UI (read-only by default; opt-in
  authenticated mutations for allowlisted units).

## What Oxidation is not

- **Not a new kernel, and the kernel is not rewritten in Rust.** It is the
  upstream Linux kernel from the AlmaLinux base. "Rust-first" describes the
  Oxidation layer on top, not the whole system.
- Not a RHEL rebuild and not RHEL-certified. It aims for RHEL compatibility
  by building on an EL10-family base; that is not a certification claim.
- Not a desktop distribution. Server / VPS use is the target.
- Not a replacement package solver. `oxpkg` is RPM-native: an
  RPM-compatible wrapper around the image model, not a new package format
  (decided 2026-12-21, see [docs/decisions.md](docs/decisions.md)).

## Current state (2026-12-24 UTC)

| Piece | State |
|---|---|
| bootc image | Published for v1.1.0 to GHCR and Docker Hub, cosign-signed with SBOM and provenance ([verify](docs/supply-chain.md#verifying-a-published-image)); local builds via `scripts/build-image.sh`, `bootc container lint` clean in CI |
| BIB installer ISO | CI proof passed 2026-12-22 on commit `c217443` ([run 51201791866](https://github.com/chrispan0/oxidation/actions/runs/51201791866)): built, installed unattended in QEMU, and the installed disk passed the SSH and systemd checks. Must be re-run on the release commit |
| BIB qcow2 | CI proof passed 2026-12-23 UTC on commit `4250336` ([run 51230267833](https://github.com/chrispan0/oxidation/actions/runs/51230267833)): built, booted in QEMU, key-only SSH, booted image reported by `bootc status`. Must be re-run on the release commit |
| Upgrade and rollback | Unsigned local KVM lab passed on older commits; signed release-path proof remains open ([scope](docs/release-gates.md#local-upgrade-and-rollback-proof)) |
| Rootless proof install (not BIB) | 2026-12-22, QEMU: proof ISO installed unattended in 115s; the installed disk booted with key-only SSH, systemd `running` (0 failed units), SELinux Enforcing. A second run installed to a qcow2 in 135s, which also booted standalone. Test artifacts only ([evidence](docs/beta-readiness.md#rootless-qcow2-boot-proof-2026-12-22)) |
| VM | Plain-ext4 rootfs VM runs in virt-manager (SSH + Cockpit verified); SELinux permissive there, not bootc/OSTree, so no atomic update/rollback in that VM |
| systemd / Rust init | systemd is PID 1; `oxidation-init` is a supervisor prototype (process groups, opt-in setsid sessions, socket activation, orphan reaping) |
| Installer | Dry-run only; GUI/TUI/answer-file front ends, live GUI gated on `oxidation.live=1` runs in the rootless proof ISO's Anaconda environment via `install.img` injection (HTTP 200 probe 2026-12-22), not in a BIB ISO (no injection knob); destructive install unimplemented, so real installs go through Anaconda and a Kickstart |
| First boot | Wizard stages files under a root directory (hostname, timezone, locale, keymap, firewall plan); `--status [--json]` is read-only; never executes commands or creates users |
| Web UI / Cockpit | Cockpit shipped; Rust web UI read-only by default (status, services, logs, deployments, storage, network panels), opt-in authenticated mutations for allowlisted units |
| ARM64 | Native CI builds; no ARM64 release image published |
| Secure Boot | Production public certificate in [`brand/secure-boot/`](brand/secure-boot/oxidation-sb.crt); a test UKI signed with the production key booted under QEMU/OVMF via shim with the cert in MokList on 2026-12-23, and unsigned/no-MOK cases were rejected. Interactive MokManager enrollment, physical hardware, and a signed shipped artifact remain untested |
| Kernel | Stock AlmaLinux 10 kernel, in C. A separate unsigned prototype kernel and Rust module compiled in CI; neither has been booted, loaded, or shipped |
| Telemetry | Opt-in only; disabled by default, client + weekly timer shipped but inert until an operator opts in (installer ask, default no) |

Detail: [docs/phase2-build-report.md](docs/phase2-build-report.md) and
[docs/roadmap.md](docs/roadmap.md). Roadmap items are goals, not promises,
and carry no dates.

## Build

```sh
cargo build --workspace && cargo test --workspace   # Rust crates
scripts/build-image.sh                              # bootc OCI image
# One-command qcow2 build + boot proof (prompts for sudo; use alternate
# ports if the virt-manager VM holds 2222/9090):
OX_SSH_PORT=2223 OX_COCKPIT_PORT=9091 scripts/boot-proof.sh
```

See [docs/build.md](docs/build.md) and
[docs/getting-started.md](docs/getting-started.md).

## Use it

| I want to | Read |
|---|---|
| Download the beta and check its hash | [v1.1.0 release](https://github.com/chrispan0/oxidation/releases/tag/v1.1.0), [release notes](docs/release-notes-v1.1.0.md) |
| Install in a VM, in the cloud, or on bare metal | [Operator guide: install](docs/operator-guide.md#install), [cloud/VPS notes](docs/vps.md) |
| Build it from source and look around | [Getting started](docs/getting-started.md) |
| Verify the published image signature and SBOM | [Supply chain](docs/supply-chain.md#verifying-a-published-image) |
| Upgrade or roll back | [Upgrade](docs/operator-guide.md#upgrade), [roll back](docs/operator-guide.md#roll-back), [automatic updates](docs/update.md) |
| See the security scan results | [Security scans](docs/security-scans.md), [SECURITY.md](SECURITY.md) |
| See how it benchmarks, including where it loses | [Benchmarks](docs/benchmarks.md) |
| Turn telemetry off, or check it is off | [Telemetry](docs/telemetry.md) (opt-in only, default no) |
| Fix a host that will not boot or lets nobody in | [Recovery](docs/operator-guide.md#recovery) |
| Report a bug or ask a question | [SUPPORT.md](SUPPORT.md) |
| Report a vulnerability | [SECURITY.md](SECURITY.md) |
| Browse all documentation | [Docs index](docs/README.md) |

## Docs

Start at the [docs index](docs/README.md). The short list:

- [Getting started](docs/getting-started.md): build, and what to expect
- [Operator guide](docs/operator-guide.md): test install, first-boot
  checks, upgrade, rollback, recovery, and what is unproven
- [Beta release notes](docs/release-notes-beta.md): what the beta ISO
  is and is not · [v1.1.0 release notes](docs/release-notes-v1.1.0.md)
- [Release gates](docs/release-gates.md): what must be proven before a stable release
- [Publish readiness](docs/publish-readiness.md): the first-publish
  checklist, separate from the beta checklist
- [End-of-life policy](docs/eol-policy.md): two years of security support
  per stable minor stream from `v1.0.0`; [Support](SUPPORT.md) and
  [Security](SECURITY.md) say where reports go today
- [Why Oxidation](docs/why-oxidation.md): the plain reason to use it, and when to use Debian instead
- [Benchmarks](docs/benchmarks.md): measured numbers, including where Oxidation loses
- [FAQ](docs/faq.md): the honest answers, including the kernel question
- [Architecture](docs/architecture.md) · [Base image](docs/base-image.md) ·
  [Build](docs/build.md) · [Image size](docs/image-size.md) ·
  [Roadmap](docs/roadmap.md) ·
  [Decisions](docs/decisions.md)
- [Brand kit](brand/BRAND.md) · [Brand exports](brand/README.md) ·
  [Static site source](site/index.html) (deployed by `.github/workflows/pages.yml`; `docs/site/` is an older copy, not the live site)
- [Installer](docs/installer.md) · [Live installer GUI](docs/installer-live.md) ·
  [First boot](docs/first-boot.md) · [Init parity](docs/init-parity.md)
- [Roadmap issues](docs/roadmap-issues.md): prioritised, issue-ready work
  with acceptance criteria
- [Beta readiness](docs/beta-readiness.md): production-phase checklist
  and current blockers · [Beta runbook](docs/beta-runbook.md) ·
  [Reproducibility](docs/reproducibility.md) ·
  [Support](SUPPORT.md), where questions go
- [Teaser copy](docs/marketing/teaser-copy.md) ·
  [Asset checklist](docs/marketing/asset-checklist.md) ·
  [Launch gates](docs/marketing/launch-gates.md), advertising prep,
  honest claims only, no launch until the gates pass

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, worktree and signed-commit
conventions, model-offload attribution, tests, brand rules, and the
honest-claims rule. Participation follows the
[Code of Conduct](CODE_OF_CONDUCT.md); security reports go through
[SECURITY.md](SECURITY.md).

## Brand

Flat two-tone only, no gradients: Rust `#C75124` hexagon ring, one
Turquoise `#2E8B7A` segment, on Charcoal `#0E1514`, text in Bone `#F4E9DC`.
Exports (favicons, wallpaper, Plymouth theme) live in `brand/` and are
regenerated by `brand/generate-exports.py`.

## License

Oxidation OS is licensed under the Apache License, Version 2.0
(Apache-2.0). See [LICENSE](LICENSE) for the full text. The Rust crates
declare `license = "Apache-2.0"` in the workspace `Cargo.toml` and inherit
it per crate. Upstream components in the base image (kernel, glibc,
systemd, and other EL10-family packages) remain under their own licenses;
the Apache-2.0 grant covers the Oxidation layer and this repository, not
those upstream works.
