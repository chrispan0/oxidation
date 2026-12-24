# Oxidation documentation

Oxidation 1.1 Azure is a beta server Linux: a Rust layer on an
AlmaLinux 10 bootc base, atomic image updates with rollback, upstream
kernel/glibc/systemd/OpenSSH still C. Not for production. Start with
the path that matches what you are doing; every page below says what
is proven and what is not, and where a page disagrees with the
[FAQ](faq.md) or the [README](../README.md), those win and the page is
a bug.

## Try it

- [Operator guide](operator-guide.md): install in a VM, in the cloud,
  or on bare metal; first-boot checks; upgrade; rollback; recovery.
- [Getting started](getting-started.md): build the crates and image
  from source.
- [v1.1.0 release notes](release-notes-v1.1.0.md) ·
  [beta release notes](release-notes-beta.md) ·
  [v1.0.0 release notes](release-notes-v1.0.0.md)
- [Cloud and VPS](vps.md), with provider notes for
  [DigitalOcean](vps-digitalocean.md), [Hetzner](vps-hetzner.md) and
  [Vultr](vps-vultr.md).
- [FAQ](faq.md): the honest answers, including the kernel question.
- [Support](../SUPPORT.md): where questions and bug reports go.

## Run it

- [Automatic updates](update.md): staging, reboot choice, opting out.
- [Telemetry](telemetry.md): opt-in only, default no; payload, opt-out
  and deletion.
- [Backup](backup.md) · [Firewall](firewall.md) ·
  [Logging](logging.md) · [Cockpit](cockpit.md) ·
  [Host readiness](host-readiness.md)
- [oxctl](oxctl.md) and the [Rust tools](rust-tools.md).
- [Web UI auth and TLS](web-ui-auth-tls.md) ·
  [Web UI mutations](web-ui-mutations.md)
- [First boot](first-boot.md) · [Boot splash](boot-splash.md)

## Trust it (or check why not yet)

- [Security scans](security-scans.md): CodeQL, cargo-audit, Trivy,
  Grype, OpenSSF Scorecard; what gates and what is report-first.
- [Security](../SECURITY.md): reporting a vulnerability, supported
  versions. [Security design](security.md) ·
  [CVE process](cve-process.md) · [CIS compliance notes](compliance-cis.md)
- [Supply chain](supply-chain.md): cosign, SBOM, provenance, and how
  to verify a published image.
- [Secure Boot](secure-boot.md) and its
  [QEMU test](secure-boot-qemu-test.md): proven in QEMU only.
- [Benchmarks](benchmarks.md): same-VM numbers against Debian, Fedora,
  Ubuntu and AlmaLinux, including where Oxidation loses.
- [Release gates](release-gates.md): what must be proven before a
  stable release. [Beta readiness](beta-readiness.md) ·
  [Beta runbook](beta-runbook.md)
- [End-of-life policy](eol-policy.md): two years of security fixes per
  stable minor stream, starting at the first stable release.
- [Reproducibility](reproducibility.md) ·
  [Image size](image-size.md)

## Build and contribute

- [Contributing](../CONTRIBUTING.md): setup, signed commits, the
  honest-claims rule. [Code of conduct](../CODE_OF_CONDUCT.md)
- [Build](build.md) · [Architecture](architecture.md) ·
  [Base image](base-image.md) · [Packaging](packaging.md) ·
  [Testing](testing.md)
- [CI](ci.md): every workflow, what gates, and the required-checks
  list for branch protection.
- [Release process](release-process.md): how a release is cut, and
  the next-release checklist.
  [1.1 checklist](release-1.1-checklist.md) is the worked example;
  [publish readiness](publish-readiness.md) is the first-publish gate.
- [Installer](installer.md) · [Live installer GUI](installer-live.md) ·
  [Installer safety](installer-safety.md)
- [Oxidation Pure](pure.md): 2.0 Bronze direction, fully Rust
  userspace on a Linux kernel. [Pure libc decision](pure-libc.md):
  musl static-pie verdict, relibc re-evaluation triggers,
  base-system inventory and gaps.
- [Rust everywhere](rust-everywhere.md): the layered plan and what
  stays C. [Init parity](init-parity.md) · [Kernel](kernel.md) ·
  [SSH (russh) evaluation](ssh-russh-evaluation.md)
- [Decisions](decisions.md) · [Roadmap](roadmap.md) ·
  [Roadmap issues](roadmap-issues.md) ·
  [Phase 2 build report](phase2-build-report.md)
- Key custody: [ceremony checklist](key-ceremony-checklist.md) ·
  [custody runbook](key-custody-runbook.md)
- Marketing prep (honest claims only, nothing posted without exact
  approval): [teaser copy](marketing/teaser-copy.md) ·
  [asset checklist](marketing/asset-checklist.md) ·
  [launch gates](marketing/launch-gates.md)
