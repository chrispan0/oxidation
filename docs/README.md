# Oxidation documentation

Oxidation Pure (2.3.0-alpha, codename Bronze) is Oxidation: a
fully Rust userspace on a well-kept Linux kernel. There is no
Pure download yet; milestone 1 booted in QEMU, the alpha
installer writes disk image files only, and the live ISO is
Live/trial only (real-disk install is not enabled in alpha
and is the beta gate). The 1.1 Azure appliance
(AlmaLinux/bootc/systemd with a Rust layer) is the last appliance
release, frozen donor code, still downloadable as the legacy
beta. Not for production, either of them. Where a page disagrees
with the [README](../README.md) or [pure.md](pure.md) on Pure
direction, those win and the page is a bug.

## Pure (current direction)

Canonical map, so the pure-* pages do not drift into competing
versions of the same decision:

| Page | Canonical for | Defers to |
|---|---|---|
| [Oxidation Pure](pure.md) | Direction, milestone-1 proof, component inventory, transition plan, timeline | Topic pages below for depth |
| [Pure libc decision](pure-libc.md) | musl static-pie verdict, relibc triggers, base-system inventory, cp/mv/rm/df, SELinux-userspace gap | [pure.md](pure.md) inventory for status |
| [Pure network and SSH](pure-network-ssh.md) | SSH (russh) privsep/PAM gaps, `oxidation-net`, WiFi gap; firewall summary | [pure-guard.md](pure-guard.md) for guard design and numbers |
| [Pure guard and RSS budget](pure-guard.md) | nftables guard design, guard-vs-firewalld measurement, Pure RSS budget, systemd/firewalld/NetworkManager replacement checklist | [pure-network-ssh.md](pure-network-ssh.md) for net/SSH |
| [Pure boot, installer, A/B updates](pure-boot-update.md) | Bootloader, disk layout, installer, A/B update/rollback contract, cloud-init subset, youki, Secure Boot/artifact signing split, 1.1 migration, alpha/beta/final timeline for this track | [pure-signed-artifacts.md](pure-signed-artifacts.md) for release signing |
| [Pure A/B upgrade design](pure-ab-upgrade-design.md) | Track-3 design input and static-musl proof record only | [pure-boot-update.md](pure-boot-update.md) where they conflict (bootloader, manifest format, slot layout) |
| [Pure signed artifacts](pure-signed-artifacts.md) | Alpha rootfs/qcow2/ISO cosign keyless signing, SBOM, provenance, keyless-artifact gate, verify commands | [supply-chain.md](supply-chain.md) for the legacy container image |
| [Pure review pack](pure-review-pack.md) | Threat model, unsafe summary, C exceptions table, reproducible-build verification, security process for reviewers | Topic pages where they conflict |
| [Pure ARM64 alpha](pure-arm64.md) | aarch64 cross-compile, qemu-user smoke, initramfs dry-run, kernel/bootloader gaps | [pure.md](pure.md) inventory for status |
| [Pure beta testers](pure-beta-testers.md) | Install guide, known issues, feedback template, support boundaries | [pure.md](pure.md) honest limits |
| [Pure kernel donor](pure-kernel-donor.md) | Pinned EL10 kernel donor provenance, SHA256/GPG fetch, cache, reproducibility limits, bump procedure | [pure.md](pure.md) for the own-kernel end state |
| [Pure update channels](pure-update-channel.md) | Channel policy above the A/B mechanism: alpha/beta/stable, signing, cadence, background staging; shipped-image proof still owed | [pure-boot-update.md](pure-boot-update.md) for the mechanism |
| [Pure /var backup](pure-var-backup.md) | What must survive, snapshot procedure, wipe/restore drill spec and limits; user-files drill proven 2026-12-25, identity-file restore still owed | [backup.md](backup.md) for the tool |

## Trust it (or check why not yet)

- [Security scans](security-scans.md): CodeQL, cargo-audit, Trivy,
  Grype, OpenSSF Scorecard; what gates and what is report-first.
- [Security](../SECURITY.md): reporting a vulnerability, supported
  versions. [Security design](security.md) ·
  [CVE process](cve-process.md) · [CIS compliance notes](compliance-cis.md)
- [Supply chain](supply-chain.md): cosign, SBOM, provenance for
  the published legacy container image, and how to verify it.
  Pure alpha artifacts: [pure-signed-artifacts.md](pure-signed-artifacts.md).
- [Secure Boot](secure-boot.md) and its
  [QEMU test](secure-boot-qemu-test.md): proven in QEMU only.
  MokManager enrollment rehearsed in QEMU 2026-12-25
  (`scripts/mokmanager-qemu-rehearsal.sh`).
- [Pure bare-metal and Ventoy test plan](pure-bare-metal-test-plan.md):
  hardware matrix, seed USB, install/first-boot/rollback drills,
  Secure Boot and Intel Wi-Fi phases. ThinkPad E490 Ventoy attempts on 2026-12-25 found ISO/console/wizard bugs fixed through 2.3.0-alpha; retest pending, no successful bare-metal boot claimed yet.
- [Benchmarks](benchmarks.md): same-VM appliance numbers against
  Debian, Fedora, Ubuntu and AlmaLinux, including where
  Oxidation loses. Pure numbers live in [pure.md](pure.md) with
  their scope; there is no like-for-like Pure benchmark yet.
- [Release gates](release-gates.md): what must be proven before a
  stable release. [Beta readiness](beta-readiness.md) ·
  [Beta runbook](beta-runbook.md)
- [End-of-life policy](eol-policy.md): two years of security fixes per
  stable minor stream, starting at the first stable release.
- [Reproducibility](reproducibility.md) · [Image size](image-size.md)

## Build and contribute

- [Contributing](../CONTRIBUTING.md): setup, signed commits, the
  honest-claims rule. [Code of conduct](../CODE_OF_CONDUCT.md)
- [Build](build.md) · [Architecture](architecture.md) ·
  [Packaging](packaging.md) · [Testing](testing.md)
- [CI](ci.md): every workflow, what gates, and the required-checks
  list for branch protection.
- [Rust everywhere](rust-everywhere.md): the layered plan and what
  stays C. [Init parity](init-parity.md) · [Kernel](kernel.md) ·
  [SSH (russh) evaluation](ssh-russh-evaluation.md)
- [Decisions](decisions.md) · [Roadmap](roadmap.md) ·
  [Roadmap issues](roadmap-issues.md) ·
  [Phase 2 build report](phase2-build-report.md)
- Key custody: [ceremony checklist](key-ceremony-checklist.md) ·
  [custody runbook](key-custody-runbook.md)
- Site source: [`site/`](../site/index.html) is oxidation.me,
  Pure-first, deployed by the Pages workflow.
- Marketing prep (honest claims only, nothing posted without exact
  approval): [teaser copy](marketing/teaser-copy.md) ·
  [asset checklist](marketing/asset-checklist.md) ·
  [launch gates](marketing/launch-gates.md)

## Legacy appliance (1.1 Azure, frozen donor)

These pages describe the appliance. They are reference and donor
documentation, not the Pure product path; Pure replacements are
in the pure-* pages above.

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
- [Automatic updates](update.md): staging, reboot choice, opting out.
- [Telemetry](telemetry.md): opt-in only, default no; payload, opt-out
  and deletion. (Applies to Pure too; not in the milestone-1 image.)
- [Backup](backup.md) · [Firewall](firewall.md) ·
  [Logging](logging.md) · [Cockpit](cockpit.md) ·
  [Host readiness](host-readiness.md)
- [oxctl](oxctl.md) and the [Rust tools](rust-tools.md).
- [Web UI auth and TLS](web-ui-auth-tls.md) ·
  [Web UI mutations](web-ui-mutations.md)
- [First boot](first-boot.md) · [Boot splash](boot-splash.md)
- [Base image](base-image.md) · [Installer](installer.md) ·
  [Live installer GUI](installer-live.md) ·
  [Installer safety](installer-safety.md)
- [Release process](release-process.md): how a release is cut.
  [1.1 checklist](release-1.1-checklist.md) is the worked example;
  [publish readiness](publish-readiness.md) is the first-publish gate.
