# FAQ

> **Scope: legacy 1.1 Azure appliance, unless Pure is named.**
> Oxidation is now Pure 2.4.0-alpha Bronze: fully Rust userspace
> on a well-kept Linux kernel, Rust PID 1, no public Pure
> download yet (see [pure.md](pure.md) and the
> [README](../README.md)). The answers below mostly describe the
> frozen legacy 1.1 Azure appliance (AlmaLinux/bootc, systemd
> PID 1), kept for that downloadable beta.

Short, honest answers. If a legacy answer here disagrees with
marketing copy anywhere else, this file wins and the other copy
should be fixed. For Pure direction and status, the README and
[pure.md](pure.md) win over this page.

## Is Oxidation a new operating system kernel written in Rust?

No, for either line. Pure runs an upstream Linux kernel under a
Rust userspace, with `oxidation-init` as PID 1. The legacy 1.1
appliance runs the upstream Linux kernel from its AlmaLinux 10
bootc base, with systemd as PID 1; there, "Rust-first" means the
Oxidation layer on top of that base (`oxctl`, `oxpkg`, the agent,
the installer) is written in Rust. The kernel is not rewritten,
in Rust or anything else.

## Is it a RHEL rebuild?

No. It is a layer on AlmaLinux 10 bootc (pinned by digest, see
[base-image.md](base-image.md)), which is RHEL-compatible EL10-family
userland. Oxidation is not RHEL, is not certified by Red Hat, and makes no
FIPS or support claims.

## What does "image-mode" / bootc mean here?

The OS is built and shipped as an OCI container image. A running system is
a deployment of that image: `/usr` is immutable, `/etc` is merged,
`/var` persists. Updating means staging a new image and rebooting into it;
rolling back means rebooting into the previous deployment. That machinery
comes from bootc/OSTree upstream; Oxidation configures and wraps it.

## Can I install packages with dnf on a running system?

Not into the immutable rootfs, by design. Packages belong in the image.
`oxpkg` is RPM-native by decision ([decisions.md](decisions.md)): it wraps
rpm/dnf queries (list, info, history, search) and bootc deployment state
rather than inventing a new package format. Mutations preview by default
and require `--apply`.

## Is it ready for production?

No. The 1.1 Azure beta is published (installer ISO, keyless qcow2, and
a cosign-signed container image), installs are proven in QEMU, and the
security scans run in public CI. But bare-metal testing is thin,
Secure Boot is proven in QEMU only, the signed upgrade/rollback path
is unproven end to end, and there has been no independent security
audit. Use a VM or a machine you can reinstall. Open gates:
[release gates](release-gates.md); scan results:
[security scans](security-scans.md).

## Where can I download it?

From the [v1.1.0 release](https://github.com/chrispan0/oxidation/releases/tag/v1.1.0):
the installer ISO and the keyless qcow2, each with a `.sha256`
sidecar to check before booting, plus the container image
`ghcr.io/chrispan0/oxidation:v1.1.0` (mirror
`docker.io/cpan0/oxidation:v1.1.0`). Verify the image signature and
SBOM as in [supply chain](supply-chain.md#verifying-a-published-image).
Anything claiming to be Oxidation from somewhere else is not ours.
Install paths (VM, cloud, bare metal) are in the
[operator guide](operator-guide.md#install).

## Does it support Secure Boot?

Partly, and only proven in QEMU. A test UKI signed with the production
key booted under QEMU/OVMF via shim with the certificate in MokList,
and unsigned/no-MOK cases were rejected. Physical hardware, interactive
MokManager enrollment, and a signed shipped artifact remain untested,
so do not rely on it on real hardware yet. Evidence:
[secure boot](secure-boot.md).

## How fast does it boot? Is it faster or smaller than Debian?

Measured 2026-12-24 in the same VM against Debian 13, Fedora 45,
Ubuntu 26.04 and AlmaLinux 10: no. Debian is smaller and lighter,
Fedora boots fastest, and Oxidation finishes booting slowest (kdump
is most of that gap; SSH answers much earlier). The full table,
method, caveats and raw data are in [benchmarks](benchmarks.md). No
faster-or-smaller claim is made until numbers back one.

## Which architectures?

x86_64 first. The AlmaLinux bootc base also publishes arm64 and an
x86-64-v2 variant (relevant because EL10 defaults to x86-64-v3, which
older/cheap VPS CPUs may lack). ARM64 builds in native CI; no ARM64
release image is published yet.

## Why AlmaLinux and not CentOS Stream / Rocky / Fedora?

Recorded in [base-image.md](base-image.md): AlmaLinux publishes an official
bootc base with the variants above at the smallest size checked. CentOS
Stream 10 bootc is the documented fallback. Rocky had no official bootc
base when checked. Fedora bootc is dev/reference only.

## Can I script against the tools?

Yes, within beta limits. `oxctl status|doctor|metrics|disk|net|user
--json`, `oxpkg list|info|history --json`, `oxidation-update check-config
--json`, `oxidation-telemetry status --json`, `oxidation-firstboot --status
--json`, and `oxidation-log --stats --output json` emit machine-readable
output. Mutations stay dry-run by default across the tools; check exit
codes, not just stdout.

## How do I compare two backups before restoring?

`oxidation-backup diff --from A --to B` compares snapshot manifests
read-only: added, removed, and changed entries with the fields that
differ. Exit 0 means identical, 1 means differences (or a manifest
error), 2 means a usage error.

## Can I review firewall rules without changing them?

`oxidation-fw export [--zone Z] [--permanent]` prints a portable,
sorted list of a zone's services and ports. It only reads; there is no
import yet, and mutations through `oxidation-fw` are dry-run unless
`--apply` is passed.

## What do the web UI storage and network panels show?

Read-only views: mounted filesystems with df usage (`/api/storage`) and
interfaces with state, MAC, MTU, speed, and byte counters (`/api/net`).
The Rust web UI is read-only by default; Cockpit remains the shipped
admin UI while the Rust UI grows.

## What is the licence?

Oxidation is licensed under Apache-2.0 only; the full text is in
`LICENSE` at the repository root and the Cargo workspace declares
`Apache-2.0`. The base image and upstream packages keep their own
licences.
