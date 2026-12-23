# FAQ

Short, honest answers. If an answer here disagrees with marketing copy
anywhere else, this file wins and the other copy should be fixed.

## Is Oxidation a new operating system kernel written in Rust?

No. Oxidation runs the upstream Linux kernel from its AlmaLinux 10 bootc
base. The kernel is not rewritten, in Rust or anything else. "Rust-first"
means the Oxidation layer on top of that base (`oxctl`, `oxpkg`, the
agent, the installer) is written in Rust. systemd is PID 1; the
`oxidation-init` crate is a research stub and says so when run.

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

No. The container image builds and is linted in CI, and on 2026-12-22 it
installed unattended from a rootless proof ISO and booted in QEMU with
key-only SSH, systemd `running`, and SELinux Enforcing. A qcow2 produced
by the same route also booted standalone. The same day a CI-built
bootc-image-builder ISO passed an unattended install-and-boot check in QEMU
([run 51201791866](https://github.com/chrispan0/oxidation/actions/runs/51201791866)).
The bootc-image-builder qcow2 passed its CI boot check on 2026-12-23 UTC
([run 51230267833](https://github.com/chrispan0/oxidation/actions/runs/51230267833)).
All of these are test artifacts. An unsigned local KVM lab proved
upgrade and rollback on older commits; the signed release path is
unproven. See
[release gates](release-gates.md#local-upgrade-and-rollback-proof). The Oxidation tools are small and mostly
read-only, and the installer is dry-run only. There is no release and no
update channel yet; a publish workflow (GHCR + Docker Hub mirror, cosign,
SBOM) exists, but no
signed release is claimed. See
[v1.0.0 draft release notes](release-notes-v1.0.0.md).

## Where can I download it?

Nowhere yet. The first public release will be `v1.0.0`, as a container image
at `ghcr.io/chrispan0/oxidation` with a mirror at `docker.io/cpan0/oxidation`.
The publish workflow pushes only that image, not an ISO or qcow2. Until this
page says otherwise, treat any download that claims to be Oxidation as not
ours. The [operator guide](operator-guide.md#install-from-the-release-image-not-available-yet)
shows how to verify and install the image once it exists.

## Does it support Secure Boot?

Not with an Oxidation key. A production signing certificate is
[published](../brand/secure-boot/oxidation-sb.crt), but nothing is signed
with it yet, so there is no reason to enroll it. The image uses the upstream
AlmaLinux boot chain. No Oxidation install has a recorded test with Secure
Boot on. See [secure-boot.md](secure-boot.md).

## How fast does it boot?

Unmeasured. A target of under 5 seconds to SSH on a reference VPS exists in
the architecture notes as something to measure, not a claim. No boot-time
number should be quoted until a QEMU/VPS boot test measures one. The
2026-12-22 proof runs recorded install durations (115s and 135s), not
boot times.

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

Yes, within pre-alpha limits. `oxctl status|doctor|metrics|disk|net|user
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
