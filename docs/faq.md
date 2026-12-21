# FAQ

Short, honest answers. If an answer here disagrees with marketing copy
anywhere else, this file wins and the other copy should be fixed.

## Is Oxidation a new operating system kernel written in Rust?

No. Oxidation runs the upstream Linux kernel from its AlmaLinux 10 bootc
base. The kernel is not rewritten, in Rust or anything else. "Rust-first"
means the Oxidation layer on top of that base — `oxctl`, `oxpkg`, the
agent, the installer — is written in Rust. systemd is PID 1; the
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
`oxpkg` today refuses install/remove/upgrade and explains why; a real
RPM-compatible wrapper is roadmap work, and whether Oxidation stays
RPM-native is still an open decision ([decisions.md](decisions.md)).

## Is it ready for production?

No. As of 2026-12-20 the container image builds and is linted in CI, but
no qcow2 has been produced and no boot test has passed yet, because the
disk build needs rootful podman. The Oxidation tools are small and mostly
read-only, and the installer is dry-run only. There is no release and no
update channel yet; a publish workflow (GHCR, cosign, SBOM) exists, but no
signed release is claimed. See
[release-notes-v0.1.md](release-notes-v0.1.md).

## How fast does it boot?

Unmeasured. A target of under 5 seconds to SSH on a reference VPS exists in
the architecture notes as something to measure, not a claim. No boot-time
number should be quoted until the QEMU/VPS boot test produces one.

## Which architectures?

x86_64 first. The AlmaLinux bootc base also publishes arm64 and an
x86-64-v2 variant (relevant because EL10 defaults to x86-64-v3, which
older/cheap VPS CPUs may lack); ARM64 Oxidation images are roadmap, not
built today.

## Why AlmaLinux and not CentOS Stream / Rocky / Fedora?

Recorded in [base-image.md](base-image.md): AlmaLinux publishes an official
bootc base with the variants above at the smallest size checked. CentOS
Stream 10 bootc is the documented fallback. Rocky had no official bootc
base when checked. Fedora bootc is dev/reference only.

## What is the licence?

Oxidation is licensed under Apache-2.0 only; the full text is in
`LICENSE` at the repository root and the Cargo workspace declares
`Apache-2.0`. The base image and upstream packages keep their own
licences.
