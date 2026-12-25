# Getting started (legacy 1.1 appliance)

> **This page is the legacy route.** Oxidation is now Pure
> 2.4.0-alpha Bronze (fully Rust userspace, no public Pure
> download yet, live ISO Live/trial only with real-disk
> install not enabled in alpha); see [pure.md](pure.md) and
> [pure-beta-testers.md](pure-beta-testers.md). The build and
> install steps below are for the frozen 1.1 Azure appliance.

Oxidation 1.1 Azure is a beta. If you just want to try it, download
the ISO or qcow2 from the
[v1.1.0 release](https://github.com/chrispan0/oxidation/releases/tag/v1.1.0)
and follow the [operator guide](operator-guide.md#install). This page
is the build-from-source route: build the bootc container image,
inspect it, and install it in a throwaway VM. Do not install it on a
machine you care about.

Start by getting the source. Every command below runs from this directory:

```sh
git clone https://github.com/chrispan0/oxidation.git
cd oxidation
```

## Prerequisites

- Linux with podman and cargo/rustc (the image build compiles the Rust
  crates in a builder stage, so a local Rust toolchain is only needed for
  working on the crates themselves).
- At least 20 GB free if you go on to build a disk image; the image build itself
  used about 1 GB net on the reference laptop.
- Rootful podman (sudo) only for bootc-image-builder (BIB) disk images,
  because BIB refuses rootless podman. The VM route below needs no sudo.

## Build the crates

```sh
cargo build --workspace
cargo test --workspace
./target/debug/oxctl status
```

`oxctl` subcommands (`status`, `doctor`, `update-check`, `rollback-list`,
`service`, `log`, `metrics`, `disk`, `net`, `user`) are read-only probes.
`--json` output is available on `status`, `doctor`, `metrics`, `disk`,
`net` and `user` only; `update-check` and `rollback-list` take no
arguments (so `--json` there is a usage error), and `service`/`log`
take a unit name instead. `tui` is a read-only dashboard and `completions`
prints shell completions. Only `update --apply` and `rollback --apply` mutate,
and only with root plus bootc on a booted host, where they are untested.

## Build the image

```sh
scripts/build-image.sh
```

This builds `localhost/oxidation:dev` from the AlmaLinux 10 bootc base
pinned by digest in the `Containerfile`, installs Cockpit, cloud-init,
firewalld, podman and friends, copies in the Rust tools and the `rootfs/`
overlay, and runs `bootc container lint` as a build step.

Inspect it without booting:

```sh
podman run --rm localhost/oxidation:dev oxctl status
podman run --rm localhost/oxidation:dev cat /usr/lib/os-release
```

## Install it in a VM

The shortest route that has worked end to end needs no sudo. It builds a
proof ISO, installs it to a new disk file in QEMU, and checks the result:

```sh
scripts/build-qcow2-rootless.sh --dry-run
scripts/build-qcow2-rootless.sh
```

The [operator guide](operator-guide.md) lists the tools you need, the other
install routes, the checks to run after first boot, and what to do when
something fails.

### The BIB qcow2 (needs sudo)

```sh
OX_SSH_PORT=2223 OX_COCKPIT_PORT=9091 scripts/boot-proof.sh --dry-run
OX_SSH_PORT=2223 OX_COCKPIT_PORT=9091 scripts/boot-proof.sh
```

This builds a fresh image, loads it into rootful Podman, converts it with
bootc-image-builder, boots a snapshot, and authenticates over SSH. It asks
for sudo. The dry run checks prerequisites without sudo. This proof has
passed in CI. The disk embeds a throwaway key, so do not deploy it. See [build.md](build.md) and
[release-gates.md](release-gates.md#qcow2-boot-proof).

## What to expect when it boots

- systemd as PID 1, SELinux enforcing, firewalld allowing SSH and Cockpit
  (port 9090), cloud-init for first-boot provisioning.
- An immutable `/usr`: you do not `dnf install` into a running system.
  Changes go into a new image; `bootc upgrade` / `bootc rollback` move
  between deployments, and `oxctl` and `oxpkg` wrap them. An unsigned
  local KVM lab proved upgrade and rollback on older commits; the signed
  release path is unproven
  ([scope](release-gates.md#local-upgrade-and-rollback-proof)).
- No desktop. The Plymouth `oxidation` theme is wired in, but the branded
  splash has not been visually verified.

## Next steps

- [Operator guide](operator-guide.md) to install, upgrade, and recover.
- [v1.1.0 release notes](release-notes-v1.1.0.md) for the legacy
  appliance feature/blocker list, [FAQ](faq.md) for scope questions,
  [architecture.md](architecture.md)
  for the design, [roadmap.md](roadmap.md) for what is planned and in
  what order.
