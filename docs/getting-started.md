# Getting started

Oxidation OS is in staging. There is no installer image, no release, and
nothing to download yet. What you can do today is build the bootc container
image from source and inspect it.

## Prerequisites

- Linux with podman and cargo/rustc (the image build compiles the Rust
  crates in a builder stage, so a local Rust toolchain is only needed for
  working on the crates themselves).
- Roughly 15 GB free if you go on to build a qcow2; the image build itself
  used about 1 GB net on the reference laptop.
- Rootful podman (sudo) for the qcow2 step. Rootless podman is refused by
  bootc-image-builder; this is the current blocker, not a configuration
  mistake on your side.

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
take a unit name instead. Only `update --apply` and `rollback --apply` mutate,
and only with root plus bootc on a booted host, where they are untested.

## Build the image

```sh
scripts/build-image.sh
```

This builds `localhost/oxidation:dev` from the AlmaLinux 10 bootc base
pinned by digest in the `Containerfile`, installs Cockpit, cloud-init,
firewalld, podman and friends, copies in the Rust tools and the `rootfs/`
overlay, and fails the build if `bootc container lint` warns.

Inspect it without booting:

```sh
podman run --rm localhost/oxidation:dev oxctl status
podman run --rm localhost/oxidation:dev cat /usr/lib/os-release
```

## Build a disk image and boot it (not yet verified)

```sh
cd ~/Oxidation
OX_SSH_PORT=2223 OX_COCKPIT_PORT=9091 scripts/boot-proof.sh
```

As of 2026-12-22 this path has **not** been run end to end: the qcow2 step
needs a sudo password on the build laptop, so it cannot run unattended.
The one command builds a fresh image, loads it into rootful Podman,
converts it, boots a snapshot, and authenticates over SSH. Alternate
ports avoid the virt-manager VM on 2222/9090. Add `--dry-run` first to
check prerequisites without sudo.
Treat the first successful boot as a milestone to record in
`docs/phase2-build-report.md`, not as a given. See `docs/build.md`.

## What to expect if it boots

- systemd as PID 1, SELinux enforcing, firewalld allowing SSH and Cockpit
  (port 9090), cloud-init for first-boot provisioning.
- An immutable `/usr`: you do not `dnf install` into a running system.
  Changes go into a new image; `bootc upgrade` / `bootc rollback` move
  between deployments. Wrapping that in `oxctl` is roadmap work.
- No desktop. The Plymouth `oxidation` theme is wired in but has never
  been seen during a boot. A publish workflow (GHCR + Docker Hub mirror,
cosign, SBOM) exists,
  but no signed release is claimed or verified yet.

## Next steps

- [Pre-release notes](release-notes-v0.1.md) for the current
  feature/blocker list, [FAQ](faq.md) for scope questions,
  [architecture.md](architecture.md)
  for the design, [roadmap.md](roadmap.md) for what is planned and in
  what order.
