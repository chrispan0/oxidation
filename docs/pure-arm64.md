# Oxidation Pure: ARM64 alpha status

Status: **workspace cross-compiles, runs under qemu-user, and
PID 1 boots to ready under QEMU aarch64 with the EL10 donor
kernel; no ARM64 image, kernel donor pin, bootloader, or
installer ships yet, and the boot below is a dry-run tree,
not a bootable Pure image.** x86_64 remains the only supported alpha
architecture. Measured 2026-12-25 against main `3b2d7fe` on
bitsoc-svr in a `rust:alpine` container (rustc 1.100.1).

## What was measured

- `cargo build --workspace --locked --release --target
  aarch64-unknown-linux-musl` **succeeds for the whole
  workspace**: 26 static, stripped aarch64 ELF binaries
  (oxidation-init, oxidation-ssh-beta, oxidation-web,
  oxidation-guard, oxidation-wpa, oxctl, oxpkg, newuidmap,
  newgidmap, and the rest), verified with `file`.
- The one cross-compile blocker found: ring's C/asm (SSH and
  rustls crypto) builds through cc-rs and fails with
  `failed to find tool "aarch64-linux-musl-gcc"` in a plain
  x86_64 musl builder. The working recipe is clang/lld cross:

  ```sh
  apk add --no-cache clang lld   # in rust:alpine
  rustup target add aarch64-unknown-linux-musl
  export CC_aarch64_unknown_linux_musl=clang
  export CFLAGS_aarch64_unknown_linux_musl="--target=aarch64-unknown-linux-musl"
  export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
  cargo build --workspace --locked --release \
    --target aarch64-unknown-linux-musl
  ```

- qemu-user smoke (`qemu-aarch64`, QEMU 11.1.4): `oxctl --help`
  runs and prints its usage; `oxidation-init --help` executes
  and rejects the unknown option, as on x86_64. That proves the
  binaries load and run; it proves nothing about PID 1
  behaviour, networking, or services on aarch64.
- QEMU system boot (dry-run tree): the aarch64 EL10 donor
  kernel (`kernel-core-6.12.0-264.28.1.el10_3.aarch64.rpm`,
  fetched ad hoc for this measurement, **not** pinned or
  GPG-verified by the donor script) booted under
  `qemu-system-aarch64 -M virt -cpu cortex-a57 -m 512` with
  the dry-run initramfs above: kernel ran `/init`,
  oxidation-init mounted proc/sys/devtmpfs/cgroup2, devmgr
  coldplug ran, cgroup delegation reported OK, and PID 1
  reached `OXIDATION_PURE_READY` (boot to services 6.79 s
  under emulation on a loaded host; not a performance number).
  It also failed closed exactly as designed for a tree with no
  seed, no `/etc/passwd`, no brush/coreutils, and no modules:
  SELinux permissive fallback (no policy in tree), network
  services withheld, no non-loopback interface (no virtio-net
  device or module closure in the dry run), console getty
  erroring on the missing shell. That is a PID 1 bring-up
  proof, not a login/SSH proof.
- Bundle dry-run: the 26 aarch64 binaries packed as an
  initramfs with the reproducible pack from
  `scripts/pure-build-vm.sh` (sorted list, fixed mtimes,
  `cpio --reproducible`, `gzip -n`) gave a 9.5 MiB
  `initramfs.cpio.gz`, byte-identical across two packs
  (sha256 `663d0137...f0ed6` for that tree). This is a dry-run
  bundle of Oxidation binaries only: no brush, coreutils,
  tools, youki, modules, or kernel, so it is not a bootable
  Pure image.

CI: `.github/workflows/pure-arm64.yml` runs the same
cross-compile, qemu-user smoke, and initramfs dry-run
(workflow_dispatch and on crate/workflow changes). It is a
separate workflow on purpose: an ARM64 failure must not block
or break the x86_64 gates in `ci.yml`, and it signs and
publishes nothing.

## Reproducibility measurements (same run)

Recorded here because they were measured in the same session;
the reviewer-facing summary is [pure-review-pack.md](pure-review-pack.md).

- Two clean release builds of `oxidation-init` and `oxctl` for
  `x86_64-unknown-linux-musl` (`CARGO_INCREMENTAL=0`,
  `SOURCE_DATE_EPOCH` set, `--remap-path-prefix` for source and
  cargo home, separate target dirs) produced **byte-identical
  binaries**, and the hashes matched an earlier pair of builds
  in the same session. One host, one toolchain: a data point,
  not a reproducibility guarantee.
- Rootfs tarball packing was **not** deterministic before this
  change (gzip timestamp, filesystem order, file mtimes: two
  packs of one tree differed). `scripts/pure-build-rootfs.sh`
  now packs with `--sort=name`, `--mtime` from
  `SOURCE_DATE_EPOCH`, and `gzip -n`; two packs of the same
  tree with different mtimes then matched byte for byte.

## Gaps before an ARM64 alpha image

1. **Kernel donor pin for aarch64.** `kernel/pure-donor.env`
   pins x86_64 only. An aarch64 donor needs its own RPM pins,
   SHA256+GPG verification in the fetch script, module closure
   for virtio on the `virt` machine, and a boot proof.
2. **Bootloader.** The x86_64 ESP/GRUB path and the Rust UEFI
   loader are not proven on aarch64 UEFI (QEMU `virt` +
   AAVMF). Shim exception scope is x86_64 Secure Boot today.
3. **Upstream tool set.** brush, uutils coreutils/tools, and
   youki need aarch64-musl builds at their pins, with the same
   size budgets and conformance gates; oniguruma/zstd/libseccomp
   C exceptions need the same clang-cross treatment ring got.
4. **Rootfs/ISO/qcow2 builders** assume x86_64 paths and the
   donor layout; arch needs to become a parameter end to end,
   including the artifact manifest `arch` field and filenames.
5. **Boot proof.** PID 1 ready under QEMU aarch64 is measured
   above; QEMU aarch64 boot to login + SSH with a seeded key
   and a full rootfs (brush, coreutils, modules, virtio-net),
   mirroring `scripts/pure-alpha-boot-proof.py`, is still owed
   before any ARM64 claim stronger than this page.
6. **Hardware.** No bare-metal ARM64 mileage is claimed or
   implied; VM proof would come first, as on x86_64.
