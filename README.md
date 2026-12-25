<p align="center"><img src="brand/logo.svg" alt="Oxidation OS logo: a ring of rust hexagons with one turquoise hexagon on charcoal" width="160"></p>

# Oxidation OS

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2E8B7A?style=flat)](LICENSE)
[![Security scans](https://github.com/chrispan0/oxidation/actions/workflows/security.yml/badge.svg)](https://github.com/chrispan0/oxidation/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/chrispan0/oxidation/badge)](https://scorecard.dev/viewer/?uri=github.com/chrispan0/oxidation)

**Oxidation Pure is Oxidation: a fully Rust userspace on a
well-kept Linux kernel, for servers.** Rust PID 1 and service
supervision, Rust SSH, Rust network and firewall control, Rust
coreutils, Rust installer and A/B update tooling, static musl
binaries, zero `unsafe` in Oxidation code (workspace lint
`unsafe_code = "deny"`; one confined, documented exception in the
UEFI bootloader, see [docs/pure-boot-update.md](docs/pure-boot-update.md)).
The kernel is upstream Linux and is not rewritten; no such claim
is made. Building a kernel is out of scope. No RHEL compatibility
is claimed for Pure, and Pure is not a desktop distribution.

**Status: 2.3.0-alpha Bronze. Alpha, not for production, and
no public Pure release yet.** Signed, keyless alpha artifacts
(ISO, qcow2, rootfs tarball, cosign signatures, SBOM, provenance)
build in CI behind a maintainer approval gate; they are not
published as a GitHub release. What alpha proves in QEMU:
persistent A/B root, disk-image installer, first-boot keys,
Argon2id console password, default-deny firewall, containers
with compose, and SELinux enforcing-try with a documented
permissive fallback. The live ISO does not install to a real
disk in alpha (see gaps). Bare-metal retest is pending.
Direction, inventory, honest gaps, and timeline:
[docs/pure.md](docs/pure.md).

## Measured, with the caveats attached

Numbers below are from 2026-12-24 runs recorded in the repo. They
are measurements of specific proof images on specific hosts, not
promises about alpha, and Pure has not been benchmarked against
Debian or any other distribution as a like-for-like installed
system. No faster-or-smaller claim is made.

| Measurement | Result | Scope |
|---|---|---|
| QEMU start to Pure PID 1 ready / login prompt | 1.08 s | Milestone 1, 512 MiB / 2 vCPU, development laptop under load; initramfs root, few services ([docs/pure.md](docs/pure.md)) |
| PID 1 start to services spawned | 66 ms | Same milestone-1 run |
| Milestone-1 image | kernel 16 MiB + initramfs 4.4 MiB gzipped; ESP qcow2 34 MiB | Proof bundle, not an installable release |
| Guest RAM after boot | ~408 MiB free of 512 MiB | Same run; not an idle-RAM benchmark |
| Static-musl proof rootfs | 38,704,189 B tar.gz, 91 MB on disk | Oxidation binaries + uutils coreutils + trimmed nushell + ntpd-rs, chroot-smoke-tested ([docs/pure-libc.md](docs/pure-libc.md)); nushell is most of it |
| A/B boot/update proof | 14/14 assertions | Install slot A, signed update to slot B, mark-good, tamper rejection, try-count rollback, QEMU/OVMF ([docs/pure-boot-update.md](docs/pure-boot-update.md)) |
| Signed alpha ISO | ~103 MiB | Keyless UEFI ISO with kernel, initramfs rootfs, GRUB; Ventoy-bootable layout, bare-metal retest pending |

The legacy appliance was benchmarked against Debian, Fedora,
Ubuntu, and AlmaLinux on 2026-12-24 and lost on size, idle RAM,
and boot-finish time; that table, method, and raw data stay
published in [docs/benchmarks.md](docs/benchmarks.md) and
[`benchmarks/vm-compare/`](benchmarks/vm-compare/README.md).
Pure exists partly because of those numbers. Whether Pure beats
anything is an alpha measurement, not a README claim.

## What Pure is made of

- **Kernel:** upstream Linux, well-kept and pinned. Alpha uses
  a pinned EL10 6.12 donor kernel, fetched and verified
  (SHA256 + GPG) by `scripts/pure-fetch-kernel-donor.sh`; kernel
  donor only, no Alma userspace enters Pure. Own kernel
  build/config and CVE cadence are a beta gate.
- **PID 1 / services:** `oxidation-init` in host mode: mounts,
  module loading, RTNETLINK link/address/route, DHCP with static
  fallback, service supervision with restart/backoff, orphan
  reaping, console getty. Parity gaps against systemd are listed
  in [docs/init-parity.md](docs/init-parity.md); systemd is not in
  Pure.
- **Base system:** static-pie musl binaries (decision record:
  [docs/pure-libc.md](docs/pure-libc.md)). musl itself is C, and
  `ring` under russh contains C/asm; both are named in the
  inventory rather than hidden behind "fully Rust" — as are
  oniguruma (inside find/grep) and zstd (inside tar), statically
  linked. The claim is a Rust userspace: every program Oxidation
  ships is Rust, on a Linux kernel and a musl static runtime.
- **SSH:** `oxidation-ssh-beta` (russh), key-only, non-root,
  refuses root, with a monitor / pre-auth worker / session-helper
  privilege-separation split as the Pure init line. PAM-equivalent
  auth and audit logging are open gaps, and the monitor passes the
  host key to the worker in memory (no russh remote-signer hook)
  ([docs/pure-network-ssh.md](docs/pure-network-ssh.md)).
- **Network / firewall:** Rust RTNETLINK configuration and
  `oxidation-guard`, a default-deny nftables guard
  ([docs/pure-guard.md](docs/pure-guard.md)). A Rust WPA2
  supplicant is proven against simulated Wi-Fi hardware (hwsim
  association, 4-way, DHCP, SSH); a live AP proof is still owed,
  so the claim stays wired-only and wired/virtio/e1000e are what
  is proven on hardware.
- **Boot / install / update:** Rust UEFI bootloader
  (`oxidation-boot`), Rust TUI installer that writes disk
  image files only in alpha (it refuses real block devices;
  the live ISO is Live/trial only), A/B slots with
  ed25519-signed update manifests and try-count rollback
  ([docs/pure-boot-update.md](docs/pure-boot-update.md)).
  Secure Boot signing and initramfs integrity (UKI vs manifest
  verification) are alpha gates, not done.
- **Shell / coreutils / tools:** brush 0.5.0 (pinned) as `/bin/sh`
  and the console/SSH login shell, `oxsh` as authenticator and
  documented fallback; uutils coreutils 0.13.0 static-musl
  multicall including cp/mv/rm/df, symlinked per applet
  ([docs/pure-shell-brush.md](docs/pure-shell-brush.md),
  [docs/pure-libc.md](docs/pure-libc.md)). find/xargs, grep, sed,
  awk and tar ship as pinned Rust implementations (uutils
  findutils/grep/sed/tar, hakuxyz awk) with named alpha gaps —
  tar is a subset and silently ignores member selection on
  list/extract, sed case conversion is broken, awk
  `BEGINFILE`/`ENDFILE` are silently ignored, no egrep/fgrep
  ([docs/pure-tools.md](docs/pure-tools.md)).
- **Containers:** `oxidation-contain` pull (cosign
  verify-before-unpack policy, rustls HTTPS), static-musl youki
  0.9.0, and the `oxctl compose` subset ship in the rootfs;
  in-guest pull and two-service `compose up` are proven
  (2026-12-25: PID 1 cgroup delegation, setuid Rust
  `newuidmap`/`newgidmap`, port publishing, service DNS,
  named volumes)
  ([docs/pure-containers.md](docs/pure-containers.md)).
- **Telemetry:** opt-in only, off by default, not in the
  milestone-1 image ([docs/telemetry.md](docs/telemetry.md)).

## Honest gaps (alpha blockers, not fine print)

- No public Pure release yet. Signed keyless alpha artifacts
  (ISO/qcow2/rootfs, cosign + SBOM + provenance) build in CI
  ([docs/pure-signed-artifacts.md](docs/pure-signed-artifacts.md))
  but are not published as a GitHub release. Public artifacts
  are keyless: no baked SSH key, host key generated on first
  boot.
- The A/B update path is proven in staged QEMU proofs
  (stage/reboot/mark-good, tamper rejection, bad-slot rollback);
  shipped-image A/B proof on real hardware is still owed.
- The live ISO is Live/trial only in alpha: choosing
  "Install to disk" in the first-boot wizard explains that
  real-disk install is not enabled, leaves disks untouched,
  and offers to continue live (identity on ephemeral var is
  gone on reboot). Shipping the installer in the live rootfs
  with a disk picker, erase warnings, and payload is the
  beta gate ([docs/pure-installer.md](docs/pure-installer.md)).
- The milestone-1 passwordless console and unauthenticated web
  bind are fixed: admin Argon2id console password with root
  locked, and a loopback-only token-authenticated web surface
  that drops privileges after binding. There is no generated
  or default console password: the wizard lets you paste an
  SSH key or set your own password (echo off, typed twice).
- SELinux tries enforcing in alpha and passed the QEMU gate
  run with zero unexplained AVCs, with a documented
  permissive fallback; that is not a soak, and the broader
  zero-AVC enforcing soak across hardware is the beta gate.
  No live-AP Wi-Fi proof (hwsim only,
  wired-only claim), no sigstore-crate verifier or
  LSM profile for containers, no user-management tooling, no
  firmware-blob inventory.
- Bare metal is not yet proven. ThinkPad E490 Ventoy attempts
  (2026-12-25) exposed an ISO9660 initrd-name bug (fixed in 2.1),
  then a console-order bug: PID 1 logged to serial, invisible
  on a laptop with no serial port (fixed in 2.2), then
  first-boot wizard/login and AVC-spam bugs (fixed in
  2.3.0-alpha; E490 retest pending).
  Virtio and e1000e in QEMU are what has booted cleanly.
  x86_64 first; aarch64 bootloader/installer not started.
- Dependency `unsafe` (rustix, tokio, russh, ring, uefi) is
  upstream audit surface, pinned but not audited line by line.
- Security scans run in public CI and Pure is not CVE-clean by
  declaration; results and limits are in
  [docs/security-scans.md](docs/security-scans.md). No independent
  security audit exists. One maintainer, best effort
  ([SUPPORT.md](SUPPORT.md)).

## Legacy: 1.1 Azure appliance (last appliance release)

Oxidation 1.x was a different system: an AlmaLinux 10
bootc/systemd appliance with a Rust layer on top. **1.1.0 Azure
is the last appliance release.** The appliance is frozen donor
code and reference only; it gets no new release prep, and there
is no in-place upgrade from 1.1 to Pure (migration is reinstall
with data carry-over, documented in
[docs/pure-boot-update.md](docs/pure-boot-update.md)). It remains
downloadable as the legacy beta while Pure has no public
release:

| Legacy 1.1 | |
|---|---|
| Download | [v1.1.0 release](https://github.com/chrispan0/oxidation/releases/tag/v1.1.0): installer ISO (BIOS + UEFI, Ventoy-ready) and a keyless cloud qcow2, both with `.sha256` sidecars. Check the hash before you boot anything |
| Container image | `ghcr.io/chrispan0/oxidation:v1.1.0` (mirror `docker.io/cpan0/oxidation:v1.1.0`), cosign-signed with SBOM and provenance; [verify it](docs/supply-chain.md#verifying-a-published-image) |
| Install guide | [Operator guide](docs/operator-guide.md) (appliance: VM, cloud, bare metal) |
| Release notes | [v1.1.0](docs/release-notes-v1.1.0.md) · [v1.0.0](docs/release-notes-v1.0.0.md) |

Appliance limits, unchanged: x86_64 release only, Secure Boot
proven in QEMU only, physical Ventoy/bare-metal and MokManager
enrollment untested, signed upgrade/rollback path unproven end
to end ([release gates](docs/release-gates.md)).

## Build (from source, today)

```sh
cargo build --workspace && cargo test --workspace   # Rust crates
OX_PURE_KEYLESS=1 scripts/pure-build-vm.sh          # keyless VM bundle
scripts/pure-build-iso.sh                           # UEFI ISO (Ventoy-bootable)
scripts/pure-boot-test.py                           # QEMU boot proof
```

The rootfs proof assembly is `scripts/pure-build-rootfs.sh`
(static musl binaries in, rootfs tarball out) with
`scripts/pure-test-rootfs.sh` chroot smoke tests; the A/B proof
is `scripts/pure-boot-update-proof.sh`. See
[docs/pure.md](docs/pure.md) and
[docs/getting-started.md](docs/getting-started.md). Appliance
build scripts remain in tree as donor reference.

## Docs

Start at the [docs index](docs/README.md). Pure first:

- [Oxidation Pure](docs/pure.md): direction, milestone 1,
  component inventory, transition plan, timeline
- [Pure libc decision](docs/pure-libc.md): musl static-pie
  verdict, relibc triggers, base-system inventory and gaps
- [Pure network and SSH](docs/pure-network-ssh.md) ·
  [Pure guard and RSS budget](docs/pure-guard.md)
- [Pure boot, installer, A/B updates](docs/pure-boot-update.md) ·
  [A/B design input](docs/pure-ab-upgrade-design.md) (earlier
  track-3 design; superseded where it conflicts)
- [Pure signed artifacts](docs/pure-signed-artifacts.md):
  cosign/SBOM/provenance pipeline for alpha rootfs/qcow2/ISO
- [Benchmarks](docs/benchmarks.md): measured numbers, including
  where the appliance loses · [Security scans](docs/security-scans.md)
- [Why Oxidation](docs/why-oxidation.md) · [FAQ](docs/faq.md) ·
  [Roadmap](docs/roadmap.md) · [Decisions](docs/decisions.md)
- Legacy appliance: [operator guide](docs/operator-guide.md) ·
  [release gates](docs/release-gates.md) ·
  [supply chain](docs/supply-chain.md)
- [Brand kit](brand/BRAND.md) · [Static site source](site/index.html)
  (oxidation.me, Pure-first; 1.1 marked legacy)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, signed-commit
conventions, tests, brand rules, and the honest-claims rule:
measured numbers only, gaps named, nothing published from a
dirty tree, public artifacts keyless. Participation follows the
[Code of Conduct](CODE_OF_CONDUCT.md); security reports go
through [SECURITY.md](SECURITY.md).

## Brand

Flat two-tone only, no gradients: Rust `#C75124` hexagon ring, one
Turquoise `#2E8B7A` segment, on Charcoal `#0E1514`, text in Bone `#F4E9DC`.
Exports (favicons, wallpaper, Plymouth theme) live in `brand/` and are
regenerated by `brand/generate-exports.py`.

## License

Oxidation OS is licensed under the Apache License, Version 2.0
(Apache-2.0). See [LICENSE](LICENSE) for the full text. The Rust crates
declare `license = "Apache-2.0"` in the workspace `Cargo.toml` and inherit
it per crate. Upstream components (Linux kernel, musl, and other
third-party works in any image) remain under their own licenses;
the Apache-2.0 grant covers Oxidation code and this repository,
not those upstream works.
