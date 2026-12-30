# Oxidation Pure: kernel donor supply

Status: **pinned donor fetch landed; CI dry-run is the proof.**
Pure is a fully Rust userspace on a well-kept Linux kernel
([pure.md](pure.md)). The kernel is not rewritten, not built
from source here, and not claimed as Oxidation code. This page
is the supply contract for that kernel: where it comes from,
how CI gets exactly the same bytes every time, and what would
make the build fail instead of quietly shipping something else.

## Provenance (disclosed, not hidden)

- Donor: **AlmaLinux 10.3 (EL10)**, kernel
  `6.12.0-264.28.1.el10_3.x86_64`. This is the exact kernel in
  the locally boot-proven keyless qcow2/ISO bundle, where it was
  extracted from the donor appliance image. The RPM `vmlinuz`
  and the appliance-image `vmlinuz` are byte-identical
  (SHA256 `549e9e59…ec34`, full hash in the pin file).
- Packages: exactly two RPMs, `kernel-core` and
  `kernel-modules-core`. Those two contain everything Pure
  copies into the image: `vmlinuz`, the 33-module closure named
  in `scripts/pure-build-vm.sh`, and
  `modules.{alias,dep,builtin}`. Verified by package ownership
  against the donor image, not assumed.
- **No AlmaLinux userspace** is downloaded, extracted, or
  shipped. The fetch script keeps only `lib/modules/<kver>/`
  from the two kernel packages and discards the rest (docs,
  licenses) before the image builder runs. The image builder
  copies only `vmlinuz`, the named modules, and the three
  metadata files. There is no Alma `systemd`, `glibc`, `dnf`,
  or shell anywhere in a Pure image; userspace is static-musl
  Rust ([pure-libc.md](pure-libc.md)).
- Signing: the RPMs are signed by AlmaLinux OS 10
  `<packager@almalinux.org>`, fingerprint
  `EE6D B7B9 8F5B F5ED D9DA 0DE5 DEE5 C11C C2A1 E572`.
- Licence: the Linux kernel is GPL-2.0 (with the syscall
  exception). Shipping the donor kernel means shipping GPL
  code, unmodified, with its provenance stated here and in
  every artifact's `kernel-donor.txt`. Corresponding source is
  the AlmaLinux `kernel-6.12.0-264.28.1.el10_3` source RPM from
  the same BaseOS tree.

Visible donor strings, and what is done about them: the donor
kernel's compiled-in banner (`Linux version
6.12.0-264.28.1.el10_3.x86_64 (mockbuild@…almalinux.org) …`),
its signing-certificate inventory (`Loaded X.509 cert
'AlmaLinux kernel signing key: …'` and siblings), and the
`el10_3` release suffix are properties of the donor binary;
they cannot be renamed without building our own kernel (the
certificates are the trust anchors module-signature
verification checks against, so they must stay). Default boot
entries and the installed-disk bootloader therefore boot at
`loglevel=5` with no `earlyprintk`: warnings, errors and
panics still reach the console, while the notice/info banner
and certificate lines stay in the kernel ring buffer, where
root `dmesg` still shows them verbatim. The ISO rescue entry
keeps `loglevel=7` for diagnosis. `uname`, `oxctl`, the web UI
and PID 1's boot log report the exact kernel release
(`…el10_3.x86_64`) on purpose: it is the diagnostic truth and
the provenance this page discloses, and trimming it in some
tools while `uname(2)` and `/proc` still report it would be
cosmetic. An own kernel build before beta removes the suffix
at the source.

This is a bridge, not the end state: an own kernel
build/config/CVE cadence with module signing and Secure Boot
is still required before beta ([pure.md](pure.md)). What the
pin buys now is that the bridge is reproducible and auditable
instead of "whatever kernel was in a local container image".

## The pin

`kernel/pure-donor.env` is the single source of truth:

- exact distro, version, and kernel release;
- per-RPM SHA256 (`kernel-core` `5105c61e…5547`,
  `kernel-modules-core` `0c6eb1ef…794b`);
- extracted `vmlinuz` SHA256;
- GPG key URL, key SHA256, and key fingerprint;
- base URLs (AlmaLinux 10.3 BaseOS `Packages`, the `10` tree,
  and the 10.3 vault path it will move to).

AlmaLinux keeps superseded kernel RPMs in the BaseOS
`Packages` directory, so a pinned older kernel stays fetchable
after a newer errata kernel ships; when 10.4 releases, the
10.3 tree moves to the vault. Either way the hashes are the
contract: if every mirror 404s or any hash mismatches, the
fetch **fails closed**. It never falls back to "latest", and
a newer upstream kernel (a later `264.x` was already published
when this pin landed) changes nothing until a human bumps the
pin in a reviewed commit.

## Fetch and verification

```sh
scripts/pure-fetch-kernel-donor.sh --out output/kernel-donor
OX_PURE_KEYLESS=1 OX_PURE_REQUIRE_QCOW2=1 \
  OX_PURE_KERNEL_DIR=output/kernel-donor \
  OX_PURE_OUT=output/pure scripts/pure-build-vm.sh
OX_PURE_OUT=output/pure scripts/pure-build-iso.sh
```

`scripts/pure-fetch-kernel-donor.sh`:

1. Reuses `--cache` (default `~/.cache/oxidation-kernel-donor`;
   Actions cache in CI) only on an exact SHA256 match.
   Downloads go to a temp file, are hash-checked, then moved
   into the cache atomically. A tampered cache entry is
   deleted and re-fetched; a tampered mirror response is
   fatal.
2. Verifies the AlmaLinux key against its pinned SHA256 and
   fingerprint, imports it into an isolated RPM database, and
   requires `rpm --checksig` to pass **with that fingerprint**
   on both RPMs. SHA256 pins alone would trust the repo
   commit; the GPG check also proves AlmaLinux signed these
   packages.
3. Extracts the payloads, keeps only `lib/modules/<kver>/`,
   regenerates `modules.alias`/`modules.dep` with `depmod`
   (zero-byte ghost files in the RPM; a real install generates
   them the same way), and verifies `vmlinuz` against its pin.
4. Writes `donor-manifest.txt` provenance into the output.
   The artifacts workflow ships it as `kernel-donor.txt`,
   hashed into `manifest.json`/`SHA256SUMS` beside the
   qcow2/ISO it describes.

Mirror override (`OX_KERNEL_DONOR_BASE_URLS`) cannot weaken
verification: hashes and the GPG fingerprint are pinned in the
repo, so a hostile mirror can only make the fetch fail.

Requirements: `curl`, `sha256sum`, `gpg`, `rpm`, `rpm2cpio`,
`cpio`, `depmod` (Ubuntu: `apt-get install rpm cpio kmod
gnupg curl`). The image builder additionally needs a grub
mkstandalone (`grub2-mkstandalone` on Fedora,
`grub-mkstandalone` from `grub-efi-amd64-bin` on Ubuntu),
`mtools`, `dosfstools`, `qemu-utils`, and `xorriso` for the
ISO. `OX_PURE_REQUIRE_QCOW2=1` makes a missing tool fatal
instead of silently skipping the qcow2.

## What is and is not reproducible

- **Pinned:** kernel version, both RPMs (SHA256 + GPG),
  `vmlinuz`, the module closure, the Rust workspace
  (`Cargo.lock`, `--locked`), uutils 0.13.0. The initramfs
  pack is sorted, `cpio --reproducible`, single-threaded
  `zstd -19` with no stored filename/timestamp, so its bytes
  depend on rootfs content, not walk order or build time
  (measured 2026-12-25: 17.2 MB vs 26.6 MB gzip -9 on the
  alpha rootfs, ~4x faster host decompress; the donor kernel
  needs `CONFIG_RD_ZSTD`, proven by the boot proof).
- **Not yet bit-reproducible:** qcow2/ISO container bytes
  (FAT timestamps and grub standalone metadata vary), the
  runner toolchain patch level, and apt tool versions. Two CI
  runs of the same commit should produce functionally
  identical, hash-manifested artifacts, not identical qcow2
  hashes. Claiming more would be dishonest; closing the FAT/
  grub gap is future work, tracked in
  [reproducibility.md](reproducibility.md).
- **Keyless, always:** the qcow2/ISO built this way carry no
  SSH seed key, no console seed, and no host key
  (`OX_PURE_KEYLESS=1`, enforced in the builder and again by
  the manifest gate in `scripts/pure-artifacts.py`). First
  boot generates the host key on the var partition; the first
  credential arrives by installer, seed media, or the console
  wizard, or the system fails closed with no network services.

## Bumping the donor

1. Pick the new AlmaLinux kernel (errata-driven; check what
   CVEs it closes).
2. Download `kernel-core` + `kernel-modules-core` for that
   version, verify signatures, record SHA256s and the new
   `vmlinuz` hash.
3. Update every value in `kernel/pure-donor.env` in one
   commit; update the version strings in this page and
   [pure.md](pure.md) in the same commit.
4. Re-run the fetch script from an empty cache, rebuild
   qcow2/ISO keyless, and boot-proof them before dispatching
   the artifacts workflow. A donor bump that has not booted
   is not landed, whatever CI says about hashes.

## CI wiring

`.github/workflows/pure-alpha-artifacts.yml` builds rootfs +
qcow2 + ISO by default (`include_qcow2`/`include_iso` default
true), still `workflow_dispatch`-only and dry-run (unsigned,
no release) by default. The donor RPMs are cached with
`actions/cache` keyed on the pin file hash; the fetch script
re-verifies hashes and signatures on every run, cache hit or
not, so a poisoned cache fails the build instead of shipping.
Signing remains the separate, environment-gated,
`dry_run=false` path in
[pure-signed-artifacts.md](pure-signed-artifacts.md); nothing
in the donor supply needs a secret or a signing ceremony.
