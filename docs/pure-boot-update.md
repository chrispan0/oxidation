# Oxidation Pure: bootloader, installer, A/B updates, containers, cloud-init

Canonical contract for boot/install/A/B update. The earlier
[pure-ab-upgrade-design.md](pure-ab-upgrade-design.md) is
design input and proof record; this page wins on conflict.
Release-artifact signing (cosign/SBOM/provenance) is
[pure-signed-artifacts.md](pure-signed-artifacts.md); the
ed25519 update-manifest and Secure Boot keys below are
separate, offline keys. Docs map: [README.md](README.md).

**Status: staged proof, feature-flagged off.** Nothing here is wired into
a shipped image yet. The new `oxidation-pure` crate and the standalone
`boot/oxidation-boot` UEFI crate build and pass their VM proof
(`scripts/pure-boot-update-proof.sh`, 16 assertions, QEMU/OVMF, rootless)
without changing the existing appliance build. Integration into the
2.0 Bronze trunk happens through the Track A integration queue in small
signed commits; this document is the contract those commits implement.

## Why this exists

Pure replaces the AlmaLinux/bootc/systemd appliance as the final
Oxidation: fully Rust userspace on a well-kept Linux kernel. That means
the pieces the appliance borrowed from C projects become core product
path, not experiments:

| Appliance (frozen donor) | Pure replacement | Where |
| --- | --- | --- |
| systemd-boot / GRUB | `oxidation-boot` Rust UEFI bootloader | `boot/oxidation-boot/` |
| Anaconda + kickstart | `oxidation-pure-install` TUI installer | `crates/oxidation-pure/` |
| bootc / OSTree atomic updates | A/B slots + ed25519-signed manifests | `oxidation-abupdate` |
| Python cloud-init | Rust cloud-init subset (NoCloud + OCI) | `oxidation-cloudinit` |
| podman/runc (C/Go) | youki (Rust OCI runtime) | external, pinned 0.9.0 |
| dracut initramfs | Rust init + pure-Rust newc cpio builder | `oxidation-pure-init`, `oxidation-pure-mkinitrd` |

The existing crates (`oxidation-installer`, `oxidation-update`,
`oxpkg`, `oxidation-firstboot`, `oxidation-backup`) are donor code:
their validation, safety and policy logic carries over; their
Anaconda/bootc/systemd assumptions do not.

## Disk layout and boot contract

```text
p1  ESP     FAT32   \EFI\BOOT\BOOTX64.EFI          (oxidation-boot)
                    \EFI\oxidation\slot.conf       (A/B state, 27 bytes)
                    \EFI\oxidation\slot-{a,b}\vmlinuz
                    \EFI\oxidation\slot-{a,b}\initrd.img
p2  root-a  ext4    slot A root filesystem (read-only at runtime)
p3  root-b  ext4    slot B root filesystem
p4  var     ext4    persistent var (label oxidation-var), survives updates and rollback
```

`slot.conf` is fixed width so it can be updated without changing file
length:

```text
active=a
pending=b
tries=2
```

Boot flow: firmware loads `oxidation-boot` from the ESP. It reads
`slot.conf`, decrements `tries` when booting a pending slot, persists
the state, then chainloads that slot's kernel by full device path
(ESP device path + file-path node) with load options
`console=ttyS0,115200 console=tty0 loglevel=5
initrd=\EFI\oxidation\slot-<x>\initrd.img oxidation.slot=<x>`
(`console=tty0` last, so `/dev/console` is the VGA console an
operator is looking at; PID 1 mirrors its log lines to the
other consoles, serial included).
Loading by device path matters twice: the Linux EFI stub resolves
`initrd=` relative to the volume in the loaded image's device path,
and firmware Secure Boot verification applies to the on-disk image.
If the pending slot's kernel cannot start, the bootloader falls back
to the active slot in the same boot. If `tries` reaches zero without
the running system marking the slot good, the next boot rolls back.

There is no boot menu, no shell, no config language. Rescue is a
signed rescue slot or reinstall media, not an editable command line.

The proof init (`oxidation-pure-init`) follows the same console
contract as the real PID 1: report lines go to `/dev/console` and
are mirrored to every other `console=` device. That is what puts
its `OXIDATION_PURE_BOOT_OK`, `OXIDATION_CLOUDINIT_OK`, and
`OXIDATION_PURE_BOOT_FAIL` markers in the serial log
`scripts/pure-boot-update-proof.sh` asserts on, even though
`console=tty0` last makes VGA the preferred console.

`slot.conf` parsing is exact: the 27-byte form above, `pending`
either `-` or the slot that is not `active`, `tries` a single
digit, LF line endings, final newline present. Duplicate, missing,
reordered, or unknown keys, CRLF endings, whitespace, and trailing
junk are malformed; both parser copies (the `oxidation-pure` crate
and the bootloader) implement the identical grammar. Every writer
in the tree emits the canonical form, so strictness only bites
hand-edited, torn, or corrupted state. A malformed or missing
`slot.conf` does not strand the machine: the bootloader logs it,
defaults to slot A with nothing pending, and if that slot cannot
start, falls back to the other slot in the same boot and rewrites
the state to name it active. `oxidation-abupdate` refuses a
malformed file with an error instead of guessing. Manual recovery
from another system is rewriting the exact bytes, for example
`printf 'active=a\npending=-\ntries=0\n'` onto the ESP, or using
rescue/reinstall media. Leg 6 of `scripts/pure-alpha-boot-proof.py`
proves this in QEMU: CRLF and `pending == active` spellings log the
malformed default, boot slot A to SSH, and, with slot A's kernel
replaced by junk, fall back to slot B in the same boot and persist
it active (root-b is still empty there, so stage 1 then refuses
switch_root and fails closed; a slot-B userspace boot is the A/B
update proof's rollback legs).

## Atomic update and rollback (no bootc, no systemd)

`oxidation-abupdate` ships in the Pure image at
`/bin/oxidation-abupdate` (0755): both `scripts/pure-build-vm.sh`
and `scripts/pure-build-rootfs.sh` install it and fail the build
if it is missing. In-guest apply/mark-good/rollback are not yet
available to the admin account, though: the admin cannot write
the disk and has no sudo/root shell, so today those verbs run
host-side against the disk image or from installer/rescue media.
An init-owned staging path is the planned design for in-guest
updates; until it lands, `oxctl update` / `oxctl rollback` say
exactly that instead of naming the tool as an admin next step.

An update bundle is a directory: `manifest.txt` (canonical line
format, ed25519 signature over every byte before the signature line)
plus payloads (`vmlinuz`, `initrd.img`, optionally `rootfs.img`), each
pinned by SHA-256 and size. `oxidation-abupdate apply`:

1. Verifies the signature against the installed release public key
   (`/etc/oxidation/update.pub`) and every payload hash/size **before
   touching the disk**. Tampered bundles are rejected untouched
   (proven).
2. Writes payloads into the **inactive** slot (ESP slot dir + root
   partition), fsyncs.
3. Flips `slot.conf` to `pending=<inactive> tries=3` last. This is
   the atomic commit point: crash before it, old slot boots; crash
   after it, bootloader try-count covers you.
4. Once the new slot is healthy, `mark-good` promotes pending to
   active. Today that runs host-side or from installer/rescue
   media (see above); the planned init-owned staging path would
   run it from the new system's own health checks. No mark-good
   within the try budget means automatic rollback (proven with a
   deliberately failing slot).

`oxidation-abupdate rollback --disk <disk>` is the manual path
(today host-side or from installer/rescue media, not yet
available to the admin account in-guest): with
a slot pending it drops the pending slot; with nothing pending (the
update was already promoted) it stages the previous slot as pending
with a fresh try budget, so the previous system boots next, is
promoted back by `mark-good` once healthy (host-side today,
per above), and falls back to the
current slot if it cannot confirm health. It refuses, leaving slot
state unchanged, when the previous slot holds no installed system
(no ESP kernel/initrd, or a root partition not labelled for that
slot) — on a fresh install there is nothing to roll back to.

Transport is untrusted by design (HTTPS/rustls fetch, OCI registry,
USB stick): the ed25519 manifest signature is the trust, exactly as
the OCI signature was for bootc, minus bootc. `oxpkg`'s staged-reboot
window policy and health gates carry over as the scheduling layer
above this mechanism.

## Installer

`oxidation-pure-install` is a TUI (interactive prompts with a typed
`INSTALL` confirmation) and fully scriptable for image builds. It:

- writes the GPT itself, pure Rust (`src/gpt.rs`: protective MBR,
  primary+backup headers/entries, CRC-32) — no `sgdisk`/`parted`;
- formats the ESP as FAT32 and populates it in pure Rust via the
  `fatfs` crate — no `mkfs.vfat`, no `mtools`;
- installs bootloader, slot A kernel/initramfs/rootfs, hostname, SSH
  key, update public key, initial `slot.conf`;
- formats ext4 root-a/root-b/var via `mke2fs -d` (**documented C
  exception**, below);
- injects the admin public key + hostname into var, creates no
  host key (first boot generates it; docs/pure-installer.md).

VM-first: the proven target is a disk image, built rootlessly. The
same layout code writes a real block device; that path additionally
needs the destructive-action/privilege story (device enumeration,
removable-media checks, typed confirmation naming the device) and is
an alpha gate, not a proof claim.

### ext4 formatting gap, evaluated

- **Keep `mke2fs -d` (current):** mature, rootless population from a
  directory, but a C tool in the installer and image builder.
- **Own ext4 formatter in Rust:** feasible subset (no journal replay
  complexity if we format fresh), but ext4 correctness bugs eat data;
  this is a beta-scale project with `e2fsck` as the test oracle.
- **Change root filesystem:** erofs/squashfs are read-only by design
  and fit A/B slots well, but their formatters are also C today and
  kernel config must guarantee them built-in.
- **fatfs-style crate:** no mature pure-Rust ext4 formatter exists to
  adopt today (read-only viewers only).

Decision (track B, 2026-12-24): `mke2fs -d` is a **documented C
exception**, not an unlabelled gap and not a reason to write a
rushed ext4 formatter for alpha. A formatter bug eats user data;
the alpha risk budget goes to boot/update/network correctness
first. Boundaries, all enforced or checked:

- **Where it runs:** installer and image builder on the build
  host only. The installed rootfs neither ships nor invokes
  e2fsprogs; runtime filesystem repair is a separate beta decision
  (initramfs fsck story), not smuggled in with this exception.
- **How it is invoked:** fixed argv from
  `oxidation-pure-install`, no shell, validated label, local
  directory input only. Nothing network- or operator-controlled
  reaches the command line.
- **Gate:** `tests/pure-c-exceptions.sh` fails if `mke2fs` (or
  `nft`, or a glibc fallback) appears anywhere on the Pure path
  outside the named exception sites.
- **Revisit triggers (any one reopens this):** a maintained
  pure-Rust ext4 formatter with e2fsck-oracle test coverage; the
  erofs/squashfs root decision landing for A/B slots; beta
  bare-metal install, where the installer runs on the target and
  the exception would ship in the install environment; or an
  e2fsprogs CVE/reproducibility problem in the build path.
- **Until then:** every surface that mentions ext4 formatting
  names the exception (installer output, this page,
  docs/pure-installer.md, docs/pure.md inventory). Pure is
  "fully Rust userspace" with named exceptions — shim and mke2fs
  today — never an unqualified claim.

## Cloud-init subset

`oxidation-cloudinit` implements the declarative subset a server image
needs, with cloud-init's own inputs so seed media and cloud metadata
keep working:

- **NoCloud seed** directory/`cidata` volume: `meta-data`
  (`instance-id`, `local-hostname`), `user-data` `#cloud-config`
  subset (`hostname`, `ssh_authorized_keys`, `users[].name` +
  per-user keys). Per-instance idempotence via instance-id marker,
  same semantics as cloud-init.
- **Oracle Cloud (OCI)** instance metadata JSON
  (`hostname`, `metadata.ssh_authorized_keys`), parsed from a file or
  fetched from `http://169.254.169.254/opc/v2/instance/` with the
  required `Authorization: Bearer Oracle` header via a hand-rolled
  HTTP/1.0 client (link-local, no TLS by OCI design). Other clouds
  follow the same pattern; HTTPS metadata endpoints wait on the
  rustls client already planned for updates.
- Applied output: `/etc/hostname`, per-user
  `~/.ssh/authorized_keys` (`0700`/`0600`, validated key syntax,
  deduplicated).

Deliberately rejected, loudly: shell user-data, `runcmd`, `packages`,
`write_files`. Pure first boot is declarative; imperative provisioning
belongs in the image/update pipeline. Proven: seed applied inside the
VM during first boot, OCI-shaped metadata applied on host. Live OCI
fetch is unproven until a Pure qcow2 boots on Oracle (the 1.1 Oracle
instance is still sudo-bricked; fresh import needed).

## Containers: youki (alpha scope; proof record below)

Decision (Chris, 2026-12-24, later the same day): containers are
**in alpha scope** — youki + `oxidation-contain` (OCI pull, cosign
verify-before-unpack, `oxctl compose` subset), superseding the
earlier proof-only call recorded in this section's first version.
Current status and gaps live in docs/pure-containers.md and
docs/pure.md; containers are not yet in the shipped rootfs. The
proof below stands as the original runtime evidence.

youki 0.9.0 (Rust OCI runtime) runs a Pure-like rootfs rootlessly:
static musl Rust payload as PID 1 in pid/network/mount/uts/ipc/user
namespaces, read-only root, no capabilities, `noNewPrivileges`
(proven: `OXIDATION_YOUKI_OK uid=0 pid=1`). Notes:

- Host proof build used `--no-default-features --features v2,systemd`
  because the Fedora proof host uses systemd cgroups. Pure has no
  systemd: any future shipped build is cgroupfs (`v2` only). Do not
  ship the systemd feature in Pure.
- Seccomp feature was off in that first proof build (no libseccomp
  headers on the proof host). Seccomp enforcement has since been
  proven in QEMU (rootful deny, `Seccomp: 2`, unshare blocked,
  with an unconfined control pair); the default profile still
  allows nested user namespaces and ~479 syscalls.
- Proof-script discovery (2026-12-26): `pure-boot-update-proof.sh`
  no longer relies on PATH alone. Discovery
  (`scripts/pure-youki-discovery.sh`, tests in
  `scripts/pure-youki-discovery-test.sh`) resolves youki from
  `$OX_YOUKI` / `$OX_PURE_YOUKI_BIN` (set-but-not-executable is a
  FAIL, not a skip), then `output/youki-host/bin/youki`, PATH,
  `~/.cargo/bin/youki`, then the known shipped-build locations
  `output/youki/bin/youki`, `youki-build/bin/youki`, and
  `../youki-build/bin/youki` (bundle-cache layout), printing the
  resolved path and `youki --version` before any boot.
  `build-youki.sh` stamps `youki-features.txt` beside `bin/youki`
  (`--version` does not report features); on a systemd host,
  known/stamped no-systemd candidates are rejected in
  auto-discovery (loud SKIP below) and an explicit override of one
  fails early with the host-proof build command, instead of the leg
  failing late with the systemd-feature error. The shipped build
  itself stays `v2,seccomp`: Pure PID 1 is Rust, delegates
  `/oxidation.slice/user-<uid>.slice`, and `oxctl compose` sets an
  explicit cgroupfs `linux.cgroupsPath` there; the systemd feature
  would pull libbpf-sys (C) and a systemd cgroup manager that does
  not exist in Pure. Measured the same day on
  BITSoc (systemd host): the shipped no-systemd build
  (`v2,seccomp`, static musl) cannot run this leg rootless --
  omitted `cgroupsPath` fails with "systemd cgroup feature is
  required", and an explicit delegated
  `/user.slice/user-1000.slice/user@1000.service/...` path fails
  writing `cgroup.procs` (EPERM from the intermediate process).
  The host-proof build that runs there adds the systemd feature
  and is never shipped (Pure has no systemd):

  ```sh
  YOUKI_MUSL=1 YOUKI_SYSTEMD=1 packaging/youki/build-youki.sh output/youki-host
  scripts/pure-boot-update-proof.sh   # auto-discovers output/youki-host/bin/youki
  ```

  That build needs libelf/zlib dev files (the systemd feature
  pulls libbpf-sys); the 2026-12-26 proof built it in the
  `rust:alpine` container with `elfutils-dev zlib-dev zlib-static
  argp-standalone` added.

  With no youki found anywhere the leg still SKIPs, but loudly:
  every searched path and the exact build command above are
  printed, so a SKIP can no longer pass unnoticed as "not
  installed".
- If a future decision ships youki, it is an external pinned
  dependency, vendored/pinned like the kernel, with its own update
  cadence in the release process.

## Secure Boot and artifact signing

Two separate signing purposes, two separate keys, same custody rules
(`docs/key-custody-runbook.md`):

1. **UEFI Secure Boot** (bootloader + kernel): the production public
   certificate already exists (`brand/secure-boot/oxidation-sb.crt`,
   private key offline, nothing signed yet). Pure signs
   `BOOTX64.EFI` and the kernel with it; enrollment via MOK (shim
   first — **shim is an approved C exception**, Chris 2026-12-24,
   named wherever Pure's Rust claim is made) or firmware `db` for
   controlled fleets, per
   `docs/secure-boot.md`. Signing happens in the offline ceremony,
   never in CI with a plaintext key. Proven so far: unsigned
   bootloader is rejected under Secure Boot OVMF (no boot marker).
   Not yet proven: a signed Pure bootloader booting under Secure
   Boot — that needs a disposable-key test (scriptable with
   `sbsign`/`pesign`, absent on the proof host) and then the real
   ceremony with Chris present. No private key material was touched
   for this proof.
2. **Update manifests** (ed25519): release public key baked into the
   installed system; private key offline. `oxidation-abupdate keygen`
   exists for tests/forks only.

Known integrity gap: under Secure Boot the kernel is verified but the
separate `initrd.img` loaded via `initrd=` is not. Alpha must close
this, either by moving to a signed UKI (stub+kernel+initramfs+cmdline
as one PE image, which also removes the editable-cmdline surface) or
by having `oxidation-boot` verify an ed25519 slot manifest over
kernel+initramfs before chainloading. UKI is the cleaner end state;
manifest verification is the smaller step and reuses the update trust
root. Decide at alpha planning; do not claim Secure Boot integrity
for the initramfs until one of them lands.

## Unsafe audit

Workspace rule: zero `unsafe` in Oxidation code. This track has
exactly one exception, explicitly confined:

- `boot/oxidation-boot/src/main.rs`: one `unsafe` call,
  `LoadedImage::set_load_options`, which the `uefi` crate exposes
  only as `unsafe fn`. The options buffer is intentionally leaked
  before `start_image`, so the pointer outlives the kernel image;
  the size is the exact byte length. The crate is `#![deny(unsafe_code)]`
  with a single `#[allow(unsafe_code)]` at that call site and a
  SAFETY comment. The `#[entry]` macro, global allocator and panic
  handler come from the `uefi` crate; their internal unsafe is
  upstream audit surface, pinned at uefi 0.35.
- `crates/oxidation-pure`: zero unsafe (workspace lint denies it);
  syscalls go through safe `rustix` wrappers.

## Migrating 1.1 appliance users to Pure

There is **no in-place bootc-to-Pure conversion**, and pretending
otherwise would strand people. The appliance and Pure have different
boot chains, partition layouts and update systems. Migration is a
reinstall with data carry-over:

1. **Export from 1.1:** from a root shell there (whole-`/var` is
   root-only; the admin-account default is user files only),
   `oxidation-backup` snapshot of `/var` and
   service data, plus `/etc` config inventory (hostname, SSH keys,
   users, firewall, update policy). The backup crate is donor code
   for exactly this.
2. **Install Pure** from ISO/qcow2 onto the target (same disk after
   export, or new disk/VM side by side — side by side is the
   recommended path while Pure is alpha/beta).
3. **Import:** first boot applies hostname/SSH keys via the
   cloud-init subset seed generated from the export; service data
   restores onto the Pure `data` partition; config is re-applied
   declaratively, not copied wholesale from a systemd `/etc`.
4. **Verify, then retire:** health checks + `mark-good` semantics on
   the Pure side; keep the 1.1 disk/VM untouched until Pure has
   survived one signed A/B update cycle. Rollback from Pure to 1.1
   is "boot the old disk", which is why side-by-side is recommended.
5. **Support window:** 1.1 Azure stays frozen (security fixes only,
   no new appliance releases) until Pure beta; the migration guide
   ships with the first Pure beta image, not before there is
   something to migrate to.

## Release process: Pure ISO and qcow2

- **Pure ISO**: live/trial and install media. It carries
  `oxidation-boot`, the `oxidation-pure-install` hub TUI
  (destination/network/admin spokes, typed disk-name erase
  confirmation), the kernel, and a static `mke2fs` (C
  exception, live media only, stripped from the installed
  root); the installed rootfs is staged from the running
  live root. QEMU/OVMF-proven; bare-metal mileage owed.
  Built by the same Rust tooling that builds disk images; no
  Anaconda, no lorax. ISO9660/El Torito wrapping is the one place a
  C tool (`xorriso`) remains in the release pipeline until a Rust
  ISO writer is adopted — pipeline tool, not shipped code.
- **Pure qcow2** (cloud/VM): preinstalled A/B disk image from
  `oxidation-pure-install`, converted raw→qcow2 (`qemu-img`, pipeline
  C tool), cloud-init subset enabled for NoCloud/OCI first boot.
- **Signing:** bootloader+kernel signed in the offline Secure Boot
  ceremony; update bundles signed with the offline ed25519 release
  key; ISO/qcow2 artifacts get cosign keyless signatures, SBOM and
  provenance in CI as today. Public artifacts remain keyless: no
  personal keys in images, ever.
- **Gates:** proof script green in QEMU/OVMF (install, boot, update,
  rollback, tamper rejection, seed injection), Secure Boot signed
  boot test, one full A/B update cycle on the previous beta, and
  bare-metal/Ventoy mileage before calling any image final.

## Timeline: alpha / beta / final

Estimates from 2026-12-24, assuming the other Pure tracks (rootfs,
init/services, SSH/network) land on similar cadence; this track's
proofs are done, integration is the long pole.

| Milestone | Target | Contents | Blockers |
| --- | --- | --- | --- |
| **Alpha** (VM-only) | late Jan 2027 | Bootloader+installer+A/B+cloud-init integrated with Pure rootfs/init in trunk; signed-manifest or UKI initrd integrity; hub installer installs to real disks from the live ISO (QEMU-proven); containers in alpha scope and shipped in the rootfs, in-guest compose up proven 2026-12-25 | Signed/published artifacts; bare-metal/Ventoy retest; Chris's class schedule from Jan 11 |
| **Beta (Bronze)** | Mar 2027 | Secure Boot signed images (ceremony with Chris), Pure ISO + qcow2 published, 1.1 migration guide + export/import tooling, OCI live boot test, bare-metal/Ventoy tests, ext4-gap decision implemented or formally accepted | Signing ceremony scheduling; Oracle instance for live metadata test; physical hardware mileage; migration tooling |
| **Final 2.0** | May 2027 | Beta soak with real A/B update cycles, rollback drills, docs/support window for 1.1, reproducible release pipeline | Beta feedback volume; graduation/May schedule; no new blockers may be introduced after beta |

Anything that slips alpha (rootfs/init integration, initrd integrity)
slips beta day-for-day; final is gated on beta soak time, not on
features, so compressing beta to hit May is the failure mode to avoid.

## Proof record (2026-12-24)

`scripts/pure-boot-update-proof.sh` on the Fedora laptop (KVM, OVMF),
14/14 assertions passed. Re-run 2026-12-25 on BITSoc (KVM, OVMF,
static-musl host tools) with the tampered-manifest leg added
(16 assertions): 15 PASS, youki SKIP (not installed on BITSoc):

- install slot A (GPT+ESP pure Rust, ext4 via `mke2fs`), boot A,
  NoCloud seed key injection inside the VM;
- signed bundle update to slot B (kernel+initramfs+rootfs), boot B,
  `mark-good` promotion;
- tampered bundle (payload size/hash) and tampered manifest
  (ed25519 signature over `manifest.txt`) rejected before
  touching slots, slot state unchanged after each;
- bad update with `tries=1` attempted, failed, rolled back to B via
  bootloader try-count, pending cleared;
- cloud-init subset on host: NoCloud seed and Oracle-shaped metadata,
  hostname + SSH key injection;
- youki 0.9.0 rootless run of the Pure payload;
- unsigned bootloader rejected under Secure Boot OVMF.

Re-run 2026-12-26 on BITSoc with youki discovery (above) and the
host-proof youki build auto-discovered at
`output/youki-host/bin/youki` (0.9.0, static musl, features
`v2,seccomp,systemd`): **16 PASS, 0 FAIL, 0 SKIP** -- the youki
leg ran the Pure payload rootlessly
(`OXIDATION_YOUKI_OK uid=0 pid=1`) instead of skipping. With the
host build removed the same script reports 15 PASS and one loud
SKIP naming every searched path and the build command.

Unit tests: 14 in `oxidation-pure` (slot lifecycle, GPT/CRC, manifest
sign/verify/tamper, ESP format/write/read in image region, cloud-init
seed/OCI/rejection, cpio). Bootloader builds for
`x86_64-unknown-uefi` (53 KB EFI binary).

## Open gaps, honestly

- ext4 formatting is `mke2fs -d` under the documented C exception
  above (installer/build-host only).
- Initramfs integrity under Secure Boot (UKI vs manifest verify).
- `slot.conf` update via fatfs delete/recreate has a power-loss
  window; fixed-width in-place overwrite is the beta fix.
- Installer real-device path, device enumeration, destructive-action
  UX: alpha.
- Live OCI metadata fetch, cidata volume discovery on real cloud
  images: beta (needs Oracle boot).
- youki seccomp feature in the shipped rootfs build: alpha.
- aarch64 bootloader/installer: not started; x86_64 first.
- Fallback if `oxidation-boot` cannot ship on some firmware:
  systemd-boot (C) loading the same slot layout is the documented
  escape hatch, at the cost of the try-count logic moving into
  boot-entry naming. Not planned, not built.
