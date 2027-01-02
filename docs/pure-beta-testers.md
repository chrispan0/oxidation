# Oxidation Pure: beta tester pack

Status: **2.4.0-alpha Bronze. Signed alpha bundles exist; none
is published yet.** Signed bundles are held unpublished
pending a publish decision; until one is published, the only
honest way to test is building from source, and the install
steps below describe the artifact flow that will apply.
Pure is not yet proven on a machine you care about: the
alpha live ISO installs to a real disk through the hub TUI
(destination/network/admin, typed disk-name erase
confirmation), proven in QEMU/OVMF, but bare-metal install
mileage is still owed. Test in a VM, with data you can lose.

## What you are testing

A fully Rust userspace on a Linux kernel, with named C
exceptions ([pure-review-pack.md](pure-review-pack.md)): PID 1
and service supervision, brush as `/bin/sh`, uutils coreutils
and tools, key-only SSH (russh, privilege-separated), a
default-deny guard, containers (youki + compose subset), and a
loopback web UI. Wired networking only in the claims; Wi-Fi
transport exists but has no live-AP proof yet.

## Install guide (signed alpha flow)

1. Download the artifact set for one version from the release:
   rootfs tarball, qcow2 and/or ISO, `manifest.json`,
   `SHA256SUMS`, SBOMs, and the `.sigstore.json` bundles.
2. Verify before booting anything
   ([pure-signed-artifacts.md](pure-signed-artifacts.md)):

   ```sh
   python3 scripts/pure-artifacts.py verify --dir .
   sha256sum -c SHA256SUMS
   python3 scripts/pure-artifacts.py verify --dir . --cosign
   ```

   If verification fails, stop and report it as a security
   issue ([../SECURITY.md](../SECURITY.md)), not a bug.
3. Prepare a seed. Public artifacts are keyless: no baked SSH
   key, no host key. First boot needs one of: an `OXSEED`
   labelled volume, a NoCloud `cidata` volume with
   `users[].ssh_authorized_keys`, or the console wizard
   (600 s per-answer idle timeout, fail-closed with no seed;
   paste an SSH key or set your own console password, echo
   off and typed twice: there is no generated or default
   password). Details:
   [pure-installer.md](pure-installer.md).
4. Boot the qcow2 or ISO in a VM (x86_64, UEFI for the ISO;
   512 MiB RAM and 2 vCPU is the proven floor, virtio-net
   recommended). The ISO offers Live/trial and Install to
   disk (hub TUI); the qcow2 is the preinstalled disk image. First boot generates the host key
   on the var partition and wipes the seed after use.
5. Log in over SSH as the seeded admin (uid 1000, key-only,
   port 22 on installed disks) or at the console with the
   password you set in the wizard or seeded as a hash. Root
   is locked. There is no sudo yet.
6. Record the version and `git_rev` from `manifest.json` with
   every report. "Latest" is not a version.

Building from source instead: `scripts/pure-build-vm.sh` builds
the bundle and `scripts/pure-boot-test.py` boots and proves it
in QEMU. Expect to install the pinned upstream tools (brush,
coreutils, tools, youki) via their packaging scripts; the
rootfs builder fails closed and names what is missing rather
than shipping a partial image.

## Known issues (alpha, 2026-12-25)

From [pure.md](pure.md) honest limits; this list is the tester
version, not a replacement:

- Signed alpha bundles exist but none is published yet; there
  is no public download to verify until a publish decision.
- A/B update and rollback are proven in QEMU and
  `oxidation-abupdate` ships in the image, but in-guest
  apply/mark-good/rollback are not yet available to the admin
  account. Do not expect in-guest updates; today those verbs
  run host-side or from installer/rescue media.
- SELinux tries enforcing with a permissive fallback; the
  zero-AVC enforcing soak is a beta gate. AVC denials in your
  logs are useful reports, not surprises.
- Wi-Fi: transport + simulated-air proof only. No live AP, no
  WPA3-SAE, no roaming, no EAP/802.1X. Claims are wired-only.
- Containers: sigstore verifier not landed (cosign CLI is
  dev-proof only), no LSM profile, default seccomp allows
  nested user namespaces and ~479 syscalls, rootless `su`-style
  group init fails, initramfs boots need youki `--no-pivot`
  (compose detects and notes it).
- SSH: host key is passed to the pre-auth worker in memory
  (russh has no remote-signer hook). Rate limit drops sustained
  unpaced automation past 60/min/source.
- No sudo, no NTP, no user management, no package manager for
  Pure, no disk encryption, no bonding/VLAN/IPv6 SLAAC, tar has
  no `-C`/`-J` and member selection on list/extract is silently
  ignored (extracting one named file extracts all), sed case
  conversion (`\U`/`\L`/`\u`/`\l`) is broken, awk
  `BEGINFILE`/`ENDFILE` are silently ignored, no egrep/fgrep/locate,
  cross-filesystem `mv` mtime caveat.
- Direct-kernel boots without a slot run from initramfs with
  ephemeral var (loudly logged). Bare-metal and Ventoy mileage
  are still owed (E490 attempts 2026-12-25, 2.3.0-alpha
  retest pending); VM proof is not hardware proof.
- Backup scope for the admin account is user files only:
  the user-files wipe/restore drill passed 2026-12-25, but
  identity-file (host key/web token) restore is unproven
  and whole-`/var` snapshots need a root shell
  ([pure-var-backup.md](pure-var-backup.md)).
- Benchmarks describe an earlier, smaller image; a re-benchmark
  of the current rootfs against Debian is owed. Do not quote
  the old numbers for the current build.
- ARM64: workspace cross-compiles, runs under qemu-user, and PID 1
  boots to ready under QEMU aarch64 with a dry-run tree
  ([pure-arm64.md](pure-arm64.md)); there is no ARM64 image,
  kernel donor pin, bootloader, installer, or login/SSH proof.

## Feedback template

File one issue per problem, using the "Pure beta feedback"
template. The fields that make a report actionable:

```text
Version + git_rev (from manifest.json):
Artifact (qcow2 / ISO / rootfs / built from source):
Host (hypervisor or hardware, RAM, vCPU, network type):
Seed method (OXSEED / cidata / wizard):
What you did, step by step:
What you expected:
What happened (exact error text):
Logs (console output from boot, /var/log excerpts, AVC denials):
Reproducible? (every boot / sometimes / once):
```

Security problems do not go in public issues; see
[../SECURITY.md](../SECURITY.md). Performance reports need the
method and raw numbers, including where Pure loses; a bare
"feels slow/fast" cannot be acted on.

## Support boundaries

- Best effort, single maintainer. Response targets are in
  [../SECURITY.md](../SECURITY.md); there is no support window,
  no SLA, and no security-update commitment for alpha builds.
- Supported test surface: x86_64 VM (QEMU/OVMF proven), wired
  virtio-net or e1000e, seeded first boot, SSH and console
  login, the shipped tool set, compose subset. Everything else
  is exploration; reports are welcome, fixes are not promised.
- Not supported: production use, exposed services beyond SSH,
  data that cannot be lost, bare-metal installs on machines you
  care about, upgrades between alpha builds (reinstall), and
  recovery of a var partition from a failed experiment.
- Breaking changes between alphas are expected and will be
  listed in release notes, not migrated.
