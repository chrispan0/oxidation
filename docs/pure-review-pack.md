# Oxidation Pure: independent review pack

Status: **alpha, not for production; signed bundles exist but
are held unpublished.** Nothing in this pack is an audit
result. It is the map a reviewer needs to check
the claims Pure actually makes, in one place, with the losses and
gaps stated next to the claims. Prepared 2026-12-25 against main
`3b2d7fe`. Where this page and a topic page disagree, the topic
page wins and this page is the bug.

Pure is a fully Rust userspace on a well-kept Linux kernel
([pure.md](pure.md)). It is not a Rust kernel. "Fully Rust
userspace" is only ever said in the exact sense of the C
exceptions table below: named exceptions ship, and they are
listed, sized, and gated rather than omitted from the claim.

## Claims under review, and how to falsify each

| Claim | Where it is recorded | How a reviewer falsifies it |
|---|---|---|
| Zero `unsafe` in Oxidation's own Rust (`crates/`, 18 crates) | Workspace lint `unsafe_code = "deny"` in `Cargo.toml`; [pure-unsafe-ledger.md](pure-unsafe-ledger.md) | `python3 scripts/pure-unsafe-ledger.py --check` (CI growth gate); grep for `allow(unsafe_code)` |
| One documented `unsafe` exception in `boot/oxidation-boot` | Ledger; [pure-boot-update.md](pure-boot-update.md) | Same gate: hard cap fails on a second block |
| Public artifacts are keyless (no baked SSH/host keys) | [pure-signed-artifacts.md](pure-signed-artifacts.md) | `python3 scripts/pure-artifacts.py verify --dir .` on a downloaded set; keyless gate fails closed on key material |
| Signed artifacts verify to this repo's workflow identity | [pure-signed-artifacts.md](pure-signed-artifacts.md) (cosign keyless, Rekor) | `cosign verify-blob` with the documented identity regexp; note: signed bundles exist but none is published yet, so this is verifiable on a held bundle, with no public download yet |
| Kernel is a pinned, hash- and GPG-verified donor | `kernel/pure-donor.env`; [pure-kernel-donor.md](pure-kernel-donor.md) | Re-run `scripts/pure-fetch-kernel-donor.sh`; a hash mismatch must fail closed |
| Guard is default-deny before networking | [pure-guard.md](pure-guard.md) | `scripts/pure-guard-netns-proof.sh`; packet tests in the proof |
| SSH is key-only, non-root, privilege-separated | [pure-network-ssh.md](pure-network-ssh.md) | `scripts/ssh-privsep-itest.sh`; known limit below |
| Benchmarks vs Debian, losses included | `benchmarks/pure-vs-debian/2026-12-24/REPORT.md`; summary in [pure.md](pure.md) | Re-run the recorded method; scope differs (Pure does far less) and the report says so. No general faster-than-Debian claim is made |

## Threat model (alpha scope)

Assets: the operator's SSH key and console password hash (seeded
at first boot, stored on the var partition, never in the image),
the SSH host key (generated on first boot on var), data on var,
and the integrity of the read-only root slot.

In scope adversaries and the current answer:

- **Network attacker, unauthenticated.** Guard default-deny
  (DHCP + SSH) is applied by PID 1 before networking. SSH is
  key-only, refuses root, runs as uid 1000 behind a
  monitor / pre-auth worker (uid 999) / session-helper split,
  with a rate limit (60/min/source, burst 60) that also drops
  sustained unpaced automation — a known usability cost, recorded
  in [pure.md](pure.md). Web UI is loopback-only,
  token-authenticated, HMAC session cookies, uid drop after bind.
  Agent is loopback-only. Nothing else listens by default.
- **Compromised pre-auth SSH worker.** Known limit, stated
  plainly: russh has no remote-signer hook, so the monitor passes
  the host key to the worker in memory over IPC. The worker
  cannot read the key file, but a compromised worker could see
  the key. Closing this needs an upstream hook or a different
  signer design; it is not closed today.
- **Malicious or compromised container image.** Pull verifies
  cosign signatures before unpack (policy layer); the shipped
  sigstore-crate verifier behind the trait is not landed, and
  there is no LSM profile for containers yet. Seccomp deny
  profile is mandatory for compose and proven in QEMU, but the
  default profile still allows nested user namespaces and ~479
  syscalls. Treat container isolation as alpha-grade.
- **Tampered update or artifact.** A/B update proof rejects
  tampered payload and tampered manifest and rolls back a bad
  slot (QEMU proof, [pure-boot-update.md](pure-boot-update.md)),
  and `oxidation-abupdate` ships in the image, but in-guest
  apply/mark-good/rollback are **not yet available to the
  admin account** (host-side or installer/rescue media today).
  Artifact signing is cosign keyless from CI and signed
  bundles exist, but they are held unpublished, so there is
  no public download to verify yet.
- **Local unprivileged user.** Admin is uid 1000, root is locked,
  console login is Argon2id with lockout and audit. There is no
  sudo in the image and no user management yet (static
  `/etc/passwd`), so multi-user hardening claims do not apply.
  SELinux tries enforcing with a documented permissive fallback;
  the zero-AVC enforcing soak is a beta gate, not a done item.
- **Physical / disk attacker.** No disk encryption. Anyone with
  the disk can read var, including the host key and password
  hash. Secure Boot chain (shim exception below) is QEMU-proven
  only, not bare-metal mileage.

Out of scope for alpha: production workloads, exposed services
beyond SSH, data that cannot be lost, side channels, and
upstream kernel/firmware vulnerabilities (handled by donor
updates, [cve-process.md](cve-process.md)).

## Unsafe ledger summary

Full inventory, method, and caveats: [pure-unsafe-ledger.md](pure-unsafe-ledger.md).
The short version a reviewer should hold us to:

- Oxidation's own code: **0 unsafe blocks** in `crates/`
  (92,733 lines at ledger measurement), enforced by lint, plus
  **1** documented block in `boot/oxidation-boot`. CI recounts
  both on every run against a checked-in baseline and fails on
  growth; hard caps cannot be raised by editing the baseline.
- Upstream dependency unsafe is **inventoried, not audited**.
  Nobody has read those blocks line by line. Tree totals are
  dominated by generated syscall bindings (`linux-raw-sys`,
  `rustix`, `nix`, `libc`) and double-count across components;
  do not sum them. The beta gate is a real review of the exposed
  ones (SSH, sudo when it lands, container runtime).
- Largest own-unsafe counts among shipped upstream components at
  their pins: coreutils 220 blocks, youki 141, sed 19, brush 14,
  grep 11, findutils 4, awk 2, tar 0, russh 0 (its crypto comes
  from ring, below). Donor-only sudo-rs (213 blocks, setuid,
  PAM) is not in the Pure image.

## C exceptions table

Every non-Rust thing in or under the shipped userspace, named.
If it is not in this table, it does not ship; finding one is a
bug report we want. Gate: `tests/pure-c-exceptions.sh`.

| Exception | Where it sits | Why it exists | Exit / limit |
|---|---|---|---|
| Linux kernel (EL10 donor 6.12) + modules | Under everything | Building a kernel is not realistic; donor is pinned, SHA256+GPG verified | Own kernel build/config track; update cadence owed |
| Firmware / microcode (optional Intel bundle, absent by default) | `/lib/firmware` when packaged | Hardware needs it; binary, not source | Optional package + licensing inventory owed |
| musl libc (~100k lines C/asm) | Statically linked into every binary | The libc boundary; static-pie everywhere, no glibc fallback | relibc triggers recorded in [pure-libc.md](pure-libc.md) |
| ring C/asm (187,516 lines in crate) | SSH + rustls crypto | Audited crypto primitives; aws-lc alternative is ~8.5x the C and excluded by feature pin | Revisit pure-Rust provider yearly |
| oniguruma C (103,206 lines in crate) | find/xargs, grep | Unconditional upstream dependency at pinned versions | Pure-Rust regex when upstream allows |
| zstd C (82,299 lines in crate) | tar | zstd-sys at pinned tar | Pure-Rust zstd when upstream allows |
| blake3 C/asm SIMD (33,757 lines in crate) | coreutils hashing | Arch-gated SIMD; whether the musl build compiles the C or Rust portable path needs a build-log check before beta | Flagged in ledger, not yet decided |
| libseccomp C (external static lib) + pathrs in-crate C | youki container runtime | Seccomp profile compilation | Named in packaging; pathrs sized in ledger |
| shim (Microsoft-signed, unmodified) | Secure Boot first stage | Firmware trust chain; approved exception 2026-12-24 | Narrow scope: [pure-shim-exception.md](pure-shim-exception.md); GRUB is not covered |
| mke2fs (e2fsprogs) | Installer / build host only, fixed argv | ext4 formatting; never in the installed rootfs | Gate fails if it appears outside named sites |
| GRUB (interim bootloader in ESP image) | Boot chain, x86_64 alpha | Interim until Rust UEFI loader + UKI path is the shipped default | Not covered by the shim exception; removal is a beta item |

Not shipped, often assumed: no systemd, no OpenSSH, no glibc, no
PAM (sudo/NTP are gaps, not C fallbacks), no wpa_supplicant/iwd
(Wi-Fi is the Rust `oxidation-wpa`; live-AP proof still owed, so
Pure claims wired-only).

## Reproducible build verification

Honest status: **the full artifact set is not bit-for-bit
reproducible today, and is not claimed to be.** What is pinned,
what was measured on 2026-12-25, and the exact steps to repeat
the measurement:

Pinned inputs: `Cargo.lock` (CI builds `--locked`), kernel donor
by SHA256+GPG (`kernel/pure-donor.env`), upstream tool pins
(brush, coreutils, tools, youki; see [pure.md](pure.md)
inventory), GitHub Actions by full commit SHA. Not pinned: the
Rust toolchain version in the alpha workflow, qcow2/ISO FAT
metadata, and build-host timestamps outside the initramfs pack.

Measured 2026-12-25 (BITSoc server, `rust:alpine` container,
main `3b2d7fe`; full numbers in [pure-arm64.md](pure-arm64.md)
and the track report):

- Initramfs packing (sorted file list, fixed mtimes,
  `cpio --reproducible`, `gzip -n`, as in
  `scripts/pure-build-vm.sh`) produced byte-identical archives
  across two packs of the same tree.
- The rootfs tarball in `scripts/pure-build-rootfs.sh` was
  **not** deterministic (gzip timestamp, filesystem order, file
  mtimes). Fixed in the same change as this page:
  `--sort=name`, `--mtime` from `SOURCE_DATE_EPOCH`, `gzip -n`.
  Two packs of the same tree with different mtimes then matched.
- Workspace binaries: two clean release builds of
  `oxidation-init` and `oxctl` for `x86_64-unknown-linux-musl`
  with `CARGO_INCREMENTAL=0`, `SOURCE_DATE_EPOCH` set, and
  `--remap-path-prefix` for source and cargo home. Result
  recorded in [pure-arm64.md](pure-arm64.md); treat a match as
  one data point on one host, not a guarantee.

Repeat it:

```sh
git checkout <release-commit>
export SOURCE_DATE_EPOCH=<commit-unix-time> CARGO_INCREMENTAL=0
export RUSTFLAGS="--remap-path-prefix=$PWD=/oxidation --remap-path-prefix=$HOME/.cargo=/cargo"
cargo build --workspace --locked --release --target x86_64-unknown-linux-musl
sha256sum target/x86_64-unknown-linux-musl/release/oxidation-init
# clean target dir, build again, compare; then compare against
# the manifest.json sha256 of the published artifact
python3 scripts/pure-artifacts.py verify --dir <download-dir>
sha256sum -c SHA256SUMS
```

Path to a reproducibility claim, in order, none of it done:
pinned toolchain in the alpha workflow, deterministic
qcow2/ISO metadata, a CI job that builds twice and compares,
then a second builder on different hardware matching the
published hashes. Until the last one passes, the accurate
statement is "inputs are pinned and the pack steps are
deterministic; end-to-end reproduction is unproven."
Legacy appliance reproducibility: [reproducibility.md](reproducibility.md).

## Security contact and process

Reporting, targets, and disclosure policy: [../SECURITY.md](../SECURITY.md).
Pure-specific notes:

- Preferred: GitHub private vulnerability reporting on
  chrispan0/oxidation. Fallback: the "Security contact request"
  issue form with no details in public.
- Include the artifact version or `git_rev` from `manifest.json`,
  the component (PID 1, SSH, guard, containers, installer,
  kernel donor, docs), and reproduction steps. A minimal proof
  of concept helps; a working exploit is not required.
- Alpha means best-effort, single-maintainer response targets
  (acknowledge 3 business days, triage 7 days), no supported
  release, no security-update window, and no bug bounty. Do not
  run Pure where a slow fix would hurt you.
- Upstream issues (kernel donor, russh, brush, uutils, youki,
  musl, ring) get routed upstream and recorded here; a donor
  kernel CVE means a donor bump and a rebuilt artifact, not a
  patch carried silently.
- Scan results (CodeQL, cargo-audit, Trivy, Grype, Scorecard)
  and what gates versus reports: [security-scans.md](security-scans.md).
