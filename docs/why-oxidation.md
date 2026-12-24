# Why use Oxidation?

Short answer: not for speed, and not for size. Debian 13 is smaller,
uses less RAM, and finishes booting faster. That is measured, with
methodology and raw results in [benchmarks.md](benchmarks.md). If
small and fast is the priority, use Debian.

Oxidation is a server-only beta: an AlmaLinux 10 (RHEL-compatible)
bootc image with atomic updates, a Rust tooling layer written for
this project, a few upstream Rust components as defaults, and
security scanning in public. This page states what is original,
what is upstream, what is measured, and what is not claimed.

## What is original, what is upstream

There is no Rust kernel here, and this is not a rewrite of Linux.
The split is:

| Layer | What runs | Origin |
|---|---|---|
| Kernel, glibc, systemd (PID 1), OpenSSH (port 22), DNF/RPM, firewalld, cloud-init | Upstream C (cloud-init and DNF are Python) | AlmaLinux 10 base |
| `oxctl`, `oxpkg`, oxidation-agent, oxidation-web, oxidation-backup, oxidation-firstboot, oxidation-installer, oxidation-telemetry, oxidation-update, oxidation-fw, oxidation-log, oxidation-ssh (oxidation-init is a prototype in `/usr/libexec`; systemd remains PID 1) | Rust, written for Oxidation, workspace `unsafe_code = "deny"` with no exceptions | This repo, `crates/` |
| sudo, most coreutils, time sync | sudo-rs, uutils, ntpd-rs as defaults, C/GNU fallbacks kept | Upstream Rust, packaged in EPEL |
| SSH on port 2222 | russh-based beta daemon, disabled until explicitly enabled; OpenSSH stays the default on 22 | Upstream russh + original daemon code |

Rust removes one class of bugs, memory-safety bugs, from the code
this project controls. It does not make the whole system fast or
safe. A bad config is still a bad config, and a vulnerable upstream
package is still vulnerable. Details and fallbacks:
[rust-swaps.md](rust-swaps.md), [rust-tools.md](rust-tools.md).

## Measured numbers, including the losses

Same-VM comparison, 2026-12-24, 2 vCPU / 4 GiB, medians of 5 boots
([benchmarks.md](benchmarks.md)):

| Measurement | Oxidation 1.1 | Debian 13 |
|---|---|---|
| Image file size | 1.22 GiB | 0.32 GiB |
| Boot to SSH works | 15.0 s | 13.6 s |
| Boot finished (`systemd-analyze`) | 33.7 s | 9.8 s |
| Idle RAM used | 442 MiB | 272 MiB |
| Disk used, fresh | 2.9 G | 0.6 G |
| SSH `true` latency, median of 20 | 0.136 s | 0.154 s |

The 33.7 s boot finish was mostly `kdump.service` (23.9 s at
4 GiB). A later change on the integration branch (kdump and
cockpit-issue off the boot path, crashkernel only at 8 GiB and up)
measured boot-finished at 14.929 s and 236 MiB more available RAM
in the same harness shape, with SSH time unchanged within noise
([perf-slim.md](perf-slim.md)). That is closer to Debian, not
ahead of it: Debian still finishes in 9.8 s and idles at 272 MiB.
Until that change ships in a release image and is re-measured
there, 33.7 s is the released number and 14.929 s is a branch
number. Both are stated so neither can be quoted alone.

Smaller measured results, each with its method in the linked doc:

- oxidation-agent `/healthz`: 132.2 ms to 0.45 ms median after
  TTL-caching its subprocess probes ([perf-slim.md](perf-slim.md)).
- ripgrep and fd beat grep and find on the in-image corpus
  (17 ms vs 44 ms; 25 ms vs 120 ms). uutils coreutils is at parity
  to slightly slower than GNU; the case for it is memory safety,
  not speed ([benchmarks.md](benchmarks.md)).
- oxidation-web active RSS 2.7 MiB in-image, zero idle
  (socket-activated, exits after 600 s). Cockpit is installed but
  disabled by default ([rust-swaps.md](rust-swaps.md)).
- SSH latency is the one comparison row Oxidation leads, by
  18 ms on one host. That is too small to build a claim on.

No claim is made from a number that is not shown. Fixes are
measured one change at a time with the A/B harness in
`benchmarks/vm-compare/` before anything is called an improvement.

## Updates you can undo, with the limits stated

The system updates as one whole bootc image. The new version
downloads next to the running one, nothing changes until reboot,
and the previous deployment stays bootable. Background staging is
on by default; reboot is always the operator's choice, and
windowed auto-reboot is opt-in only ([update.md](update.md)).

Limits that matter:

- Rollback is manual. There is no post-boot watchdog: a deployment
  that stages cleanly but fails to boot is not rolled back by
  itself.
- Rollback undoes the system, not data. Changes in `/var` stay.
- An ISO install must be pointed at the registry image once
  (`bootc switch`) before background updates follow a tag.
- Host update signature policy is not enforced yet, so staged
  updates trust the registry reference the host follows.
- The signed release upgrade and rollback path is unproven; an
  unsigned local KVM lab passed on older commits.

## Security checks in public, and what they found

Scans run in public CI: CodeQL, cargo-audit, Trivy, Grype, and
OpenSSF Scorecard. First results, 2026-12-24
([security-scans.md](security-scans.md)):

- cargo-audit: clean against `Cargo.lock`.
- CodeQL: 32 alerts, triaged; 31 dismissed as false positives with
  reasons recorded, 1 fixed.
- Trivy on the image: 41 matches (20 high, 18 medium, 3 low, no
  critical), almost all Go modules inside upstream EL10 binaries.
- Grype: 202 matches after ignoring kernel version-matching that
  disregards AlmaLinux backports, mostly upstream Go and Python.
- OpenSSF Scorecard: 6.1/10, with zeros for branch protection,
  code review, fuzzing, and signed release assets.

The image is not CVE-clean and is not called that. Image CVE scans
are report-first, not a hard gate, until two consecutive weekly
scans triage clean. There has been no independent security audit,
and scanners are not an audit. Defaults start safe (SELinux
enforcing, key-only SSH, firewall SSH-only with the web UI on
loopback), but a starting point is not a hardening audit.

Images are cosign-signed keyless (GitHub OIDC) with an SPDX SBOM
attestation and build provenance ([supply-chain.md](supply-chain.md)).
Public install media carries no embedded user, password, or SSH
key; proof ISOs that embed a key are test artifacts and are never
published.

## Maintenance signals, plainly

- One maintainer. Commits are signed; pushes to `main` are direct,
  with no branch protection and no second reviewer. Scorecard
  scores both of those zero, correctly.
- 13 GitHub workflows cover CI, image and ISO builds, security
  scans, Scorecard, and Secure Boot QEMU tests. The tree carries
  39 shell test scripts under `tests/` and about 800 Rust unit
  tests under `crates/` (counted 2026-12-24; the count moves).
- A lot of the code was written with AI assistance, reviewed and
  tested through the same CI as everything else. That provenance
  is stated rather than hidden; judge the code, tests, and scan
  results, which are all public.
- The repo is under 90 days old. There is no support promise, no
  long track record, and no second maintainer if the first one
  stops.

## Telemetry off unless the operator says yes

The installer asks, default no. Opting in sends ten allowlisted
fields with a rotating ID: no IP address, no hostname, no files.
Records are deleted after 90 days. No config file means disabled,
and the weekly timer then sends nothing and creates no state
([telemetry.md](telemetry.md)).

## What it is for, and what it is not for

For: a VM, a cloud image, or a spare machine where atomic updates
with manual rollback, an RHEL-compatible base, SELinux enforcing,
and a small Rust tooling layer are worth a bigger footprint than
Debian.

Not for, yet:

- A machine that cannot be reinstalled, or a business that needs
  support promises.
- Bare metal that needs Wi-Fi: firmware ships, but
  `wpa_supplicant` and `NetworkManager-wifi` do not, so Wi-Fi
  cannot associate. Wired Ethernet is the install path
  ([bare-metal.md](bare-metal.md)).
- Secure Boot on physical hardware: proven in QEMU only,
  MokManager enrollment untested.
- A desktop. Server-only, none planned.

Install and first-boot behaviour is proven by scripted QEMU runs
against scratch disks, including a NoCloud seed on the installed
disk's first boot: [install-proof.md](install-proof.md).
