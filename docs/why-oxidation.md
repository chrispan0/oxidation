# Why use Oxidation?

Short answer: not for speed. Debian is smaller, uses less RAM, and
finishes booting faster. That is measured, and the numbers are in
[benchmarks.md](benchmarks.md). If small and fast is what you need
most, use Debian. I mean that.

So why does Oxidation exist? Four reasons.

## 1. Updates you can undo

Oxidation updates as one whole image. The new version downloads next
to the running one. Nothing changes until you reboot. If the new
version breaks something, you boot the old one again.

There are limits, and they matter:

- Rollback is manual. If a new version fails to boot, nothing rolls
  back by itself yet.
- Rollback undoes the system, not your data. Changes in `/var` stay.
- An ISO install has to be pointed at the registry image once before
  background updates work.

## 2. A Rust layer I control

The tools I wrote for Oxidation are Rust, with a zero-`unsafe` rule:
`oxctl`, the update and backup tools, the installer logic, the
telemetry client, and a web UI that is not the default yet.

The rest is upstream and still C: the Linux kernel, glibc, systemd,
OpenSSH, DNF/RPM, and the AlmaLinux 10 base. This is not a Rust
kernel and not a rewrite of Linux. Anyone who tells you their distro
is "written in Rust" without that split is leaving something out.

Rust does not make the whole system fast or safe. It removes one
class of bugs, memory-safety bugs, from the code I control. A bad
config is still a bad config. A vulnerable upstream package is still
vulnerable.

## 3. Security checks in public

Scans run in public CI: CodeQL, cargo-audit, Trivy, Grype, and
OpenSSF Scorecard. Results, including the bad ones, are in the
GitHub Security tab. How it works and what is missing:
[security-scans.md](security-scans.md).

That is not an independent audit. Oxidation has not had one. The
image is not CVE-clean, and I will not call it that. Defaults start
safe (SELinux enforcing, key-only SSH, firewall open only for SSH
and Cockpit), but a starting point is not a hardening audit. If the
machine faces the internet, close Cockpit or put it behind a VPN.

## 4. Telemetry off unless you say yes

The installer asks. Default is no. If you opt in, it sends ten basic
fields with a rotating ID: no IP address, no hostname, no files.
Records are deleted after 90 days. Full policy:
[telemetry.md](telemetry.md).

## What it is for, and what it is not for

Oxidation is server-only. A VM, a cloud image, or a spare machine.
No desktop, and none planned. It is a beta, built by one person,
with a lot of AI help. Bare-metal testing is thin and Secure Boot
is proven in QEMU only. The hardware checklist and driver
audit are in [bare-metal.md](bare-metal.md).

Use it if you want atomic updates with rollback, an RHEL-compatible
base, and a small Rust tooling layer, and you can live with a bigger
footprint than Debian. Do not use it yet for a machine you cannot
reinstall, or for a business that needs support promises.

## The speed question, plainly

Faster was the goal. The December 24, 2026 numbers do not show it:
boot finishes in 33.7s against Debian's 9.8s, mostly because kdump
takes 23.9s at 4 GiB of RAM. SSH answers at about 15s. Idle RAM is
442 MiB against 272 MiB. The image is 1.22 GiB against 0.32 GiB.

Fixes are planned one at a time, and each one has to prove itself
with the A/B harness in
[`benchmarks/vm-compare/`](../benchmarks/vm-compare/README.md)
before I claim anything improved. Until a fix is measured that way,
"faster" is a goal, not a claim.
