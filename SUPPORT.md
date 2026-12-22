# Support

Oxidation OS is staging / pre-alpha. There is no supported release yet,
no support contract, no service-level agreement, and no response-time
promise for general support. (Security reports have timing targets,
not guarantees, in [SECURITY.md](SECURITY.md).) This file says where questions and bug reports
go today, and what information makes them answerable. It does not invent
channels that do not exist.

## Where to ask

- **Bugs and questions: GitHub issues** on this repository
  (`chrispan0/oxidation`). That is the only support channel. There is no
  mailing list, forum, chat server, or support email address for
  Oxidation today; any new channel will be listed here.
- **Security reports: private reporting first, never details in a
  public issue.** Follow [SECURITY.md](SECURITY.md).
- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md). Comment on an
  issue before starting large work so two people do not build the same
  thing.

## Before filing

Check the current state first, because several expected features do not
exist yet and that is documented, not a bug:

- [README.md](README.md) — the current-state table (what is built, what
  is blocked).
- [docs/beta-readiness.md](docs/beta-readiness.md) — the production-phase
  checklist and the current blockers, in one place.
- [docs/beta-runbook.md](docs/beta-runbook.md) — how the open gates will
  be worked through, and what evidence each one needs.
- [docs/faq.md](docs/faq.md) — including what "Rust-first" does and does
  not mean.
- [docs/roadmap.md](docs/roadmap.md) — goals and gates; roadmap items are
  not shipped until the README table and a test say so.

Known non-features today, so nobody has to file them to learn them: no
published GHCR/Docker Hub release image, no signed release, no boot-tested
bootc-image-builder qcow2 or ISO (a local rootless proof ISO and qcow2
booted in QEMU on 2026-12-22; they are test artifacts and are not
published), no tested upgrade or rollback, no live GUI installer ISO, no
destructive `oxidation-installer`, and no telemetry endpoint. systemd is
PID 1; the Rust init is a prototype, not the shipped init. The kernel, glibc, systemd, and
OpenSSH are the upstream C components from the AlmaLinux 10 bootc base.

## What to include in a bug report

- The exact commit (`git rev-parse HEAD`) or image digest you built or
  ran. "Latest" is not a version.
- Architecture (x86_64 or ARM64) and where it ran: container, the
  plain-ext4 virt-manager VM, QEMU, or real hardware. These differ in
  important ways today (for example, the VM is not bootc/OSTree and runs
  SELinux permissive), so say which one.
- The command you ran and its full output, including the failure.
- What you expected, and which document led you to expect it, if any.
  Documentation that overclaims is a bug worth filing.

Do not paste credentials, private keys, tokens, or personal data into an
issue.

## What to expect

Best effort from a small, pre-alpha project. An issue may be answered
with a pointer to a blocker in
[docs/beta-readiness.md](docs/beta-readiness.md), deferred until a
production phase lands, or closed as an upstream issue (AlmaLinux/RHEL
kernel, systemd, OpenSSH, and other base packages) with a pointer to the
right tracker. None of that is a support commitment, and nothing here
should be read as production readiness.
