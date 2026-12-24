# Support

Oxidation OS is a beta (1.1 Azure). There is no supported stable release yet,
no support contract, no service-level agreement, and no response-time
promise for general support. (Security reports have timing targets,
not guarantees, in [SECURITY.md](SECURITY.md).) This file says where questions and bug reports
go today, and what information makes them answerable. It does not invent
channels that do not exist.

## Where to ask

- **Bugs and questions:
  [GitHub issues](https://github.com/chrispan0/oxidation/issues/new/choose).**
  Blank issues are off, so ask a question with the bug report form and
  start the title with `question:`. That is the only support channel. There is no
  mailing list, forum, chat server, or support email address for
  Oxidation today; any new channel will be listed here.
- **Security reports: private reporting first, never details in a
  public issue.** Follow [SECURITY.md](SECURITY.md).
- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md). Comment on an
  issue before starting large work so two people do not build the same
  thing.

## Find your problem first

| Problem | Start here |
|---|---|
| Build, qcow2, SSH, SELinux, SBOM, or update error | [Troubleshooting table](docs/beta-runbook.md#9-troubleshooting) |
| Installed host does not boot | [Recovery: the host does not boot](docs/operator-guide.md#the-host-does-not-boot) |
| Locked out of SSH | [Recovery: SSH access is lost](docs/operator-guide.md#ssh-access-is-lost) |
| `sudo` or Cockpit refuses the login | [Root access](docs/operator-guide.md#root-access-on-an-installed-host) |
| `oxpkg` exits 3 or refuses to continue | [Update and rollback](docs/beta-runbook.md#8-update-and-rollback-what-exists-and-what-is-proven); collect the output before retrying |
| Is this image really from this project? | [Verifying a published image](docs/supply-chain.md#verifying-a-published-image) |

## Before filing

Check the current state first, because several expected features do not
exist yet and that is documented, not a bug:

- [README.md](README.md): the current-state table (what is built, what
  is blocked).
- [docs/beta-readiness.md](docs/beta-readiness.md): the production-phase
  checklist and the current blockers, in one place.
- [docs/beta-runbook.md](docs/beta-runbook.md): how the open gates will
  be worked through, and what evidence each one needs.
- [docs/faq.md](docs/faq.md): including what "Rust-first" does and does
  not mean.
- [docs/roadmap.md](docs/roadmap.md): goals and gates; roadmap items are
  not shipped until the README table and a test say so.

Known limits today, so nobody has to file them to learn them: the beta
is not for production, x86_64 only in the release (ARM64 builds in CI
with no release image), Secure Boot proven in QEMU only (physical
hardware and MokManager enrollment untested), signed-release upgrade
and rollback unproven end to end (an unsigned local KVM lab passed on
older commits; see
[release gates](docs/release-gates.md#local-upgrade-and-rollback-proof)),
no destructive `oxidation-installer` (real installs go through the
Anaconda installer ISO or the keyless qcow2), and telemetry off unless
you opted in at install. systemd is PID 1; the Rust init is a
prototype, not the shipped init. The kernel, glibc, systemd, and
OpenSSH are the upstream C components from the AlmaLinux 10 bootc base.

## What to include in a bug report

- The exact commit (`git rev-parse HEAD`) or image digest you built or
  ran. "Latest" is not a version.
- Architecture (x86_64 or ARM64) and where it ran: container, the
  plain-ext4 virt-manager VM, QEMU, or real hardware. These differ in
  important ways today (for example, the VM is not bootc/OSTree and runs
  SELinux permissive), so say which one.
- The command you ran, its full output, and its exit code.
- From an installed host, if you can log in: `oxctl doctor --json`,
  `rpm-ostree status`, and `systemctl --failed --no-pager`. If it does not
  boot, the serial console log.
- What you expected, and which document led you to expect it, if any.
  Documentation that overclaims is a bug worth filing.

Do not paste credentials, private keys, tokens, password hashes, or
personal data into an issue. Kickstart and answer files can contain them,
and logs can contain public hostnames and IP addresses.

## What to expect

Best effort from a small, single-maintainer beta project. An issue may be answered
with a pointer to a blocker in
[docs/beta-readiness.md](docs/beta-readiness.md), deferred until a
production phase lands, or closed as an upstream issue (AlmaLinux/RHEL
kernel, systemd, OpenSSH, and other base packages) with a pointer to the
right tracker. None of that is a support commitment, and nothing here
should be read as production readiness.
