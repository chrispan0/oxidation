# Roadmap

Direction decided by Chris on 2026-12-21; the decisions themselves are
recorded in [decisions.md](decisions.md). This file is goals and gates, not
promises: items carry no dates, and nothing here is shipped until the
[README](../README.md) current-state table and a test say so. The honest
starting point is staging/pre-alpha: the bootc image builds, a CI-built ISO
and qcow2 have booted in QEMU, a local unsigned upgrade/rollback lab
has passed, and there is no public release yet. The signed release
upgrade path remains unproven
(decisions #16: wait until ready). [release-gates.md](release-gates.md) has
the evidence.

The production phases between here and beta, with current blockers,
are tracked in [beta-readiness.md](beta-readiness.md); support
expectations are in [SUPPORT.md](../SUPPORT.md).

Audience (decisions #17): enterprise is the ideal the design aims at;
homelab, VPS, and student users are who will actually run early releases,
so size, docs, and defaults are judged against them first.

## Release channels and architectures

- Channels (decisions #6): rolling dev, monthly stable, yearly LTS. The
  cadence starts when there is a release worth cutting; until then there is
  only the staging image.
- Architectures (decisions #7): x86_64 is primary, ARM64 is a supported
  target. Image builds, the installer, and the Rust tools must stay
  ARM64-compatible; an x86-only shortcut needs a recorded reason.
- A channel is only real when its image is signed, published with an SBOM,
  and has passed an upgrade-and-rollback test. A workflow existing is not
  a release.

## Milestones

- MVP: bootc image on x86_64, qcow2+raw+ISO, cloud-init, SELinux
  enforcing, Cockpit + Oxidation plugin, `oxctl`
  status/update/rollback/doctor, signed image + SBOM, upgrade + rollback
  test, boot-time CI.
- Alpha: ARM64 images, AMI/VHD/GCE, Ignition, auto-rollback health
  checks, rescue image, observability, Rust web UI, staged security
  updates.
- Beta: own Secure Boot keys / UKI / TPM attestation, reproducible-build
  verification, SLSA provenance, fleet pinning and staged rollout,
  lifecycle/EOL policy for the LTS channel.
- Non-goals for v1: a from-scratch or rewritten kernel, Rust PID 1 as the
  shipped init, replacing dnf/glibc, RHEL certification or FIPS claims, a
  desktop edition. Several of these are long-term tracks below; "track"
  means gated research and parity work, not a v1 deliverable.

## Rust PID 1 (decisions #3)

systemd is host PID 1 today and stays the shipped init until the Rust
init earns the job. `oxidation-init` is the replacement track.

Promotion gate, all of it demonstrated on a booted host, not in a
container alone:

- cgroup v2 service supervision, restart policy, and resource limits;
- socket activation and service ordering for the services Oxidation ships;
- journal/logging integration that does not lose early-boot records;
- SELinux enforcing with no new AVC denials versus the systemd boot;
- watchdog and failure behaviour: a hung service or a bad unit must not
  wedge the boot, and rollback to the systemd deployment must work.

Until every gate passes, systemd remains PID 1 and `oxidation-init` is
labelled a prototype wherever it appears.

## Custom kernel track (decisions #13)

Today's kernel is the upstream Linux kernel from the EL10-family base; it
is not rewritten in Rust and Oxidation does not claim otherwise. The
custom kernel track is, in order:

1. An Oxidation kernel configuration fragment on the base kernel, with the
   differences documented and justified one by one.
2. The upstream Rust subsystem enabled where the base supports it
   (`CONFIG_RUST`, Rust modules/drivers), with an out-of-tree Rust module
   kept building in CI as a canary.
3. Tracking upstream Rust driver merges and adopting them where they
   replace a C driver Oxidation actually depends on.
4. Long-term evaluation of Redox/Theseus-style ideas as research only. A
   kernel that boots arbitrary VPS hardware with RHEL compatibility is a
   multi-year effort; it does not block, and is not promised by, any
   release channel.

## Rust web UI replacing Cockpit (decisions #12)

Cockpit with the Oxidation plugin is the admin UI today. The Rust web UI
(`oxidation-web`, read-only status today) replaces it eventually, in
stages: read-only status, then the update/rollback and service workflows,
then user, network, and storage administration. Cockpit is removed from
the image only when the Rust UI covers the workflows in real use and has
its own authentication and TLS story reviewed; shipping both during the
transition is expected, and neither is described as the other.

## Installer: GUI + TUI + answer file (decisions #8)

One installer core, three front ends:

- a graphical installer for interactive installs;
- a TUI with the same choices for serial consoles and headless VPS use;
- an answer file for unattended installs, which is the contract: the GUI
  and TUI generate an answer file, and re-running with that file installs
  the same system.

Requirements that apply to all three: no known/default password is ever
shipped, disk selection is explicit and destructive actions are confirmed
in words, Secure Boot state is detected and reported (shim path first,
decisions #9), and a failed install leaves the target disk either
untouched or clearly recoverable. The installer is dry-run only today; it
does not write disks yet.

## Telemetry: opt-in only (decisions #14)

No telemetry exists today. If it is ever added, the design is fixed in
advance:

- **Off by default, explicit opt-in.** Nothing is collected, queued, or
  sent before the operator opts in, in the installer or afterwards.
  Declining is one step and is never re-asked on a schedule.
- **Transparent schema.** The exact fields, their purpose, and the
  retention period are documented in the repo before any collector ships,
  and the payload a host would send can be printed locally
  (`--dry-run`-style) for inspection.
- **Minimal and aggregate.** Version, channel, architecture, and
  success/failure of updates are the kind of field allowed; hostnames,
  usernames, file paths, IP-derived identity, and command lines are not.
  No persistent per-host identifier without a separate, explicit decision.
- **Easy off and delete.** Opting out stops collection immediately and
  deletes any locally queued payload; the docs state how to request
  deletion of anything already sent.
- **No dark patterns.** Telemetry state is visible in `oxctl status`,
  updates and support never depend on opting in, and the opt-in prompt
  says what is collected in plain language, not legal text.

## Updates, Secure Boot, shells, and sudo

- Auto-update (decisions #10): stage daily in the background by
  default; reboot is the user's choice, never forced (windowed
  auto-reboot is opt-in). Opt out of staging in
  `/etc/oxidation/update.conf`. Missing config fails closed, a local
  image origin stages nothing, and health-check rollback is
  pre/post-stage only (no post-boot watchdog yet). Manual
  `oxpkg update` keeps the same checks.
- Secure Boot (decisions #9): shim path first so stock firmware boots
  Oxidation; own signing keys, UKI, and TPM attestation are beta work,
  gated on key-custody and revocation procedures being written down.
  A production certificate exists and a production-key test UKI booted
  under QEMU/OVMF via shim (2026-12-23); MokManager enrollment,
  physical hardware, and a signed shipped artifact are still gaps.
- Shells (decisions #4): fish for interactive use, bash for scripts.
  Roadmap work is packaging and defaults that keep that split clean, not
  rewriting system scripts in fish.
- sudo-rs (decisions #5): evaluation today; promotion to default sudo
  only after parity tests pass, with the C sudo kept as fallback.
- Packaging (decisions #11): `oxpkg` stays RPM-native. Roadmap work is
  image-aware RPM operations, not a new format or solver.

## Beta direction (2026-12-23, Chris)

- First beta codename: **Azure**. Codenames are alphabetical colours
  (Azure, then B..., C...), one per beta/stable series.
- Public beta download link after Chris has played with the ISO
  himself; no announcement before that.
- GUI installer held to the next beta (Chris, 2026-12-23); not an
  Azure gate. TUI/answer file/interactive paths ship for Azure.
  Server only; no desktop edition.
- Background staging on by default (daily, pre/post-stage health
  checks with compensating rollback; no post-boot watchdog yet);
  reboot is the user's choice, never forced. Opt out of staging in
  `/etc/oxidation/update.conf`. Local-ISO installs stage nothing
  until switched to a registry reference.
- EOL support window: 2 years per stable minor stream, security
  fixes only ([eol-policy.md](eol-policy.md)); no window has started
  for the Azure beta.
- Architecture order: x86_64 first, real bare-metal as the beta goal,
  then ARM64.
- Beta win condition: nothing breaks and 10 different users on
  diverse systems experience no errors.
- Telemetry: asked during install, default no, with payload and
  turn-off explained; consent only until an endpoint is configured.
  Schema v2 crash/boot failure enum, private Tailscale-only
  dashboard (see telemetry.md). No feedback form.

## Rust swaps (2026-12-23, Chris)

Twelve staged decisions, full table and gates in
[rust-swaps.md](rust-swaps.md). Summary: Rust UI replaces Cockpit,
GUI installer lands in the beta after Azure (held from Azure), Rust
SSH is opt-in with OpenSSH kept as backup and chosen at install,
systemd stays PID 1, musl static builds for Oxidation's own binaries
only (glibc stays the system libc), uutils and sudo-rs promote to
default providers with GNU/C fallbacks kept, Rust NTP via Statime
(stable line, not the 2.0 alpha), a Rust network daemon track behind
NetworkManager, kernel Rust only where upstream offers it, Plymouth
stays, and RPM/DNF are never replaced. No item changes the Azure
image; each moves prototype/opt-in, then default-with-fallback, and
fallback removal needs its own decision after a clean beta cycle.
