# Beta readiness

The honest checklist between today's staging/pre-alpha state and a beta
anyone should rely on. Nothing here is shipped because it is listed
here: a box is checked only when a repeatable test or a concrete
artifact in the repo backs it, and the [README](../README.md)
current-state table is updated to match for anything user-visible. Roadmap
direction lives in [roadmap.md](roadmap.md); this file tracks the
production phases and the blockers that currently hold them. The order
to work them in, with the commands and evidence to record, is in
[beta-runbook.md](beta-runbook.md); what is and is not pinned for
reproducible builds is in [reproducibility.md](reproducibility.md).

Last reviewed 2026-12-23 UTC against the configuration and proof
checkpoint in [release-gates.md](release-gates.md), which also carries
per-gate evidence and run links. Exact release-commit proofs remain
open; historical passes below do not close them.

## Where things stand

- The bootc container image builds from the AlmaLinux 10 bootc base
  (pinned by digest) and passes `bootc container lint`. It is **not
  published** to GHCR or Docker Hub and there is no signed release.
- The image has been installed and booted in QEMU as an OSTree deployment
  by two [rootless proof runs](#rootless-qcow2-boot-proof-2026-12-22) on
  2026-12-22: key-only SSH, systemd `running`, SELinux Enforcing. The
  outputs are local test artifacts with a throwaway SSH key.
- The bootc-image-builder (BIB) ISO built, installed, and booted in CI on
  2026-12-22 ([run 51201791866](https://github.com/chrispan0/oxidation/actions/runs/51201791866), commit `c217443`). The
  BIB qcow2 built and booted in CI on 2026-12-23 UTC ([run 51230267833](https://github.com/chrispan0/oxidation/actions/runs/51230267833), commit
  `4250336`).
- An unsigned local KVM lab proved upgrade and rollback on older
  commits ([scope](release-gates.md#local-upgrade-and-rollback-proof)).
  The signed public-registry release path is still unproven.
- The virt-manager VM is a separate plain-ext4 rootfs with SSH and
  Cockpit verified. It is **not bootc/OSTree**, SELinux runs permissive
  there, and it proves nothing about atomic update or rollback.
- systemd is PID 1. `oxidation-init` is a supervisor prototype, not the
  shipped init.
- The kernel, glibc, systemd, and OpenSSH are upstream C components from
  the EL10-family base. "Rust-first" describes the Oxidation layer; the
  kernel is not rewritten in Rust and no document should claim
  otherwise.
- Telemetry is disabled by default and opt-in only, with no default
  endpoint. Nothing is collected until an operator explicitly opts in.

## Production phases

### 1. bootc qcow2/ISO proof

- [x] Real qcow2 built from the bootc image (not a dry-run), booted in
      QEMU, SSH reachable, `bootc status` sane on the booted host (CI,
      2026-12-23 UTC, commit `4250336`). The release commit needs its own run.
- [x] ISO image built the same way and boot-tested (CI, 2026-12-22,
      commit `c217443`). The release commit needs its own run.
- [ ] Upgrade to a new image and rollback to the previous deployment,
      demonstrated on the booted host from the signed release image. An
      unsigned local KVM lab passed on older commits
      ([scope](release-gates.md#local-upgrade-and-rollback-proof)); it
      does not close this box.
- [ ] SELinux enforcing on the booted image with no new AVC denials
      versus the base.

Proven 2026-12-22, without sudo and not with BIB: the rootless proof ISO
installed unattended through Anaconda in 115s to a scratch disk, which
then booted with key-only SSH, systemd `running` (0 failed units),
SELinux Enforcing, and a booted deployment in `rpm-ostree status`. A
second run installed to a qcow2 in 135s, which also booted standalone
([evidence](#rootless-qcow2-boot-proof-2026-12-22)).

Why the other boxes stay open:

- `bootc status` needs root and the rootless proof user has a locked
  password, so the rootless proofs read the deployment from `rpm-ostree status` instead.
- Upgrade and rollback have run only in the unsigned local KVM lab on
  older commits, not from a signed public-registry release image or on
  the release commit.
- SELinux was Enforcing on the proof boots, but no AVC comparison
  against the base is recorded.

### 2. GUI installer ISO (held to next beta, Chris 2026-12-23; not an Azure gate)

- [ ] Installer ISO boots into the graphical installer without a
      hand-set kernel flag.
- [ ] GUI, TUI, and answer file share one installer core; the GUI and
      TUI generate an answer file that reproduces the same install.
- [ ] Destructive install actually writes a disk, with explicit disk
      selection, confirmation in words, and a failed install leaving
      the target untouched or clearly recoverable.
- [ ] No known or default password is ever shipped; first boot sets
      credentials.

Current state: the installer is dry-run only. The live-session GUI is a
prototype gated on `oxidation.live=1`; destructive install is
unimplemented. `scripts/build-iso.sh --dry-run --live-gui` now renders
the ISO wiring (kernel append plus a non-destructive guard Kickstart)
and `scripts/iso-readiness-check.sh` verifies it. The
[live GUI gate](installer-live.md#live-gui-gate-kernel-append-is-not-enough)
**failed** on 2026-12-22 with a kernel append alone: Anaconda's
`install.img` contained neither the GUI unit nor the installer
binary, and BIB has no knob to inject them (its kernel append
targets the installed system). Later the same day the rootless
proof builder gained `install.img` injection: the gate passed and
the GUI answered HTTP 200 on loopback in the installer environment
during a QEMU install. Real `--live-gui` BIB builds stay refused,
and the first checkbox stays open until a BIB/live-rootfs ISO does
the same. The proof ISO's unattended install used
Anaconda with a Kickstart, not `oxidation-installer`, and proves nothing
for this phase. See [installer.md](installer.md) and
[installer-live.md](installer-live.md).

### 3. Signed GHCR + Docker Hub release

- [ ] Image published from CI to GHCR and its Docker Hub mirror at
      the same digest, signed and SBOM-attested in both registries.
- [ ] A release is only real once the signed image has passed an
      upgrade-and-rollback test; a workflow existing is not a release.
- [ ] Release channels (rolling dev, monthly stable, yearly LTS) start
      only when there is a release worth cutting.

Current blockers: nothing is published yet. Read-only API checks on
2026-12-23 UTC verified the `ghcr-release` required reviewer
(`chrispan0`, `prevent_self_review=false`), its selected deployment
branch `main` and tag `v*`, and the Docker Hub setting names plus
namespace `cpan0` by name only; registry authentication and token
permissions remain unproven ([publish-readiness.md](publish-readiness.md)).
A publish dry run passed on 2026-12-22 on `e0370f7`
([run 51127286347](https://github.com/chrispan0/oxidation/actions/runs/51127286347)), but a final dry run on the exact
release commit is still required. Push, signing, and attestation have
never run. See [supply-chain.md](supply-chain.md).

### 4. Secure Boot / UKI

- [ ] Shim path works so stock firmware boots Oxidation.
- [ ] Oxidation's production signing keys exist under an approved
      custody and revocation procedure.
- [ ] UKI signed with Oxidation's production key and boot-tested under
      Secure Boot in QEMU, then on real hardware.
- [ ] TPM attestation story decided and documented (beta goal).

QEMU boot evidence covers the
[disposable-key UKI test](secure-boot.md#recorded-disposable-key-test-2026-12-21-wave-11).
The [key custody runbook](key-custody-runbook.md) and
[ceremony checklist](key-ceremony-checklist.md) document the custody and
revocation design. A production public certificate is in
`brand/secure-boot/` since `baed40f`. The custody box stays open because
the maintainer records that the key was generated without the witness,
hardware token, and rehearsal steps, and no backup restore test is
recorded. Nothing in the repository is signed with it.

### 5. PID1 parity (post-v1 track, does not gate beta)

The roadmap lists Rust PID 1 as the shipped init as a non-goal for
v1, so this phase does not gate a beta; it is tracked here because it
is one of the production phases and its blockers should stay visible.

- [ ] `oxidation-init` meets every promotion gate in
      [roadmap.md](roadmap.md) on a booted host: cgroup v2 supervision
      and limits, socket activation and ordering, journal integration
      without losing early-boot records, SELinux enforcing with no new
      AVC denials, and watchdog/failure behaviour that cannot wedge
      the boot.
- [ ] Rollback to the systemd deployment works.
- [ ] Only then does the Rust init become PID 1; until then it is
      labelled a prototype wherever it appears.

Current state: systemd is PID 1 and stays the shipped init. The Rust
init is a supervisor prototype (process groups, opt-in setsid sessions,
socket activation, orphan reaping). It is built with no `unsafe` code
at all, even where that leaves parity incomplete for longer
([init-parity.md](init-parity.md)).

### 6. Beta docs and support

- [x] [SUPPORT.md](../SUPPORT.md) states the one real channel (GitHub
      issues), routes security reports to [SECURITY.md](../SECURITY.md),
      and promises no general-support response time.
- [x] This checklist exists and names the current blockers.
- [x] [Publish readiness](publish-readiness.md) is the separate
      first-publish checklist; ticking a box here does not authorize
      or record a publish.
- [ ] Install, upgrade, rollback, and recovery documented from a real
      beta image, not from dry-runs. The
      [operator guide](operator-guide.md) covers all four, but only
      install and first boot rest on a real run, and that run used test
      artifacts. A local unsigned upgrade/rollback lab has passed;
      the signed release path and recovery remain unproven.
- [x] [End-of-life policy](eol-policy.md) approved on 2026-12-22.
- [ ] List the first supported stream and its EOL date in
      [SECURITY.md](../SECURITY.md) before announcing the release.
- [ ] Every doc re-checked for claims the artifacts do not back yet.
      `scripts/docs-check.sh` (CI-gated) catches broken links, missing
      script references, and unqualified overclaim phrases; it cannot
      judge whether prose is true, so the manual re-read stays open.

## Current blockers, in one list

1. **BIB boot proof on the release commit**: the ISO passed in CI on
   `c217443` and the qcow2 on `4250336`. Both must pass again. The
   rootless proof ISO and qcow2 are test artifacts and close neither.
2. **GHCR + Docker Hub publish**: workflow exists, nothing
   published. A publish dry run passed on 2026-12-22 on `e0370f7`, but a
   final dry run on the exact release commit with the
   evidence checklist recorded is still required. The `ghcr-release`
   reviewer and deployment restrictions and the Docker Hub setting
   names were verified on 2026-12-23 UTC; registry authentication and
   push, signing, and attestation remain unproven.
3. **Secure Boot**: a production public certificate exists, but nothing is
   signed with it, a backup restore test is not recorded, and enrollment
   through MokManager is untested ([secure-boot.md](secure-boot.md)).
4. **Telemetry**: client and weekly timer ship in the image, inert
   unless the operator opts in (installer ask, default no; yes records
   `https://telemetry.oxidation.me`). Schema and retention are
   documented in [telemetry.md](telemetry.md).
5. **Upgrade/rollback and VM fidelity**: the
   [local unsigned KVM lab](release-gates.md#local-upgrade-and-rollback-proof)
   passed an upgrade and rollback with SELinux Enforcing. Signed
   public-registry updates, the release commit and enforcing-mode AVC
   parity remain unproven. The virt-manager VM (plain ext4, permissive,
   not bootc/OSTree) cannot supply those proofs.
6. **systemd still PID 1**: Rust init parity gates are not met.
7. **Upstream C core**: kernel, glibc, systemd, and OpenSSH are still
   the upstream C components, with documented replacement paths rather
   than a rewrite claim ([rust-everywhere.md](rust-everywhere.md),
   [kernel.md](kernel.md)).

Until phases 1-4 land, Oxidation is not for production, and the
README says so. Support expectations are in
[SUPPORT.md](../SUPPORT.md).

## Rootless qcow2 boot proof (2026-12-22)

`scripts/build-qcow2-rootless.sh` proves qcow2 boot without sudo.
bootc-image-builder and `bootc install` both refuse rootless Podman
(verified 2026-12-22), so this route unattended-installs the rootless
proof ISO onto a fresh qcow2 in QEMU, then boot-tests that qcow2
standalone. Evidence 2026-12-22: install 135s, key-only SSH as
oxidation, systemd PID 1 running, SELinux Enforcing, standalone boot
check SSH banner, qemu-img check clean, disk 2,320,039,936 bytes
sha256 394e20b0a460ca498923c6d00a0d5291aa86c91d6159be0d6e68fdda746a6437.
Honest limit: installer-produced qcow2, mode=rootless-iso-install-not-bib;
the BIB qcow2 artifact still needs rootful podman (sudo locally or CI).
Throwaway SSH key embedded: test artifact, do not publish.
