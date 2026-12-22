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

Last reviewed 2026-12-22 (Wave 28 Track D, base `0f49082`). That review
only tightened guards and docs: nothing was built, dispatched, published,
signed, or boot-tested, and no checkbox below changed state.

## Where things stand

- The bootc container image builds from the AlmaLinux 10 bootc base
  (pinned by digest) and passes `bootc container lint`. It is **not
  published** to GHCR or Docker Hub and there is no signed release.
- The running VM is a plain-ext4 rootfs in virt-manager with SSH and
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

- [ ] Real qcow2 built from the bootc image (not a dry-run), booted in
      QEMU, SSH reachable, `bootc status` sane on the booted host.
- [ ] ISO image built the same way and boot-tested.
- [ ] Upgrade to a new image and rollback to the previous deployment,
      demonstrated on the booted host.
- [ ] SELinux enforcing on the booted image with no new AVC denials
      versus the base.

Current blocker: real disk-image builds need rootful Podman. The qcow2
build still has to be rerun with `sudo` from the main checkout
(`~/Oxidation`); dry-runs work, the real build and boot test have not
happened yet. The dispatch-only CI ISO workflow and install harness
are merged and await their first CI dispatch. A rootless proof ISO
(not BIB) installed and booted 2026-12-22: Anaconda unattended install
115s to a scratch qcow2, then key-only SSH, systemd running, SELinux
Enforcing, booted deployment via rpm-ostree status. See
[phase2-build-report.md](phase2-build-report.md) and the
[CI ISO proof gate](release-gates.md#ci-iso-proof).

### 2. GUI installer ISO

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
and `scripts/iso-readiness-check.sh` verifies it, but real `--live-gui`
builds are refused until an ISO boot test proves the append targets the
ISO boot and the GUI unit/binary exist there, so the first checkbox
stays open. See [installer.md](installer.md) and
[installer-live.md](installer-live.md).

### 3. Signed GHCR + Docker Hub release

- [ ] Image published from CI to GHCR and its Docker Hub mirror at
      the same digest, signed and SBOM-attested in both registries.
- [ ] A release is only real once the signed image has passed an
      upgrade-and-rollback test; a workflow existing is not a release.
- [ ] Release channels (rolling dev, monthly stable, yearly LTS) start
      only when there is a release worth cutting.

Current blockers: nothing is published yet, and no Docker Hub
account/namespace/token is configured (maintainer setup in
[supply-chain.md](supply-chain.md)); a publish without it fails
closed before building. The first GHCR dry-run
dispatch failed on a missing `installer/gui/index.html` COPY; that is
fixed in the Containerfile but the re-dispatch has not happened, so the
workflow is still unproven end to end. The `gh` CLI is not
installed on the maintainer laptop, so dispatch has to happen another
way (GitHub web UI or a machine with `gh`). See
[supply-chain.md](supply-chain.md).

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
revocation design. The approval record is blank, open decisions still
need Chris, and the production ceremony has not been executed. No
production signing keys exist and no UKI has been signed with one.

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
- [ ] Install, upgrade, rollback, and recovery documented from a real
      beta image, not from dry-runs.
- [ ] Supported-version and end-of-life policy written before the first
      release is announced (see [SECURITY.md](../SECURITY.md)).
- [ ] Every doc re-checked for claims the artifacts do not back yet.
      `scripts/docs-check.sh` (CI-gated) catches broken links, missing
      script references, and unqualified overclaim phrases; it cannot
      judge whether prose is true, so the manual re-read stays open.

## Current blockers, in one list

1. **sudo qcow2 rerun** in the main checkout (`~/Oxidation`): real
   qcow2 builds need rootful Podman; no boot-tested disk image yet.
   The ISO proof has a CI route and still needs its first dispatch;
   a rootless proof ISO install/boot passed 2026-12-22 (not BIB).
2. **GHCR + Docker Hub publish**: workflow exists, nothing
   published; the dry-run dispatch is still pending (`gh` CLI is
   absent on the maintainer laptop) and the Docker Hub
   account/token setup has not been done.
3. **Secure Boot keys**: the
   [custody and revocation design](key-custody-runbook.md) awaits Chris's decisions and approval. No production keys exist.
4. **Telemetry endpoint**: no project endpoint exists by design. The
   schema and retention are documented in [telemetry.md](telemetry.md).
   Telemetry stays disabled by default and opt-in only, with no default
   endpoint.
5. **VM fidelity**: the verified VM is plain ext4, SELinux permissive,
   not bootc/OSTree, so update/rollback and enforcing-mode behaviour
   are unproven on a booted Oxidation host.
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
