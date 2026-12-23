# Roadmap issues (prioritised, issue-ready)

This file turns [roadmap.md](roadmap.md) into copy-paste-ready GitHub
issues, in priority order. Each item states the honest current state, the
acceptance criteria that close it, and the evidence to attach. Nothing here
is done until its criteria are met with evidence; a script existing is not
acceptance. No dates are promised.

Status baseline (2026-12-22): the bootc image builds and passes
`bootc container lint`; the CI ISO proof passed on `c217443` and the CI
qcow2 proof on `4250336`; no image has been published or signed; the kernel, glibc, systemd, and OpenSSH are upstream C components,
with Rust in the Oxidation management layer, tools, and services. See
[rust-everywhere.md](rust-everywhere.md). A plain-ext4 VM runs in
virt-manager (permissive SELinux, not bootc) for tool verification;
the AVC sweep script for P1-4 exists (`tests/avc-sweep.sh`) with a
permissive baseline recorded in [testing.md](testing.md). Blockers
that need a maintainer decision or credential: the publish approval,
offline Secure Boot signing (a public certificate exists, nothing is signed),
and a telemetry endpoint (opt-in design only, nothing collected).

Suggested labels are proposals until they exist in the repo; adjust when
filing.

## P0-1. Verify qcow2 build and QEMU boot end to end

Labels: `boot`, `blocker`, `help wanted`

Current state: `scripts/build-qcow2.sh` and `scripts/boot-test.sh` exist.
The CI qcow2 proof (`qcow2-proof.yml`) built and booted the disk on
`4250336`. The boxes below stay open until someone attaches the evidence
each one asks for.
Detail: [release-gates.md](release-gates.md#qcow2-boot-proof),
[testing.md](testing.md).

Acceptance criteria:

- [ ] `sudo scripts/build-qcow2.sh` completes from a current `main` image;
      qcow2 path, size, and image digest recorded in the issue.
- [ ] `scripts/boot-test.sh --check` succeeds (serial success marker or SSH
      banner), with the serial log attached.
- [ ] Interactive boot reaches a login; `oxctl status` runs on the booted
      system; SELinux reports `enforcing` (`getenforce`).
- [ ] README/docs status updated from "unverified/blocked" to the measured
      result, including boot time if claimed (measured, hardware stated).
- [ ] Any failure found is filed as its own issue rather than silently
      worked around.

## P0-2. First GHCR + Docker Hub publish (signed image + SBOM + provenance)

Labels: `release`, `supply-chain`

Current state: `.github/workflows/publish.yml` implements build, SPDX SBOM,
GHCR push plus a Docker Hub mirror of the same digest, cosign keyless
signing by digest, SBOM attestation, and provenance in both registries,
with a dry-run default. A dry run passed on `e0370f7`. No image has been
published yet. The Docker Hub setting names and namespace were verified
by name on 2026-12-23 UTC, but authentication is unproven by any run, so
there is no signed release. Detail: [supply-chain.md](supply-chain.md).

Depends on: P0-1 (do not publish an image that has not booted).

Acceptance criteria:

- [ ] Dry run passes on the release commit.
- [ ] Docker Hub account/namespace/token proven by a publish run. The
      setting names and namespace `cpan0` were verified by name on the
      `ghcr-release` environment on 2026-12-23 UTC (see
      supply-chain.md); token validity and permissions are not proven
      until a run authenticates.
- [ ] Real publish pushes `ghcr.io/chrispan0/oxidation` and the
      Docker Hub mirror at the same digest and signs that digest in
      both registries; the workflow's own verify steps pass.
- [ ] Independent verification from a clean machine: `cosign verify` and
      `cosign verify-attestation --type spdxjson` succeed against the
      digest (commands in [supply-chain.md](supply-chain.md)), output
      attached.
- [ ] The published digest boots (qcow2 built from that digest, or
      `bootc switch` to it in a VM). Attach evidence.
- [ ] README/FAQ updated: what exists, how to verify, and that this is
      still pre-alpha with no support promise ([SECURITY.md](../SECURITY.md)
      supported-versions table updated).

## P1-3. ARM64 image build and boot

Labels: `arm64`, `boot`

Current state: `scripts/build-arm64.sh` and `scripts/build-qcow2-arm64.sh`
exist; cross-building from x86_64 needs qemu-user binfmt, and no ARM64 boot
has been verified. EL10 x86-64-v3 baseline notes in [faq.md](faq.md) do not
apply to ARM64.

Depends on: P0-1 (x86_64 boot proven first, so ARM64 failures are
attributable to architecture, not the image).

Acceptance criteria:

- [ ] `scripts/build-arm64.sh` builds `linux/arm64` (native runner or
      binfmt, stated which) and `bootc container lint` passes.
- [ ] In-image smoke under ARM64: `oxctl status`, `oxpkg list`,
      `/usr/lib/os-release` attached.
- [ ] ARM64 qcow2 boots under `qemu-system-aarch64` (or on real hardware,
      stated which) to login with SELinux enforcing; serial log attached.
- [ ] CI decision recorded: path-filtered ARM64 build job, native runner,
      or manual-only, with the reason.
- [ ] Docs updated without implying ARM64 parity beyond what was tested.

## P1-4. SELinux AVC gate on a booted system

Labels: `selinux`, `testing`

Current state: SELinux policy for the agent/oxctl lives in `selinux/`, and
enforcing mode is the design default, but there is no automated AVC check
and no booted-system AVC sweep yet. Listed as not-yet-automated in
[testing.md](testing.md).

Depends on: P0-1 (needs a booted system).

Acceptance criteria:

- [ ] On a booted VM with SELinux enforcing, exercise: login (SSH and
      console), `oxctl status`, agent health endpoint, Cockpit if enabled,
      and an update check.
- [ ] `ausearch -m avc -ts recent` (or `journalctl` AVC grep) shows no
      denials for Oxidation components; full output attached, including any
      denials found.
- [ ] Each denial is either fixed in policy (own signed commit, policy
      version bumped) or filed as a tracked issue with the raw AVC.
- [x] A repeatable check script or documented procedure lands in
      `tests/` or [testing.md](testing.md) so this becomes a gate, not a
      one-off. (`tests/avc-sweep.sh`, 2026-12-21; enforcing-mode run on
      a bootc boot still owed, so P1-4 as a whole stays open.)
- [ ] No `setenforce 0`, permissive domain, or broad `allow` added to make
      denials disappear without justification in the commit body.

## P1-5. Promote sudo-rs to /usr/bin/sudo (parity-gated)

Labels: `rust-tools`, `security`

Current state: sudo-rs is self-built and installed only as
`/usr/bin/sudo-rs`, `/usr/bin/su-rs`, `/usr/bin/visudo-rs` for evaluation;
`/usr/bin/sudo` remains the upstream C sudo. Promotion gates are listed in
[rust-tools.md](rust-tools.md).

Depends on: P0-1 and P1-4 (needs a booted, AVC-clean system to test PAM and
SELinux behaviour for real, not as root in a container).

Acceptance criteria:

- [ ] SELinux: sudo-rs binaries carry the correct type (e.g. `sudo_exec_t`
      or a dedicated type with equivalent rules); login, `sudo -i`,
      `sudo -u <user>`, and a denied command produce no AVCs.
- [ ] PAM/sudoers parity on a booted system: password auth for a wheel
      user, `sudo -i`, `sudo -u`, timestamp behaviour, and
      `visudo -c` on the shipped sudoers all verified with output attached.
- [ ] `/etc/sudoers` vs `/etc/sudoers-rs` precedence understood and
      documented; no silent config divergence.
- [ ] Fallback plan documented (how to restore C sudo in one image
      rollback) before the default flips.
- [ ] Only then: Containerfile installs sudo-rs as `/usr/bin/sudo` in its
      own signed commit, with the evidence above linked.

## P2-6. Installer ISO that installs, then boots

Labels: `installer`, `boot`

Current state: `scripts/build-iso.sh` builds an Anaconda ISO via
bootc-image-builder (rootful podman). The CI proof installed one unattended
and booted the disk on `c217443`
([gate record](release-gates.md#ci-iso-proof)). The boxes below stay open
until someone attaches the evidence each one asks for.
`oxidation-installer` is dry-run-only. It partitions and writes nothing.
Detail: [installer.md](installer.md).

Depends on: P0-1, ideally P0-2 (install from a published, signed digest).

Acceptance criteria:

- [ ] `sudo scripts/build-iso.sh` produces an ISO from a stated image
      digest; size and checksum recorded.
- [ ] ISO boots in QEMU (UEFI/OVMF) to the installer; screenshot or serial
      log attached.
- [ ] A full install onto a blank virtual disk completes, the VM reboots
      from that disk (ISO detached), and reaches login with SELinux
      enforcing and SSH key login working.
- [ ] No known/default password ships in the ISO or answer file; first-boot
      credential flow is key-only or forces a change.
- [ ] Destructive-path safety in `oxidation-installer` (explicit flag,
      validated answer file, refuses the live root disk) is implemented and
      tested before it is wired into the ISO, or the ISO stays
      Anaconda-only and docs say so.

## P2-7. russh-based SSH server: evaluation gates

Labels: `rust-services`, `security`, `research`

Current state: OpenSSH (C, upstream) is the SSH server. A russh-based
server is a Layer-3 roadmap item in [rust-everywhere.md](rust-everywhere.md);
it replaces OpenSSH only after parity, if ever. This issue is evaluation,
not a commitment to switch.

Acceptance criteria (all required before any default change is proposed):

- [ ] Threat model and feature-parity matrix vs OpenSSH: public-key auth,
      host keys, forwarding, SFTP/SCP, privilege separation, audit logging,
      SELinux type/domain, fail2ban-style rate limiting, CVE response.
- [ ] Prototype runs side-by-side on a non-standard port in a VM; auth,
      SFTP, and forwarding tested with output attached; OpenSSH untouched.
- [ ] SELinux policy for the prototype with no AVCs under the P1-4 sweep.
- [ ] Fuzzing/robustness story for the protocol parser stated (upstream
      russh coverage plus any local fuzz targets).
- [ ] Written go/no-go decision in [decisions.md](decisions.md). "No" or
      "not yet" is a successful outcome if the evidence says so.

## P3-8. Kernel Rust module (learning track, honest scope)

Labels: `kernel`, `research`

Current state: the kernel is the upstream EL10 kernel, not rewritten in
Rust, and will not be. A prototype upstream kernel and Rust module compiled
in CI ([kernel.md](kernel.md)). Neither has been loaded. The realistic scope is enabling the upstream Rust
subsystem where supported and an out-of-tree module skeleton for learning
and CI. See [rust-everywhere.md](rust-everywhere.md) Layer 4.

Acceptance criteria:

- [ ] Documented finding: does the pinned AlmaLinux 10 kernel build with
      `CONFIG_RUST` and the required toolchain (rustc/bindgen versions), or
      what exactly blocks it? Evidence attached, not assumed.
- [ ] If feasible: `kernel/` config fragment plus a minimal Rust module
      (hello-world class) that builds in CI against the target kernel
      headers; build log attached.
- [ ] Module loads/unloads in a throwaway VM only (`insmod`/`rmmod`,
      `dmesg` attached); it is not shipped in the release image by default.
- [ ] Docs keep the honest framing: this is upstream-kernel Rust support
      and learning, not an Oxidation kernel.

## Filing these

File P0 items first. When filing, copy the section, keep the checkboxes,
and link back to this file. When an item closes, update this file and the
README status table in the same PR so the public status never lags reality
in either direction.
