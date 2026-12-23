# Release gates: kernel, Secure Boot, GHCR + Docker Hub, qcow2, ISO

Status checkpoint: 2026-12-23 UTC, based on read-only GitHub API checks.
Local `main` at this checkpoint is `4e4d23f`. The first public release is
`v1.0.0`.

| Gate | State | Evidence |
|---|---|---|
| CI ISO build, install, first boot | Passed on `c217443`; re-run needed on the release commit | [run 51201791866](https://github.com/chrispan0/oxidation/actions/runs/51201791866) |
| CI qcow2 build and boot | Passed on `4250336`; re-run needed on the release commit | [run 51230267833](https://github.com/chrispan0/oxidation/actions/runs/51230267833) |
| Upgrade and rollback on a booted host | Local unsigned KVM lab passed; release path still open | [scope below](#local-upgrade-and-rollback-proof) |
| Publish dry run | Passed on `e0370f7`; re-run needed on the release commit | [run 51127286347](https://github.com/chrispan0/oxidation/actions/runs/51127286347) |
| GHCR and Docker Hub publish | **Not done** | nothing is published |
| Secure Boot with the Oxidation key | **Not proven**; public certificate only | [below](#secure-boot--uki) |
| Custom kernel | Prototype compiled; not part of `v1.0.0` | [run 51229997537](https://github.com/chrispan0/oxidation/actions/runs/51229997537) |

This is the exact-blocker list behind
Gate B in [marketing/launch-gates.md](marketing/launch-gates.md) and
phases 1, 3, and 4 in [beta-readiness.md](beta-readiness.md). Nothing
here is dispatched, published, signed, or boot-proven by writing it
down; each gate closes only when its proof exists.

## 2026-12-23 UTC configuration and proof checkpoint

Read-only `gh api` checks at approximately 04:03 UTC confirmed:

- `repos/chrispan0/oxidation/environments/ghcr-release`: required reviewer
  `chrispan0`, `prevent_self_review=false`, and custom deployment policies.
  Administrator bypass remains allowed (`can_admins_bypass=true`).
- The environment's `deployment-branch-policies` endpoint selects branch
  `main` and tag pattern `v*`.
- The environment's `secrets` endpoint lists `DOCKERHUB_USERNAME` and
  `DOCKERHUB_TOKEN` by name only. Its `variables` endpoint confirms
  `DOCKERHUB_NAMESPACE=cpan0`. No secret values were read. These metadata
  checks do not prove token validity, permissions, or a working mirror.
- `repos/chrispan0/oxidation/private-vulnerability-reporting` returns
  `enabled=true`.

The Actions run endpoints reported the following existing runs as
`in_progress`, with no conclusion, at this checkpoint:

| Proof | Run | Commit |
|---|---|---|
| Publish dry run | [51241891490](https://github.com/chrispan0/oxidation/actions/runs/51241891490) | `58b3fce05a85d8af82b75e8970cdf12df3f8cdf7` |
| qcow2 | [51241659672](https://github.com/chrispan0/oxidation/actions/runs/51241659672) | `58b3fce05a85d8af82b75e8970cdf12df3f8cdf7` |
| ISO | [51241447834](https://github.com/chrispan0/oxidation/actions/runs/51241447834) | `58b3fce05a85d8af82b75e8970cdf12df3f8cdf7` |

These runs cover neither current local `main` (`4e4d23f`) nor an established
exact release commit. They do not close any exact-release proof gate.
The passed runs in the summary above remain historical evidence.

## Local upgrade and rollback proof

On 2026-12-23 UTC, the local KVM lab completed with `result=pass`,
`mode=apply`, and exit code 0. Evidence is local to the maintainer's
checkout in `output/upgrade-lab/proof-head/`, particularly
`harness/result.txt` and `lab.txt`; it is not a public CI artifact.

The rootless qcow2 baseline (revision `5c0e555`) booted, switched to an
image built from `baed40f` plus a lab marker, rebooted, then used
`oxpkg rollback --apply` and rebooted to the baseline checksum. The
guest was healthy on every boot with zero failed units and SELinux
Enforcing. The lab recorded that its backing disk was unchanged.

| Deployment | Image digest |
|---|---|
| Baseline and final | `sha256:f9e8dd9696eef2c8f2d8d5cd0941e8ca9029957babff21e1f705ee380ef4eb0c` |
| Upgraded | `sha256:194523503f5cf3cfc907afbb4d102eeee62c1039ff9bcf4af81ab97d0377513e` |

This used `bootc switch` from an unsigned plain-HTTP registry on host
loopback, with access confined to the disposable overlay. It does not
prove a signed public-registry update, `oxpkg update --apply`, a BIB-built
disk, Secure Boot, AVC parity, password-backed sudo after installation,
or the eventual release commit. Those release-path checks remain open.

## CI ISO proof

Both `.github/workflows/iso-proof.yml` and the companion install
harness (`scripts/iso-install-test.sh`) are merged. Open
**Actions → ISO proof → Run workflow** and select `main`. Leave
`install_test` enabled (the default) to install to a scratch VM disk and
check the installed guest. Disable it to check ISO boot markers only.
Enable `upload_iso` if you need the verified ISO as an Actions artifact
(off by default).

The Ubuntu 24.04 runner builds with rootful Podman and needs at least
30 GiB free. Record the run URL, commit, SHA-256, manifest, QEMU
acceleration, and the highest evidence level reached. Use the
`iso-proof-evidence` artifact for checks and serial logs. A successful
structural check verifies the ISO and its manifest. A boot marker shows
installer media boot evidence. A successful install check adds evidence
from the installed guest. A boot probe that times out without a marker
is **INCONCLUSIVE**. TCG can make Anaconda slow enough to exceed the VM
timeout.

The build manifest keeps `boot_tested=no`. This dispatch does not
publish to GHCR or establish Secure Boot or live GUI installer proof.

**Passed on 2026-12-22, not yet on the release commit.**
[Run 51201791866](https://github.com/chrispan0/oxidation/actions/runs/51201791866) on `c217443` completed every enabled
step: image build, ISO build, checksum and structure check, and the
install check. That last step installs unattended to a scratch disk in
QEMU, boots the disk alone, and requires key-only SSH, systemd as PID 1 in
state `running`, and a booted OSTree deployment. It prints the SELinux mode
without requiring Enforcing, so read the `iso-proof-evidence` artifact
before claiming that. [Run 51190392054](https://github.com/chrispan0/oxidation/actions/runs/51190392054) on `cafbeb2`
passed too. The image and the build scripts can change before the release,
so **a passing run on the exact release commit is still required.** The ISO
is a test artifact with a throwaway key. The run did not publish it.

Earlier runs failed. The first dispatch (run 51127348707, 2026-12-22)
failed in the Build Anaconda ISO step: bootc-image-builder derives the distro from
os-release `ID`+`VERSION_ID` (`oxidation-1.0.0`), which has no entry in
its repository registry, and `ID_LIKE` is not consulted
(osbuild/bootc-image-builder#690). `scripts/build-iso.sh` now passes
the AlmaLinux 10 BaseOS/AppStream/CRB repos via `--force-repo`
(build-time only; `OX_FORCE_REPO_BASE` overrides the mirror).

## qcow2 boot proof

Status: **passed in CI, not yet on the release commit.**
[Run 51230267833](https://github.com/chrispan0/oxidation/actions/runs/51230267833) on `4250336` passed on 2026-12-23 UTC. The
runs before it failed. The proof builds the image and the BIB qcow2, boots a
snapshot in QEMU, and requires key-only SSH as `oxidation`, systemd as PID 1,
and a booted image in `bootc status --json`. systemd must be `running`
unless the run was dispatched with `allow_degraded`, so check
`boot-proof.txt` in the `qcow2-proof-evidence` artifact for the state. The
proof does not check SELinux mode, Cockpit, cloud-init, or a download. **A
passing run on the exact release commit is still required.** The x86_64 builder has
dry-run and SSH key validation coverage in `tests/qcow2-guards.sh`.
Conversion needs rootful Podman, in CI or locally.

In CI, open **Actions → qcow2 proof → Run workflow** on `main`. It runs
`scripts/boot-proof.sh`, which writes `boot-proof.txt` only when every leg
passes. The same script runs locally ([build.md](build.md)). The manual
sequence below does the same work step by step.

On the laptop, from the directory containing this checkout, run in Bash
and stop if any command fails:

```bash
proof_dir=$(mktemp -d)
ssh-keygen -q -t ed25519 -N '' -C oxidation-qcow2-proof -f "$proof_dir/id_ed25519"
scripts/build-image.sh
OX_QCOW2_SSH_PUBKEY_FILE="$proof_dir/id_ed25519.pub" scripts/build-qcow2.sh --dry-run
podman save localhost/oxidation:dev | sudo podman load
sudo env OX_QCOW2_SSH_PUBKEY_FILE="$proof_dir/id_ed25519.pub" scripts/build-qcow2.sh
(cd output/qcow2 && sha256sum -c disk.qcow2.sha256)
cp --reflink=auto output/qcow2/disk.qcow2 "$proof_dir/disk.qcow2"
printf 'Run this assignment in the second terminal: proof_dir=%q\n' "$proof_dir"
OX_SSH_PORT=2222 scripts/boot-test.sh "$proof_dir/disk.qcow2"
```

While QEMU is running, use the printed `proof_dir` assignment in a second
terminal. Once the guest has started, authenticate with the throwaway key
and record the guest state:

```bash
set -o pipefail
ssh -F /dev/null -i "$proof_dir/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$proof_dir/known_hosts" \
  -p 2222 oxidation@127.0.0.1 \
  'id -un && sudo -n bootc status && getenforce && systemctl --failed --no-pager' \
  2>&1 | tee "$proof_dir/guest-proof.log"
```

Review the log for login as `oxidation`, the expected bootc deployment,
SELinux mode, and failed units. Quit QEMU with Ctrl-A then `x`. The boot
uses a copy to preserve the builder's checksummed disk. Keep the private
key local and dispose of it and the VM copy after the proof. The embedded
public key makes the built image a test artifact. Keep it out of releases.

The build script now refuses a wrong-arch image, an image older than
24h (`--allow-stale` overrides), and an image whose Created time is in
the future (no override), and writes
`output/qcow2/disk.qcow2.sha256` plus `manifest.txt` with
`boot_tested=no`. With the opt-in key, the manifest also records
`ssh_key_embedded=yes`, `ssh_key_fingerprint`, and an artifact warning.
Update the boot test status only after reviewing the authenticated guest
evidence. The release gate still requires proof from a fresh download.

Remaining gaps: `bootc-image-builder` defaults to a digest-pinned
builder (the same digest CI uses); an unpinned
`BOOTC_IMAGE_BUILDER_IMAGE` override is refused for real builds. The default qcow2 build creates `oxidation` in
`wheel` with no password or SSH key. Its login path still requires proof
with external key provisioning. ARM64 qcow2 has guards and still needs
a scripted AAVMF boot test.

## GHCR + Docker Hub signed release

First-publish checklist: [publish-readiness.md](publish-readiness.md).

Chris approved publishing `v1.0.0`, the first public release, to both
GHCR and Docker Hub on 2026-12-22, conditional on passing the applicable
pre-publish proofs and confirming reviewer protection. **Nothing is
published yet.** Docker Hub configuration metadata was verified on
2026-12-23 UTC as recorded above, but publishing remains unproven.

The publish workflow exists and its
decision logic is tested (`scripts/publish-gate-check.sh`,
`tests/publish-gate-check.sh`): forks/PRs forced dry, only exact
`dry_run=false` publishes, publish dispatch only from `main` or a
`vX.Y.Z[-prerelease]` tag, other `v*` tags refused.
For a tag push or publish dispatch from a tag, the gate resolves the
named tag to a commit, requires it to match the event and checkout
commit, and requires that commit to be reachable from the checkout's
`refs/remotes/origin/main`. If Git cannot verify any of these checks,
the gate refuses the publish. This is a static gate verified with local
Git fixtures. This change dispatched no workflow and published no image.

### GHCR dry-run pre-dispatch checklist

- Review the exact `main` commit intended for the later run. The
  workflow uses the repository root as the Podman build context.
  Confirm all seven context COPY sources are tracked at that commit
  and included by `.containerignore`: `Cargo.toml`, `Cargo.lock`,
  `crates/`, `installer/oxidation.ks.in`, `installer/gui/index.html`,
  `rootfs/`, and `selinux/`. The stage COPY reads `/out/` produced by
  the builder stage.
- Run `tests/publish-gate-check.sh`, `tests/rechunk-publish-check.sh`,
  `scripts/rechunk-publish-check.sh`, and `tests/sbom-verify.sh` on
  that revision. Expect every test to pass and the static audit to
  report `integration state: WIRED-DRY-RUN` with zero failures.
- Review the planned inputs in **Publish image (GHCR, Docker Hub, cosign, SBOM)**.
  Select `main`, keep `dry_run` checked, and leave `rechunk_dry_run`
  unchecked for the baseline run. The optional rechunk audit requires
  both a manual opt-in and a resolved dry run.

Capture this evidence from the later authorized run:

| Check | Expected evidence |
| --- | --- |
| Gate | Logs show `publish=false` and `tags=main latest sha-<first 12 characters of the run SHA>`. The **Dry run (build, SBOM; nothing pushed or signed)** job runs. |
| Build and smoke | **Build bootc image** succeeds. **Image is a bootc image, lint, and smoke** logs `containers.bootc=1` and succeeds through `bootc container lint`, `oxctl status`, `oxpkg list`, and the `/usr/lib/os-release` read with `ID="oxidation"`. The rechunk audit is skipped for the baseline inputs. |
| SBOM | **Generate SPDX SBOM** logs `SBOM verify OK: sbom.spdx.json:` and `SBOM generated for image ID <id>`. **Upload SBOM artifact** succeeds and the artifact `oxidation-sbom-<full run SHA>` contains `sbom.spdx.json`. |
| Publish isolation | **Build, SBOM, push, sign, attest GHCR + Docker Hub (publish only)** is skipped. GHCR/Docker Hub login, push, signing, attestations, and tag promotion are confined to that job, and no Docker Hub configuration is needed or read. The dry-run job reports a successful `cosign version` tool check. |
| Summary | The run succeeds. The **Dry run (nothing pushed or signed)** summary records `Job status: success`, the same built image ID, and the SBOM artifact name. Record the run URL and full commit SHA with the evidence. |

The local checks establish workflow wiring and fixture behavior. Runner
build, smoke, real SBOM generation and upload still need evidence on the
exact release commit, regardless of historical dry-run results. Systemd remains PID 1 in the shipped image. `oxidation-init` is a
prototype.

Exact blockers, in order:

1. Final dry run on the exact release commit, with the checklist
   evidence above recorded. The first attempt (run 50847993674) failed
   on the missing `installer/gui/index.html` COPY.
   [Run 51127286347](https://github.com/chrispan0/oxidation/actions/runs/51127286347) succeeded on 2026-12-22 on
   `e0370f7`, with the SBOM uploaded and the publish job skipped. That
   does not cover a later release commit.
2. Docker Hub mirror runtime proof remains open. On 2026-12-23 UTC,
   read-only API checks confirmed namespace `cpan0` and the environment
   secret names `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN`, without reading
   secret values. The 2026-12-22 maintainer report described a Repo Read &
   Write token, but metadata cannot verify those permissions or credentials.
   A publish without all three settings fails before building rather than
   going GHCR-only. See `docs/supply-chain.md`, "Docker Hub mirror setup".
3. Reviewer configuration was verified on 2026-12-23 UTC: `ghcr-release`
   requires `chrispan0`, with `prevent_self_review=false`, and selected
   deployment branch `main` and tag `v*`. Administrator bypass is allowed.
   This replaces the earlier unverified reviewer-setup claim, not the
   requirement for approval of an eligible publish job. Dry runs skip that
   job. See `docs/supply-chain.md` under "Publish gate: `ghcr-release`
   environment reviewers". The ancestry check applies when the tagged
   revision runs the updated gate script.
4. Record the passing release-candidate proofs, including local bootc
   upgrade and rollback, before pushing the signed `v1.0.0` tag.
   The approved publish pushes the same digest to GHCR and Docker Hub
   and signs, attests, and verifies both.
   Afterwards, link the GHCR package to the repo, set both the GHCR
   package and the Docker Hub repository public by hand; the
   workflow cannot do those steps.
5. Actions are commit-SHA-pinned with the resolved tag/branch kept as
   a comment, and `tests/action-pins.sh` (wired into CI, scans `.yml`,
   `.yaml`, and composite actions, requires `docker://` digests) refuses
   a tag/branch pin creeping back; `tests/action-pins-negative.sh`
   proves it rejects bad pins. Pins still need deliberate bumps;
   Dependabot proposes weekly grouped bump PRs for review; no auto-merge.
6. Host-side enforcement is not done: no `bootc` signature policy
   makes an installed host accept only images signed by this
   workflow, so verification is manual (`docs/supply-chain.md`).
7. A signed image still needs an upgrade-and-rollback test on the
   real bootc path before it is a release, per beta-readiness phase 3.
8. A passing `tests/rechunk-publish-check.sh` proves only static workflow
   shape, not a publish.

## Secure Boot / UKI

Status: **production public certificate published, nothing signed with
it.** Commit `baed40f` adds `brand/secure-boot/oxidation-sb.crt` (PEM) and
`oxidation-sb.der` (DER). They are the same certificate, valid from
2026-12-23 to 2029-12-22 UTC. Its SHA-256 fingerprint is in
[secure-boot.md](secure-boot.md). The commit proves that a public
certificate exists. It does not show that any image, kernel, module, or
UKI is signed with the matching key, or that Oxidation boots under Secure
Boot.

What has been tested used disposable keys: a throwaway-signed UKI booted under OVMF with the key enrolled in a
VARS copy, and shim rejected a disposable signer with an empty MOK
list (`docs/secure-boot.md`, recorded test). Guard tooling runs on
push/PR and manual dispatch, dry-run only, no secrets.

Exact blockers:

1. Custody evidence for the key is incomplete. The maintainer records that
   it was generated on 2026-12-22 without the witness, hardware token, and
   rehearsal the [runbook](key-custody-runbook.md) asks for. No restore
   test of the encrypted backup is recorded. Do that test before anyone
   enrolls the certificate.
2. Positive MOK case unproven: shim booting a UKI once its key is
   enrolled via MokManager, in QEMU and then on real hardware.
3. EL10 package names for `systemd-ukify`, `sbsigntools`, `pesign`,
   `mokutil` inside the bootc image unconfirmed, and where UKI
   assembly happens (in-image, CI, or bootc-image-builder) undecided.
4. Bootloader story for per-deployment UKIs (GRUB chainload vs
   systemd-boot, A/B entries) undecided.
5. Production Secure Boot signing takes place offline under the
   [signing station rules](key-custody-runbook.md#10-signing-station-rules).

## Custom kernel

Status: **prototype pipeline only; shipped kernel is stock AlmaLinux
10** (no `CONFIG_RUST`, so no Rust module builds or loads against
it). [Run 51229997537](https://github.com/chrispan0/oxidation/actions/runs/51229997537) on `35a0386` passed on
2026-12-23 UTC. It verified the tarball checksum, passed the config audit,
built the full upstream 6.12 kernel from `defconfig` plus the Oxidation
fragment, and built the `oxidation-hello` Rust module against it. That is a
compile result: the kernel was not booted and the module was not loaded.
An earlier success (run 50848101882) hid a failed config audit and proves
less than it reported ([kernel.md](kernel.md#build-flow-manual-prototype)).
Artifacts are unsigned experiment output
(`signing=disabled-unsigned`, `secure_boot=not-enrolled`,
`module_loaded=not-tested`).

Static readiness is **READY** with 80 pass, 0 warn, 0 fail.
`scripts/kernel-ci-readiness.sh --strict` exits 0. The prototype
verifies `sha256sums.asc` with the pinned kernel.org autosigner
(mirror-vs-master checksum integrity, distinct from developer tarball
signatures), pins the LLVM 18 major, and checks for 24 GiB free before a
full build. Non-LLVM apt dependencies float within Ubuntu 24.04's signed
archive.

Exact blockers:

1. The prototype kernel has not been booted and the module has not been
   loaded, in a VM or anywhere else.
2. No EL10-source tree or Alma base config: the prototype proves
   toolchain shape, not a shippable kernel. A release config must
   pass `scripts/kernel-config-audit.sh --strict`.
3. Module signing needs a key the custom kernel trusts
   (`CONFIG_MODULE_SIG` with an enrolled key) plus the Secure Boot
   story above; neither exists.
4. Owning the kernel means owning its update stream (weekly tracking,
   security rebuilds, VM boot test, rollback kernel) per
   `docs/kernel.md`; if that cannot be staffed, staying on the stock
   kernel is the correct move.

## What "ready" means

Gate B closes when: qcow2 boots from a fresh download with SSH and
`bootc status` recorded, the GHCR image and its Docker Hub mirror
are published at the same digest and signed in both registries with
verification steps a stranger can follow, the Secure Boot chain is
proven with the real key path, and the kernel claims match whichever
kernel actually ships. Until then: pre-release, no download claim,
no Secure Boot claim, no Rust-kernel claim.
