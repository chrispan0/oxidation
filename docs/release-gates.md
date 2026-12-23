# Release gates: kernel, Secure Boot, GHCR + Docker Hub, qcow2, ISO

Audit snapshot, 2026-12-21, re-reviewed in wave24 at `6a3eeda`
(guards and docs only; no gate below was run, dispatched, or closed by
that review). This is the exact-blocker list behind
Gate B in [marketing/launch-gates.md](marketing/launch-gates.md) and
phases 1, 3, and 4 in [beta-readiness.md](beta-readiness.md). Nothing
here is dispatched, published, signed, or boot-proven by writing it
down; each gate closes only when its proof exists.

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

First dispatch (run 51127348707, 2026-12-22) failed in the Build
Anaconda ISO step: bootc-image-builder derives the distro from
os-release `ID`+`VERSION_ID` (`oxidation-10.3`), which has no entry in
its repository registry, and `ID_LIKE` is not consulted
(osbuild/bootc-image-builder#690). `scripts/build-iso.sh` now passes
the AlmaLinux 10 BaseOS/AppStream/CRB repos via `--force-repo`
(build-time only; `OX_FORCE_REPO_BASE` overrides the mirror). The gate
stays open until a re-dispatch on current `main` succeeds.

## qcow2 boot proof

Status: **not built, not boot-proven.** The x86_64 builder has dry-run
and SSH key validation coverage in `tests/qcow2-guards.sh`. Conversion
still needs rootful Podman.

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
published yet.** Docker Hub setup is maintainer-reported and unverified.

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
build, smoke, real SBOM generation and upload still need the signed-off
run. Systemd remains PID 1 in the shipped image. `oxidation-init` is a
prototype.

Exact blockers, in order:

1. Final dry run on the exact release commit, with the checklist
   evidence above recorded. The first attempt failed on the missing
   `installer/gui/index.html` COPY; a later dry run succeeded on
   2026-12-22 (maintainer-reported, run URL and commit not recorded
   here) and the publish job was skipped. That does not cover a
   later release commit.
2. Docker Hub mirror configuration check: namespace `cpan0`. The
   maintainer reports (2026-12-22) a Repo Read & Write token stored as
   `ghcr-release` environment secret(s). Confirm by name, not value,
   `DOCKERHUB_NAMESPACE` (variable) plus `DOCKERHUB_USERNAME` /
   `DOCKERHUB_TOKEN` (secrets); no run has proven them. A publish
   without all three fails before building rather than going
   GHCR-only. Steps: `docs/supply-chain.md`, "Docker Hub mirror setup".
3. The publish job names the `ghcr-release` GitHub Environment
   (wave28), but required reviewers on it are not verified; without
   them an eligible tag push publishes with no human approval.
   Do not push a release tag or dispatch a publish run until this
   step is verified; reviewer setup is a pre-publish gate, not
   post-publish cleanup. Before the first publish, confirm in repo
   Settings > Environments that `ghcr-release` has required reviewers (and optionally
   restrict deployment branches/tags to `main` and `v*`); if the
   environment does not exist when a publish first runs, GitHub
   auto-creates it unprotected. Dry runs never start the publish
   job, so they never create it. Exact click-by-click setup,
   including why Prevent self-review stays off with a single
   reviewer, is in `docs/supply-chain.md` under "Publish gate:
   `ghcr-release` environment reviewers". The ancestry check applies when
   the tagged revision runs the updated gate script.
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
8. `tests/rechunk-publish-check.sh` was failing at `6a3eeda` because it
   grepped `publish.yml` for decision strings that moved into
   `scripts/publish-gate-check.sh`; it now checks the workflow calls the
   gate and the gate keeps its rules. A passing run still proves only
   static workflow shape, not a publish.

## Secure Boot / UKI

Status: **disposable-key mechanics proven, no production key.**
A throwaway-signed UKI booted under OVMF with the key enrolled in a
VARS copy, and shim rejected a disposable signer with an empty MOK
list (`docs/secure-boot.md`, recorded test). Guard tooling runs on
push/PR and manual dispatch, dry-run only, no secrets.

Exact blockers:

1. Chris approved offline Secure Boot signing and an encrypted backup
   in 1Password. The [custody ceremony](key-custody-runbook.md#6-offline-ceremony)
   still needs approval and rehearsal. Chris must be present for
   production key generation and the 1Password save.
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
it). The first prototype dispatch succeeded 2026-12-21 (run
50848101882, `prototype=true`, no full build): tarball checksum,
pinned rustc 1.78.0/bindgen 0.65.1, `rustavailable`, fragment merge,
and config audit proven against upstream 6.12 + `defconfig`.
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

1. `full_build=true` run not yet proven, so no built `.ko` exists;
   without a full build the module step is expected to fail.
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
