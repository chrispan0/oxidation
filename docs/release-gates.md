# Release gates: kernel, Secure Boot, GHCR, qcow2

Audit snapshot, 2026-12-21. This is the exact-blocker list behind
Gate B in [marketing/launch-gates.md](marketing/launch-gates.md) and
phases 1, 3, and 4 in [beta-readiness.md](beta-readiness.md). Nothing
here is dispatched, published, signed, or boot-proven by writing it
down; each gate closes only when its proof exists.

## qcow2 boot proof

Status: **not built, not boot-tested.** Dry-run guards exist
(`scripts/build-qcow2.sh --dry-run`, `tests/qcow2-guards.sh`); the
real conversion needs rootful podman.

Exact next step (Chris, on the laptop, from `~/Oxidation`):

```sh
scripts/build-image.sh
podman save localhost/oxidation:dev | sudo podman load
sudo scripts/build-qcow2.sh
scripts/boot-test.sh   # QEMU, SSH on localhost:2222
```

The build script now refuses a wrong-arch image and an image older
than 24h (`--allow-stale` overrides), and writes
`output/qcow2/disk.qcow2.sha256` plus `manifest.txt` with
`boot_tested=no`. The gate closes when the booted guest answers SSH,
`bootc status` is sane, SELinux mode and failed units are recorded,
and the manifest is updated from that evidence, not from the build.

Remaining gaps: `bootc-image-builder` defaults to an unpinned
`:latest` (override with `BOOTC_IMAGE_BUILDER_IMAGE=<image>@sha256:<digest>`
and record the digest); the generated `config.toml` creates user
`oxidation` in `wheel` with no password or SSH key, so login on the
booted image depends on cloud-init/key injection that the boot test
must prove; ARM64 qcow2 has guards but no scripted AAVMF boot test.

## GHCR signed release

Status: **nothing published.** The publish workflow exists and its
decision logic is tested (`scripts/publish-gate-check.sh`,
`tests/publish-gate-check.sh`): forks/PRs forced dry, only exact
`dry_run=false` publishes, publish dispatch only from `main` or a
`vX.Y.Z[-prerelease]` tag, other `v*` tags refused.

Exact blockers, in order:

1. Dry-run dispatch re-run on `main` with `dry_run` checked and
   `rechunk_dry_run` unchecked (the first attempt failed on a missing
   `installer/gui/index.html` COPY, since fixed; the re-dispatch has
   not happened). Expected: green run, "Dry run" summary, SBOM
   artifact, no GHCR package.
2. First real publish is a deliberate `vX.Y.Z` tag or a
   `dry_run=false` dispatch from `main`. Afterwards, link the GHCR
   package to the repo and set visibility public by hand; the
   workflow token cannot do that step.
3. No GitHub Environment with required reviewers gates the publish
   job yet, so a tag push publishes without a second human check.
   Configuring that environment is a repo-settings decision.
4. Actions are tag-pinned (`actions/checkout@v4`,
   `sigstore/cosign-installer@v3`, `anchore/sbom-action/download-syft@v0`,
   `actions/attest-build-provenance@v2`), not commit-SHA-pinned.
   Acceptable for a dry run, a blocker for calling the supply chain
   hardened.
5. Host-side enforcement is not done: no `bootc` signature policy
   makes an installed host accept only images signed by this
   workflow, so verification is manual (`docs/supply-chain.md`).
6. A signed image still needs an upgrade-and-rollback test on the
   real bootc path before it is a release, per beta-readiness phase 3.

## Secure Boot / UKI

Status: **disposable-key mechanics proven, no production key.**
A throwaway-signed UKI booted under OVMF with the key enrolled in a
VARS copy, and shim rejected a disposable signer with an empty MOK
list (`docs/secure-boot.md`, recorded test). Guard tooling runs on
push/PR and manual dispatch, dry-run only, no secrets.

Exact blockers:

1. Production key custody decision: offline generation (RSA-3072),
   private key only on a PKCS#11 token/HSM or encrypted offline media
   in two places, succession documented. Until then there is no key
   to sign with, by design.
2. Positive MOK case unproven: shim booting a UKI once its key is
   enrolled via MokManager, in QEMU and then on real hardware.
3. EL10 package names for `systemd-ukify`, `sbsigntools`, `pesign`,
   `mokutil` inside the bootc image unconfirmed, and where UKI
   assembly happens (in-image, CI, or bootc-image-builder) undecided.
4. Bootloader story for per-deployment UKIs (GRUB chainload vs
   systemd-boot, A/B entries) undecided.
5. Any future CI signing job must be environment-gated with required
   reviewers and never triggerable by PRs or tags alone; that job
   does not exist yet and must not be improvised.

## Custom kernel

Status: **prototype pipeline only; shipped kernel is stock AlmaLinux
10** (no `CONFIG_RUST`, so no Rust module builds or loads against
it). The first prototype dispatch succeeded 2026-12-21 (run
50848003965, `prototype=true`, no full build): tarball checksum,
pinned rustc 1.78.0/bindgen 0.65.1, `rustavailable`, fragment merge,
and config audit proven against upstream 6.12 + `defconfig`.
Artifacts are unsigned experiment output
(`signing=disabled-unsigned`, `secure_boot=not-enrolled`,
`module_loaded=not-tested`).

Exact blockers:

1. `full_build=true` run not yet proven, so no built `.ko` exists;
   without a full build the module step is expected to fail.
2. `sha256sums.asc` is checksum-checked but not GPG-signature-verified
   in CI; apt build deps and actions are unpinned (LLVM can drift).
   `scripts/kernel-ci-readiness.sh --strict` fails on these warnings
   and must pass before any release-kernel claim.
3. No EL10-source tree or Alma base config: the prototype proves
   toolchain shape, not a shippable kernel. A release config must
   pass `scripts/kernel-config-audit.sh --strict`.
4. Module signing needs a key the custom kernel trusts
   (`CONFIG_MODULE_SIG` with an enrolled key) plus the Secure Boot
   story above; neither exists.
5. Owning the kernel means owning its update stream (weekly tracking,
   security rebuilds, VM boot test, rollback kernel) per
   `docs/kernel.md`; if that cannot be staffed, staying on the stock
   kernel is the correct move.

## What "ready" means

Gate B closes when: qcow2 boots from a fresh download with SSH and
`bootc status` recorded, GHCR image is published and signed with
verification steps a stranger can follow, the Secure Boot chain is
proven with the real key path, and the kernel claims match whichever
kernel actually ships. Until then: pre-release, no download claim,
no Secure Boot claim, no Rust-kernel claim.
