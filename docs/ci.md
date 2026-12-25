# Continuous integration

What runs on GitHub Actions, what is a hard gate, and what should be
required before a change lands on `main`. Every third-party action is
pinned to a full commit SHA with a version comment;
`tests/action-pins.sh` (run by the CI ShellCheck job) fails on an
unpinned `uses:`. Dependabot proposes weekly grouped minor/patch
updates for GitHub Actions and Cargo (`.github/dependabot.yml`).

## Workflows

| Workflow | File | Runs on | Gate or report |
|---|---|---|---|
| CI | `ci.yml` | push to `main`, every PR, manual | **Hard gate.** Rust fmt/clippy/build/test/smoke, ShellCheck, docs link and overclaim check (`scripts/docs-check.sh`), workflow and guard tests |
| Security scans | `security.yml` | push to `main` (relevant paths), PR (relevant paths), weekly, manual | cargo-audit is a **hard gate** and the only PR job; CodeQL runs on main/weekly/manual and uploads to the Security tab; Trivy/Grype image CVEs are **report-first** (see [security-scans.md](security-scans.md)) |
| OpenSSF Scorecard | `scorecard.yml` | push to `main`, weekly, branch-protection changes | Publishes the score; a rejected publish fails the run |
| Bootc image | `image.yml` | push to `main` (image paths), PR (image-definition paths only), nightly, manual | Builds both arches and runs `bootc container lint`; the image is never pushed, main publishes a GHCR layer-cache tag |
| Website | `pages.yml` | push to `main` touching `site/**`, manual | Deploys oxidation.me to GitHub Pages |
| Pure alpha artifacts | `pure-alpha-artifacts.yml` | manual (dry-run by default) | Builds the static-musl Pure rootfs plus keyless qcow2/ISO from the pinned EL10 kernel donor ([pure-kernel-donor.md](pure-kernel-donor.md)), SBOM, manifest + keyless gate; signing (cosign keyless, SBOM attestation, provenance) only on `dry_run=false` from `main`/`v2*` behind the `pure-alpha` environment. Never creates a release ([pure-signed-artifacts.md](pure-signed-artifacts.md)) |
| Publish image | `publish.yml` | `v*` tags, manual (dry-run by default) | Builds, SBOMs, pushes, cosign-signs and attests GHCR + Docker Hub. Manual runs do nothing public unless publish is chosen |
| Beta ISO / ISO proof / qcow2 proof | `beta-iso.yml`, `iso-proof.yml`, `qcow2-proof.yml` | manual | Build and boot-test disk images in QEMU; artifacts only, proof disks embed a throwaway key and must never be published |
| qcow2 keyless | `qcow2-keyless.yml` | manual | Builds the keyless release-candidate qcow2; artifact only, attaching it to a release is a separate checked step |
| Secure Boot tooling / QEMU test | `secure-boot.yml`, `secure-boot-qemu.yml` | relevant paths, manual | Dry-run tooling checks; no signing, no secrets |
| Kernel (Rust prototype) | `kernel.yml` | relevant paths, manual | Prototype fragment/module checks; the shipped kernel is the stock AlmaLinux kernel |

## Required checks (branch protection)

`main` currently has **no branch protection and no ruleset** (checked
2026-12-24), which is one of the OpenSSF Scorecard zeros. That is a
deliberate single-maintainer trade-off while the swarm pushes signed
commits directly, not an oversight to fix silently: turning protection
on changes how every contributor lands work, so it needs the
maintainer's explicit go-ahead.

When it is turned on, require these checks on `main` (exact job names
as GitHub reports them):

- `Rust (fmt, clippy, build, test, smoke)` (CI)
- `ShellCheck` (CI)
- `cargo audit (RustSec)` (Security scans)
- `Podman bootc image build (no push, amd64)` and the `arm64` twin
  (Bootc image), at least for image-path changes

Do not require the report-first image CVE scans, Scorecard, or the
manual proof workflows: a red check nobody can act on teaches people
to ignore red checks. Signed commits should also be required, since
that is already the convention (see
[CONTRIBUTING.md](../CONTRIBUTING.md)).

## Checking health

```sh
gh run list --branch main --limit 12
gh run list --workflow ci.yml --limit 5
```

A cancelled run on a superseded commit is normal (CI cancels
in-progress runs per ref; security scans cancel superseded PR runs but
deliberately never cancel push/schedule runs, because the image scan
is long). A failure on the current `main` head is not: fix it or say
plainly in the commit that follows why it is expected.

## Timings and the under-5-minute PR gate (2026-12-24)

Measured with the GitHub API over the last 100 runs that day, success
medians. The repo is public, so standard-runner minutes are free; the
cost being cut is wall clock, not money. Queue time was zero except
one Pages run.

| Workflow | Before | What set it |
|---|---|---|
| CI (PR/push) | 2.2m | Shell guard tests serial, 117s; Rust job about 50s |
| Security scans (PR) | 4.6m | CodeQL rust analyze, 235s |
| Security scans (push) | 17.6m | Image build plus Trivy/Grype/SBOM |
| Bootc image (PR/push) | 12.5m | One `podman build` step, 730s, both arches |
| Fuzz parsers | 1.7m | 60s fuzz budget per target, five targets in parallel |
| Scorecard / Website | 0.6m / 0.4m | Already cheap |
| Beta ISO / ISO proof / qcow2 / Publish | 21m / 18-25m / 14-15m / 15m | Manual or tag only, already off the PR path |

Trunk-based split for 2.0 Bronze: a crates-only PR gates on CI
(parallel guard tests), fuzz and cargo-audit, target under 5 minutes
wall clock. The image build and CodeQL run on the push to `main`
(image also nightly), so a break they catch is fix-forward on main
minutes after landing. A PR that changes the image definition
(Containerfile, rootfs, selinux, installer) still builds the image on
the PR. Pure milestone gates use the same numbers: fast gate under
5m, main gate about 13m (image) to 18m (security push), release gate
manual ISO/qcow2/publish at 15-25m each.

Layer cache: `image.yml` on main publishes
`ghcr.io/chrispan0/oxidation-buildcache-<arch>`; PR, nightly and
security-scan builds read it. Only main writes it, so a PR cannot
poison the cache. It is feature-detected: the ubuntu-24.04 runner
podman may not support `--cache-from`, in which case builds are cold
exactly as before. The Containerfile also splits the self-built Rust
tools into their own stage, copies builder outputs after the dnf
layer, and uses cargo cache mounts, so persistent builders (laptop,
BITSoc) reuse registry, target and layer state between builds.

## Self-hosted runners: evaluated, not adopted

No persistent self-hosted runner. The repo is public, so a runner that
executes `pull_request` workflows would run fork code on Chris's
hardware; the BITSoc account also has sudo and docker group access,
so a compromise there is a root compromise, and its root disk is
nearly full (storage would have to live on `/data`). ptasvr carries
Home Assistant and cameras and stays out of CI entirely. The safe
shape, if wall clock ever needs it, is an ephemeral runner on BITSoc
under a dedicated unprivileged user, storage on `/data`, labels
`[self-hosted, bitsoc-ephemeral]`, reachable only from
`workflow_dispatch` or push-to-main jobs, no secrets, one job then
deregister. Until then GitHub-hosted runners plus the layer cache
are the plan; sccache and mold were also evaluated and skipped,
because the Rust job is about 50s with rust-cache hits and link time
is not the bottleneck.
