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
| Security scans | `security.yml` | push to `main` (relevant paths), PR (relevant paths), weekly, manual | cargo-audit is a **hard gate**; CodeQL uploads to the Security tab; Trivy/Grype image CVEs are **report-first** (see [security-scans.md](security-scans.md)) |
| OpenSSF Scorecard | `scorecard.yml` | push to `main`, weekly, branch-protection changes | Publishes the score; a rejected publish fails the run |
| Bootc image | `image.yml` | push to `main` (image paths), PR, manual | Builds the image and runs `bootc container lint`; never pushes |
| Website | `pages.yml` | push to `main` touching `site/**`, manual | Deploys oxidation.me to GitHub Pages |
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
in-progress runs per ref; security scans deliberately do not, because
the image scan is long). A failure on the current `main` head is not:
fix it or say plainly in the commit that follows why it is expected.
