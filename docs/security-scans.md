# Security scans: what runs, where results live, what is not claimed

Added 2026-12-24 after the r/selfhosted 1.1 post. The fair questions
there were: do you have security scans, and where are the Debian
benchmarks? This page answers the first one plainly. Benchmarks are
in [benchmarks.md](benchmarks.md), including the Debian comparison
plan that has not run yet.

## What already existed before this

- Container images are cosign-signed (keyless, GitHub OIDC) with an
  SPDX SBOM attestation (Syft) and build provenance, verified in both
  GHCR and Docker Hub before release tags move
  ([supply-chain.md](supply-chain.md)).
- CI gates: `cargo fmt`, clippy with warnings denied, workspace tests,
  ShellCheck, a secrets-pattern tripwire and config checks in
  `tests/security-config.sh`, and every GitHub Action pinned to a full
  commit SHA (`tests/action-pins.sh`).
- GitHub secret scanning and push protection are enabled on the repo.
- SELinux enforcing, key-only SSH, firewalld ssh+cockpit only
  ([security.md](security.md)).

None of that is a vulnerability scan. Signing proves the image is the
one CI built; it does not prove the packages inside are patched.

## What runs now

`.github/workflows/security.yml`, on relevant pushes and PRs, weekly,
and on demand:

| Scanner | Target | Gate or report |
|---|---|---|
| CodeQL (security-extended) | Rust, GitHub Actions, JavaScript/TypeScript, Python source | Report to Security tab |
| cargo-audit (RustSec) | `Cargo.lock` dependency tree | **Fails** on known-vulnerable crates |
| Grype | Built bootc image, fixable findings only | Report-first |
| Trivy | The built image archive, HIGH/CRITICAL | Report-first |

`.github/workflows/scorecard.yml`, on push to main and weekly:

| Scanner | Target | Gate or report |
|---|---|---|
| OpenSSF Scorecard | Repo supply-chain posture (pinning, branch protection, signed releases, and similar) | Published score + SARIF |

Dependabot also watches GitHub Actions pins and Cargo dependencies
weekly (`.github/dependabot.yml`).

## Where to see results

- GitHub Security tab, Code scanning alerts: CodeQL, Trivy, Grype and
  Scorecard SARIF, each under its own category.
- Workflow artifacts: `oxidation-security-scan-<sha>` holds the SBOM
  and SARIF files from that exact commit.
- Scorecard viewer:
  <https://scorecard.dev/viewer/?uri=github.com/chrispan0/oxidation>
  (populates after the first published run on main).

## Why image CVEs are report-first, for now

The image is mostly upstream EL10 packages. Some weeks those carry
known CVEs with no fix released yet, and failing every build until
AlmaLinux ships a fix would train everyone to ignore a red workflow.
So the rule is:

1. Every HIGH/CRITICAL finding gets triaged: fixed upstream (rebuild
   and re-release), not reachable in Oxidation's configuration
   (documented here or in the alert), or accepted with a reason.
2. A fixable HIGH/CRITICAL in a package Oxidation adds on top of the
   base blocks the next release.
3. Once two consecutive weekly scans triage clean under that rule,
   Trivy/Grype become a hard gate (`exit-code: 1` / `fail-build: true`)
   and this page gets updated in the same commit.

First runs, 2026-12-24: cargo-audit passed; CodeQL raised 32 Rust
alerts, 31 of them cleartext-logging on usernames written to
installer/first-boot config (not passwords; triage pending, alerts
left open rather than bulk-dismissed) and one log-injection alert
since fixed. OpenSSF Scorecard published 6.1; the zero scores are
branch protection, code review, fuzzing, best-practices badge, and
repo age under 90 days. Grype against the SBOM produced 11,134
alerts, mostly kernel CVEs already backported in EL, so Grype now
scans the image distro-aware with fixable findings only; Trivy
initially failed on the OCI archive format and now scans the loaded
image. **No claim is made that the image is CVE-clean** until the
image-scan results triage under the rule above. A scanner finding nothing is also not proof of
safety; it is one check among the ones in
[security.md](security.md).

## What is still missing

- No independent security audit. Scanners are not an audit.
- Update signature policy is not enforced on the host yet, so staged
  updates trust the registry reference the host follows
  ([security.md](security.md)).
- Secure Boot on physical hardware and MokManager enrollment are
  untested.
- No fuzzing of the Rust daemons yet; that is a candidate next step
  after scan triage is routine.
