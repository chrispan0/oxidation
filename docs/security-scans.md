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
| Grype | SPDX SBOM of the built bootc image | Report-first |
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

Until the first runs complete and triage, **no claim is made that the
image is CVE-clean**. A scanner finding nothing is also not proof of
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

## First results (2026-12-24)

First completed runs on `main`, published warts and all:

- **cargo-audit: clean.** No RustSec advisories against `Cargo.lock`.
  Dependabot alerts and automated security fixes were also enabled on
  the repo the same day (they were off); zero open alerts at enable
  time.
- **CodeQL: 32 alerts, triaged.** 31 were `rust/cleartext-logging` of
  the *username* in installer/firstboot plan output shown to the
  operator who typed it. The password hash is redacted in that output
  (there is a test for it), so those were dismissed as false
  positives with that reason recorded on each alert. One was
  `rust/log-injection` in the telemetry receiver: the raw `--listen`
  string was printed in the startup log line. Fixed by parsing it as
  a socket address before printing; a bad value now logs a fixed
  string.
- **OpenSSF Scorecard: 6.1/10**, published at
  <https://scorecard.dev/viewer/?uri=github.com/chrispan0/oxidation>.
  Perfect 10s include pinned dependencies, token permissions, SAST,
  CI tests, security policy, and vulnerabilities. Zeros, honestly:
  branch protection (not enabled on `main`), code review (single
  maintainer, direct signed pushes), fuzzing (none yet), signed
  releases (images are cosign-signed, but release assets carry no
  signature/provenance files Scorecard recognizes), CII Best
  Practices badge (not applied for), and maintained (repo is under
  90 days old). Contributors scores 3. The first run actually failed
  to publish (a mispinned CodeQL action) while reporting green; that
  is fixed and a rejected publish now fails the workflow.
- **Grype on the image SBOM: 11,134 matches, mostly noise.** 10,932
  were the EL10 kernel matched against upstream kernel CVEs by
  version, ignoring AlmaLinux backports. That rule is now ignored in
  `.grype.yaml` with the reasoning written in the file; kernel CVEs
  are tracked via AlmaLinux errata ([cve-process.md](cve-process.md))
  and Trivy still scans the kernel with RHEL-family data. The
  remaining 202 matches (5 critical, 117 high, 62 medium, 18 low by
  CVSS band) are mostly Go stdlib/modules inside upstream EL10
  binaries (podman and friends) and Python libraries (urllib3,
  setuptools, oauthlib) from the base. Those are real upstream
  exposure to triage under the rule above, not Oxidation code, and
  they are why this page does not claim the image is CVE-clean.
- **Trivy: first run failed to scan** (OCI archive where a Docker
  tar was expected). Fixed to export a Docker archive. Its first
  real scan of the same image found 41 matches (20 high, 18 medium,
  3 low, no critical), almost all Go modules inside upstream EL10
  binaries such as podman (`golang.org/x/net`, gRPC, go-jose). The
  two scanners disagree in count because Grype also matches Go
  stdlib and Python libraries that Trivy reports differently; both
  result sets are in the Security tab, and neither is hidden.
