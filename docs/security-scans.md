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
- Fuzzing was missing until 2026-12-24; cargo-fuzz targets for the
  untrusted-input parsers now run in CI (see triage update below).
  Short smoke budgets, not a safety proof.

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
  string. A second instance of the same rule, in a receiver test
  printing the raw network response on assert failure, was still
  open on 2026-12-24 and is fixed in the security branch (static
  assert message); it closes on the next CodeQL rescan of `main`.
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


## Triage update (2026-12-24, security branch)

Open code-scanning alerts counted from the GitHub API on 2026-12-24:
**249 total** - Grype 202, Trivy 41, Scorecard 5, CodeQL 1.
Dependabot: 0 open. Secret scanning: 0 open, push protection on.
The image is not CVE-clean and is not claimed to be.

Deduped, Grype 202 alerts are 98 unique rules and Trivy 41 are 26:
the same Go module embedded in six EL10 binaries is six alerts, and
Trivy additionally counts the same binary once per OSTree object
copy. By package, Grype is 122 Go stdlib matches, most of the rest
Go modules in upstream binaries (x/net, gRPC, go-jose, podman, otel,
docker/distribution), and 17 Python library matches (urllib3,
setuptools, oauthlib, requests, idna, configobj). None are in
Oxidation Rust code; all of it ships and runs, so it is real
exposure until the base packages are fixed.

EL backports, honestly: Grype matches embedded Go module versions
against upstream fixed versions. AlmaLinux backports fixes into RPMs
without bumping the embedded module version, so a match can be a
false positive for a CVE already patched in the RPM, or a true
positive for one that is not. Only the AlmaLinux errata / RPM
changelog can tell, per CVE. That cross-check has **not** been done
for all 98 rules yet, so none of these alerts are dismissed as
backport false positives. Bulk-dismissing without errata evidence
would be scan theatre. The kernel rule in `.grype.yaml` remains the
one documented exception, for the reasons in that file.

Burn-down levers, in order: (1) base image bump - the pin is from
2026-12-19 and a newer `almalinux-bootc:10` digest existed on
2026-12-24 (`sha256:1006130a...`); bumping needs its own signed
commit with a boot-test result per [base-image.md](base-image.md),
and no reduction is claimed until it lands and rescans;
(2) per-CVE errata cross-check, dismissing only with the errata ID
recorded on the alert; (3) package-surface review (extra Python
tooling first), removal only with a boot test; (4) hard gate once
the report-first rule above is met.

Scorecard zero checks and what raises each: Branch-Protection -
maintainer decision; recommended start is a `main` ruleset blocking
force pushes and branch deletion and requiring signed commits, which
does not break the signed direct-push workflow, while required PR
approvals need a second reviewer to mean anything. Code-Review -
0/28 approved changesets, solo maintainer; a second reviewer or an
honest zero. Fuzzing - addressed 2026-12-24 with five libFuzzer
targets in `fuzz/` (telemetry ingest JSON with round-trip assert,
web mutation/allowlist, init unit/notify/control, journal
export/JSON, firewall export) running short fixed CI budgets in
`.github/workflows/fuzz.yml`; score moves on rescan. CII-Best-
Practices - maintainer registers at bestpractices.dev and works the
checklist; not claimed before it is earned. Maintained - repo under
90 days old; time. Signed-Releases also scored zero in the first
run (cosign-signed images, but no signature/provenance files on
release assets that Scorecard recognizes).

Secrets: secret scanning + push protection enabled, 0 open alerts;
`tests/security-config.sh` tripwire green in CI, and a 2026-12-24
history pickaxe for private-key headers and `.pem`/`.key`/`.env`
paths found nothing. Tripwire plus platform scanning, not a
guarantee about every historical blob.

Recount rule: counts here and on oxidation.me refresh when a scan
on `main` completes after a change that should move them, and at
least weekly. If a count gets worse, the worse number is published.
