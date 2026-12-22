# Publish readiness: GHCR and Docker Hub

One checklist for the first publish. Mechanism and reference detail live
in [supply-chain.md](supply-chain.md); gate status lives in
[release-gates.md](release-gates.md). A box is ticked only when the
person ticking it has the evidence in front of them. Writing this file
ran, dispatched, and published nothing.

## Publication decision (2026-12-22)

Chris approved publishing the first public release, `v1.0.0`, to both
GHCR and Docker Hub once the applicable pre-publish proofs in
[release-gates.md](release-gates.md) and the checks below pass. Reviewer
approval gates the registry push. Verify both published images and the
bootc upgrade and rollback before announcing the release.

## Current state (2026-12-22)

- **Nothing is published** to GHCR or Docker Hub, and no release exists.
- Canonical image: `ghcr.io/chrispan0/oxidation`. Mirror:
  `docker.io/cpan0/oxidation`.
- The maintainer reports (2026-12-22) that a dedicated `oxidation-ci`
  Docker Hub token was created, stored only as `ghcr-release` GitHub
  Environment secret(s), and verified. Git cannot confirm any of this.
- [ ] In **Settings** > **Environments** > `ghcr-release`, confirm by
      **name only** (never open, copy, or re-type values elsewhere):
      secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`.
- [ ] In the same place, confirm the environment **variable**
      `DOCKERHUB_NAMESPACE` exists and equals `cpan0` (a variable, not a
      secret; it is public in the image name).

## One-time GitHub environment gate

Click-by-click steps:
[supply-chain.md](supply-chain.md#publish-gate-ghcr-release-environment-reviewers).
These settings are not in git and are **not verified**.

- [ ] `ghcr-release` lists required reviewers. An environment that
      merely exists (for example because secrets were added to it) may
      have no protection rules, and then a publish runs with no approval.
      GitHub also auto-creates a missing environment unprotected.
- [ ] **Prevent self-review** is unticked while the maintainer is the
      only reviewer. Ticked, the person who pushed the tag cannot approve
      their own run and the publish waits forever. Tick it only after a
      second reviewer is added.
- [ ] **Deployment branches and tags** is set to **Selected branches and
      tags** with branch `main` and tag `v*`.

## Docker Hub token custody and rotation

The `oxidation-ci` token is reported as **Repo Read & Write** with **no
expiration**.

- A personal access token is not limited to one repository: it can write
  to every repository the account can write to. Treat a leak as
  compromise of all of them.
- It lives only in the `ghcr-release` environment secret. Never put it in
  the repo, chat, an issue, a log, or a local file.
- Nothing expires it, so rotation happens only if someone schedules it.
  - [ ] Recurring calendar reminder set (proposed: every 6 months, and on
        any laptop, GitHub account, or Docker Hub account incident).

Rotate: Docker Hub > **Account settings** > **Personal access tokens** >
generate a new Repo Read & Write token, replace the `DOCKERHUB_TOKEN`
environment secret in GitHub, then delete the old token on Docker Hub.
The new token is first proven by the next publish run.

Suspected leak: **delete the token on Docker Hub first**, then check the
Docker Hub repositories for tags or digests you did not push, then create
and store a replacement.

## Pre-publish checks

- [ ] Dry run on `main` dispatched and green, with every row of the
      [evidence checklist](release-gates.md#ghcr-dry-run-pre-dispatch-checklist)
      recorded (run URL, full commit SHA, `publish=false`, smoke output,
      SBOM artifact, publish job skipped).
- [ ] On the release commit, `tests/publish-gate-check.sh`,
      `tests/rechunk-publish-check.sh`,
      `scripts/rechunk-publish-check.sh`, and `tests/sbom-verify.sh` pass.
- [ ] The exact commit to release is written down, is on `origin/main`,
      and is the commit the dry run covered.
- [ ] The first public release tag, `v1.0.0`, does not already exist.
- [ ] Applicable release-candidate proofs are recorded, including local
      bootc upgrade and rollback on a booted host. The published digest
      gets its own upgrade and rollback verification after the push.

## First publish

**The reviewer approval is the publish act.**

- [ ] After pre-publish proofs pass, push the signed release tag on the
      recorded commit:
      `git tag -s v1.0.0 <commit> && git push origin v1.0.0`
- [ ] The `publish` job shows **Waiting**. If it starts building without
      asking, cancel the run: the gate is not configured.
- [ ] Reviewer checks ref and commit, then **Review deployments** >
      **Approve and deploy**.
- [ ] Run summary is headed **Published and signed**.
- [ ] GHCR and Docker Hub show the **same digest**.
- [ ] cosign signature, SPDX SBOM attestation, and build provenance exist
      in **each** registry (signing one does not sign the other).

## After publish (manual)

- [ ] GHCR package: linked to this repository, visibility set to public.
- [ ] Docker Hub `cpan0/oxidation`: public, description pointing at this
      repository.
- [ ] From a machine that is not logged in to either registry, the
      commands below pass for both images. Replace `<digest>` with the
      one from the run summary.

```sh
for image in ghcr.io/chrispan0/oxidation docker.io/cpan0/oxidation; do
  cosign verify \
    --certificate-identity-regexp 'https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@refs/tags/v.*' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$image@sha256:<digest>"
  cosign verify-attestation --type spdxjson \
    --certificate-identity-regexp 'https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@refs/tags/v.*' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$image@sha256:<digest>"
  gh attestation verify "oci://$image@sha256:<digest>" --repo chrispan0/oxidation
done
```

The `refs/tags/v.*` identity applies to tag publishes; see
[verifying a published image](supply-chain.md#verifying-a-published-image).

- [ ] Upgrade to the published image and rollback demonstrated on a
      booted bootc host (`bootc switch` or `bootc upgrade`, reboot,
      `bootc rollback`, reboot). **Until this passes, the image is not a
      release and is not announced as one.**

## Stop and roll back

Stop, do not announce, and do not deploy if any of these happen: digests
differ, signing or attestation fails, verification fails, or the summary
says **PUBLISH INCOMPLETE**. See
[failure modes](supply-chain.md#failure-modes).

- Before promotion, only the `sha-<short>` tag has moved.
- A failure **during** promotion can leave some mutable tags moved, for
  example `latest` in GHCR and not in Docker Hub, because promotion runs
  one registry after the other. Check every tag in both registries.
- There is no automated unpublish. Re-run after fixing the cause, or
  remove or repoint the affected tags by hand. Record what was done.
- A bad image that someone already pulled stays on their host until they
  roll back or switch.

## Not ready (blockers as of 2026-12-22)

- [ ] Final dry run on the exact release commit, with evidence
      recorded. A dry run succeeded on 2026-12-22
      (maintainer-reported; run URL and commit not recorded here).
- [ ] `ghcr-release` required reviewers are not verified.
- [ ] Docker Hub secret and variable names are maintainer-reported, not
      checked against the list above.
- [ ] No upgrade and rollback test on a booted bootc host.
- [ ] No host-side signature policy; verification is manual.
- [ ] Add the first stream and its EOL date to [SECURITY.md](../SECURITY.md)
      before announcing the release, per the [approved policy](eol-policy.md).
