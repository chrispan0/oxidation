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

## Current state (2026-12-23 UTC)

- **Nothing is published** to GHCR or Docker Hub, and no release exists.
- Canonical image: `ghcr.io/chrispan0/oxidation`. Mirror:
  `docker.io/cpan0/oxidation`.
- The 2026-12-23 UTC name-only API checks confirmed environment secrets
  `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`, and environment variable
  `DOCKERHUB_NAMESPACE=cpan0`. These checks did not read secret values or
  prove registry authentication.
- [x] In **Settings** > **Environments** > `ghcr-release`, confirm by
      **name only** (never open, copy, or re-type values elsewhere):
      secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`.
- [x] In the same place, confirm the environment **variable**
      `DOCKERHUB_NAMESPACE` exists and equals `cpan0` (a variable, not a
      secret; it is public in the image name).

## One-time GitHub environment gate

Click-by-click steps:
[supply-chain.md](supply-chain.md#publish-gate-ghcr-release-environment-reviewers).
The 2026-12-23 UTC check initially found no protection rules or deployment
restrictions. They were configured and read back through the API the same
session: required reviewer `chrispan0`, `prevent_self_review=false` for the
single-maintainer setup, and selected deployment branch `main` and tag `v*`.
No deployment was approved, and nothing was tagged or published. Exact-commit
proofs below still block publication.

- [x] `ghcr-release` lists required reviewers. An environment that
      merely exists (for example because secrets were added to it) may
      have no protection rules, and then a publish runs with no approval.
      GitHub also auto-creates a missing environment unprotected.
- [x] **Prevent self-review** is unticked while the maintainer is the
      only reviewer. Ticked, the person who pushed the tag cannot approve
      their own run and the publish waits forever. Tick it only after a
      second reviewer is added.
- [x] **Deployment branches and tags** is set to **Selected branches and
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

- [ ] CI [ISO proof](release-gates.md#ci-iso-proof) and
      [qcow2 proof](release-gates.md#qcow2-boot-proof) runs are green on
      the release commit.
- [ ] Dry run on `main` dispatched and green, with every row of the
      [evidence checklist](release-gates.md#ghcr-dry-run-pre-dispatch-checklist)
      recorded (run URL, full commit SHA, `publish=false`, smoke output,
      SBOM artifact, publish job skipped).
- [ ] On the release commit, `tests/publish-gate-check.sh`,
      `tests/rechunk-publish-check.sh`,
      `scripts/rechunk-publish-check.sh`, `tests/publish-registry.sh`,
      and `tests/sbom-verify.sh` pass.
- [ ] The exact commit to release is written down, is on `origin/main`,
      and is the commit the dry run covered.
- [ ] The first public release tag, `v1.0.0`, does not already exist.
- [ ] On the built image, verify the OCI version label and os-release
      `VERSION` are `1.0.0`, `PRETTY_NAME` and `/etc/issue` say
      `Oxidation OS 1.0.0`, and the revision label matches the full commit SHA.
- [x] Private vulnerability reporting is on, enabled and confirmed through
      `gh api repos/chrispan0/oxidation/private-vulnerability-reporting`
      returning `enabled=true` on 2026-12-23 UTC.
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
- [ ] Summary lists the stage tag `stage-<run_id>-<run_attempt>` and
      every attempted and confirmed write with its digest.
- [ ] GHCR and Docker Hub show the **same digest** for `v1.0.0`,
      `sha-<short>`, `v1.0`, and `latest`.
- [ ] cosign signature, SPDX SBOM attestation, and SLSA v1 build
      provenance verify in **each** registry (signing one does not sign
      the other).

## After publish (manual)

- [ ] GHCR package: linked to this repository, visibility set to public.
- [ ] Docker Hub `cpan0/oxidation`: public, description pointing at this
      repository.
- [ ] From a machine that is not logged in to either registry, the
      commands below pass for both images. Set `digest` to the whole value
      from the run summary, including its `sha256:` prefix.

```sh
digest='sha256:REPLACE_ME'
ref='refs/tags/v1.0.0'
commit='REPLACE_WITH_FULL_COMMIT_SHA'
identity="https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@$ref"
for image in ghcr.io/chrispan0/oxidation docker.io/cpan0/oxidation; do
  cosign verify \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$image@$digest"
  cosign verify-attestation --type spdxjson \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$image@$digest"
  gh attestation verify "oci://$image@$digest" --bundle-from-oci \
    --repo chrispan0/oxidation --cert-identity "$identity" \
    --source-ref "$ref" --source-digest "$commit"
done
```

The identity is exact on purpose. It matches only the `v1.0.0` tag run. See
[verifying a published image](supply-chain.md#verifying-a-published-image).

- [ ] Upgrade to the published image and rollback demonstrated on a
      booted bootc host (`bootc switch` or `bootc upgrade`, reboot,
      `bootc rollback`, reboot). **Until this passes, the image is not a
      release and is not announced as one.**
- [ ] Docs and support updated before announcing: the first supported
      stream and its EOL date are listed in
      [SECURITY.md](../SECURITY.md) per the
      [approved policy](eol-policy.md); [README.md](../README.md),
      [SUPPORT.md](../SUPPORT.md), [FAQ](faq.md), the
      [operator guide](operator-guide.md), and the
      [release notes](release-notes-v1.0.0.md) no longer say nothing is
      published or that the notes are a draft; and
      `scripts/docs-check.sh` passes on that change. Support stays
      best-effort with no response-time promise unless a separate
      decision changes [SUPPORT.md](../SUPPORT.md).
- [ ] Announcement recorded with the release commit, digest, run URL,
      and verification evidence above, so support answers can point at
      one exact artifact instead of a mutable tag.

## Stop and roll back

Stop, do not announce, and do not deploy if any of these happen: digests
differ, signing or attestation fails, verification fails, or the summary
says **PUBLISH INCOMPLETE**. See
[failure modes](supply-chain.md#failure-modes).

- Before promotion, only the unsigned `stage-<run_id>-<run_attempt>`
  scratch tag exists. Never deploy or reuse it; it is not deleted
  automatically.
- Promotion runs per registry with no cross-registry transaction, so a
  failure, timeout, or lost acknowledgement can leave tags split, for
  example `latest` in GHCR and not in Docker Hub. Inspect every tag in
  both registries by digest. Once `v1.0.0` exists in either registry its
  digest is locked.
- There is no automated rollback. Never re-tag, replace, or delete
  `v1.0.0` to retry. Retry with a new dispatch, `dry_run=false`, on the
  same tag and commit, and approve it again; it re-verifies a locked
  digest and finishes missing tags.
- Never replay an older release over aliases a newer release moved.
  Repoint stale aliases by hand to the newest verified digest. Record
  what was done.
- Exact recovery per stage:
  [failure modes](supply-chain.md#failure-modes).
- A bad image that someone already pulled stays on their host until they
  roll back or switch.

## Not ready (blockers as of 2026-12-23 UTC)

- [ ] Final dry run on the exact release commit, with evidence
      recorded. [Run 51127286347](https://github.com/chrispan0/oxidation/actions/runs/51127286347) passed on
      2026-12-22 on `e0370f7`, which is not the release commit.
- [ ] ISO proof on the release commit. It last passed on `c217443`.
- [ ] qcow2 proof on the release commit. It last passed on `4250336`.
- [x] Private vulnerability reporting enabled and read back as
      `enabled=true` on 2026-12-23 UTC.
- [x] Release version labels now say 1.0.0; publish builds stamp and
      verify the source revision. Release-commit image proofs remain open.
- [x] `ghcr-release` requires reviewer `chrispan0` and restricts deployment
      to branch `main` and tag `v*` (configured and read back, 2026-12-23 UTC).
- [x] Docker Hub secret names and namespace variable checked by name against
      the list above on 2026-12-23 UTC; authentication remains unproven.
- [ ] Signed release upgrade and rollback proof. A
      [local unsigned KVM lab](release-gates.md#local-upgrade-and-rollback-proof)
      passed on older commits, not the release commit or public registry.
- [ ] No host-side signature policy; verification is manual.
- [ ] Add the first stream and its EOL date to [SECURITY.md](../SECURITY.md)
      before announcing the release, per the [approved policy](eol-policy.md).
