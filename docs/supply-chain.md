# Supply chain: publishing, signing, SBOM, provenance

This page covers the legacy appliance container image. Pure
alpha rootfs/qcow2/ISO signing is
[pure-signed-artifacts.md](pure-signed-artifacts.md).

Status: workflow landed, no image published yet, to GHCR or to its
Docker Hub mirror (`docker.io/cpan0/oxidation`). Read-only API checks on
2026-12-23 UTC verified the `ghcr-release` required reviewer and
deployment restrictions and the Docker Hub setting names plus namespace
by name only; no run has proven registry authentication or token
permissions. The first real publish is a deliberate act
(tag push or manual dispatch) gated by
[publish-readiness.md](publish-readiness.md); until it happens this
document describes the mechanism, not a shipped guarantee. It covers
the "signed images, SBOM, and provenance" release blockers named in
`docs/security.md`.

## What exists

`.github/workflows/publish.yml` is the only release path. The existing
`image.yml` stays a build-only gate (no push, no credentials); nothing
about it changed.

The publish workflow:

1. Builds the bootc image with podman (same `Containerfile` as
   `image.yml`), checks the `containers.bootc=1` label, runs
   `bootc container lint`, and smoke-tests `oxctl`/`oxpkg`/os-release.
2. Generates an SPDX JSON SBOM with Syft via `scripts/sbom.sh`
   (scans an OCI archive export of the exact image) and uploads it as
   a workflow artifact on every run, dry or not.
3. On a real publish only, with registry logic in
   `scripts/publish-registry.sh` (fixture-tested by
   `tests/publish-registry.sh`):
   - **Config and login.** Validates the Docker Hub mirror
     configuration (below) before building. Logs in to both
     registries with `podman login --password-stdin --authfile
     "$HOME/.docker/config.json"`. podman stores the Docker Hub entry
     under `docker.io`, which podman, skopeo and the provenance
     action read, but the cosign build the workflow pins looks up
     only `https://index.docker.io/v1/`, so
     `scripts/publish-registry.sh auth-alias` copies the entry to
     that key as well (values are never printed).
   - **Stage before reads.** Pushes the SBOM'd image ID once to a unique
     scratch tag `stage-<run_id>-<run_attempt>` on GHCR, copies
     `GHCR@digest` to the same stage tag on Docker Hub with
     `skopeo copy --all --preserve-digests`, and reads both back.
     Both must record the exact same **digest**. This creates previously
     unpublished repositories before checking for a version. Only an
     explicit manifest-unknown response means an optional tag is absent.
     Authentication errors stop the run. Stage tags may be public and
     stay unsigned, are never deployed, and are not deleted automatically.
     No production alias, including `sha-<short>`, moves before verify.
   - **Version lock.** If the full version tag (including any
     prerelease suffix, e.g. `v1.1.0-rc1`) exists in either
     registry, its digest is locked. After staging the rebuild, the run
     skips signing, SBOM attestation and provenance creation, and
     re-verifies the original digest in both registries. That digest
     must already be present in both repositories from the original
     staging run, with valid evidence; the version tag itself may
     be missing from one of them after a partial promotion, and the
     retry adds it. The SBOM rebuilt by this run is never used for
     it. Version tags with different digests stop the run.
   - **Sign and attest (fresh only).** Signs that digest with cosign
     keyless (GitHub OIDC, no stored key), attests the SBOM
     (`cosign attest --type spdxjson`), and creates a GitHub SLSA v1
     build-provenance attestation pushed to the registry
     (`actions/attest-build-provenance`). Each runs **once per
     registry**: a signature or attestation lives in a single
     registry repository, so signing GHCR does not sign Docker Hub.
   - **Verify.** In both registries: cosign signature, SPDX
     attestation, and `gh attestation verify ... --bundle-from-oci`
     pinned to repo, identity, source ref and source commit (see
     [verifying](#verifying-a-published-image)).
   - **Promote.** Within each registry, by digest only, with
     `skopeo copy --all --preserve-digests` and a readback check
     after each write. Order: the full version in both registries
     first (never overwriting an existing one), then the other
     aliases (`sha-<short>`, the minor alias, or `main`), `latest`
     last. Aliases already at the digest are skipped, so a retry
     resumes where a failed run stopped. The run summary records
     every attempted and confirmed write with its digest, and may
     list an incomplete step split across registries.

Podman pushes a single manifest rather than a buildx index with
attestation manifests, which bootc/podman clients handle poorly.
Signatures and attestations live beside the image in each registry
(cosign `.sig`/`.att` tags, provenance referrer), never inside the
image index.

## Docker Hub mirror setup (one time, maintainer)

The mirror namespace is `cpan0`. The workflow does not hardcode it; it
reads `DOCKERHUB_NAMESPACE` from the environment. The maintainer reports
(2026-12-22) a dedicated `oxidation-ci` token (Repo Read & Write, no
expiration) stored only as `ghcr-release` environment secret(s). Before
the first publish, confirm the names below (never the values) in
Settings > Environments > `ghcr-release`. The steps also serve as the
reference for rotation:

1. A Docker Hub account (personal account, or an organization the
   maintainer can push to). The mirror repository will be
   `docker.io/<namespace>/oxidation`, where `<namespace>` is the
   personal username or the organization name. It is created on
   first push; afterwards check it is public if it is meant to be
   pullable without auth (the workflow cannot set that).
2. A Docker Hub personal access token for the pushing account:
   Docker Hub -> avatar -> **Account settings** -> **Personal
   access tokens** -> **Generate new token**, description e.g.
   `oxidation-github-actions`, repository permission **Repo Read &
   Write** (not Read-only, not Delete, no Cloud Sandboxes access),
   with an expiry the maintainer will actually rotate before (the
   reported current token has none, so rotation needs a reminder; see
   [publish-readiness.md](publish-readiness.md#docker-hub-token-custody-and-rotation)). A PAT
   cannot be limited to a single repository, which is why it is
   stored as an environment secret (below) and never used elsewhere.
   Never use the account password.
3. The three values in GitHub, on the `ghcr-release` environment
   (repo **Settings** -> **Environments** -> `ghcr-release`, the
   same environment that holds the required reviewers):
   - environment **variable** `DOCKERHUB_NAMESPACE` = the namespace
     from step 1 (it becomes public in the image name);
   - environment **secret** `DOCKERHUB_USERNAME` = the Docker Hub
     username that owns the token (for an organization namespace,
     a member account that can push to it);
   - environment **secret** `DOCKERHUB_TOKEN` = the token from
     step 2, pasted once into GitHub and nowhere else (not chat,
     not this repo).

Environment secrets/variables are only released to the `publish`
job, after the required-reviewer approval. A publish run with any
of the three missing or with a malformed namespace fails in its
first steps, before building or pushing anything, rather than
publishing GHCR-only. A dry run needs none of them and proves
nothing about the mirror: the first real publish is also the first
proof that Docker Hub login, digest equality, and per-registry
signing/attestation/provenance work there.

## Dry run vs publish

- **Dry run (default):** Actions tab -> "Publish image (GHCR, Docker
  Hub, cosign, SBOM)" -> Run workflow, leave `dry_run` checked.
  Builds, lints, smokes, generates and uploads the SBOM, installs
  cosign and prints its version. No registry login, no push, no
  signing, no secrets used, and no Docker Hub configuration needed.
  Safe on any branch.
- **Publish by tag (the release path):** push a `vX.Y.Z` tag (or
  `vX.Y.Z-<prerelease>`), e.g.
  `git tag -s v1.0.0 && git push origin v1.0.0`. Any other `v*` tag
  (`vfoo`, `v1`, `v1.2`) is refused by `scripts/publish-gate-check.sh`
  before anything builds. Tags pushed, in order:
  `v1.0.0`, `sha-<short>`, `v1.0`, `latest`. Prerelease tags
  (`v1.1.0-rc1`) get only the full version and `sha-<short>`, no
  `latest`, no minor alias. Full versions are immutable; `sha-<short>`
  is an alias, and a stale `sha-<short>` never blocks a rebuild.
- **Publish by dispatch:** Run workflow with `dry_run` unchecked,
  from `main` (promotes `main`, `sha-<short>`, `latest`, in that
  order) or from a release tag. A publish dispatch from any other branch is refused by
  the gate script, not silently downgraded to a dry run; dry-run
  dispatch stays allowed from any branch. Prefer the tag path for
  anything called a release. The gate decision and tag computation
  live in `scripts/publish-gate-check.sh`, matrix-tested by
  `tests/publish-gate-check.sh` in CI.
- Forks and pull requests can never publish: the mode step forces dry
  unless the repo is `chrispan0/oxidation` and the event is a tag push
  or an explicit `dry_run=false` dispatch.

The static publish gate requires a clean tracked tree at the event
commit and verifies that the commit is reachable from the checkout's
`refs/remotes/origin/main` using the workflow's full-history checkout.
For both tag pushes and publish dispatches from tags, the named Git tag
must resolve to that same commit. The check supports lightweight and
annotated tags. If the tag or main ref is missing, the commits disagree,
or Git cannot prove ancestry, the gate refuses the publish before the
build. Local Git fixtures cover these checks. This change dispatched no
workflow and published no image.

## Dry-run dispatch readiness (checked 2026-12-22)

Verified locally, workflow not dispatched by an agent (dispatch is a
human/parent action in the Actions UI):

- `dry_run` is a boolean dispatch input defaulting to `true`.
  The mode step publishes only on a `v*` tag push or a dispatch whose
  `dry_run` value is exactly the string `false` (the unchecked
  checkbox). Simulated against the verbatim mode-step shell:
  `true`, `False`, `FALSE`, empty, and `0` all stay dry; a fork repo
  or a pull-request event forces dry even with `false`.
- Registry/signing commands live only in the `publish` job, which
  runs only when the read-only `gate` job resolved `publish=true`
  and re-runs the gate itself before building. The `publish` job
  holds one constant job-level concurrency group with
  `cancel-in-progress: false` and `queue: max`, so publishes serialize
  without replacing a pending publish (up to 100 queued jobs). The
  separate gated `dry-run` job is
  read-only and its gates and build phase are byte-identical to
  publish's (enforced by `scripts/rechunk-publish-check.sh`).
- The builder-stage `include_str!` gap that would have failed the
  workflow build is fixed (`af55eb4` copies
  `installer/gui/index.html`). Audited every `include_str!` /
  `include_bytes!` in the workspace: the only paths outside `crates/`
  are that file and `installer/oxidation.ks.in`, and both are now
  `COPY`ed in the `Containerfile`; everything else is under `crates/`
  and covered by `COPY crates`.
- The same build the workflow runs was proven locally on
  2026-12-21 from `main` `917c330`: rootless
  `podman build -t localhost/oxidation:dev` succeeded,
  `containers.bootc=1`, `bootc container lint` 14 checks passed,
  `oxctl status` / `oxpkg list` / os-release smokes green. That
  fresh `:dev` is also the image staged for the qcow2 rerun in
  `docs/build.md`.
- `scripts/sbom.sh` and the optional rechunk dry-run scripts exist
  and are executable; `rechunk_dry_run` defaults to `false` and only
  audits, never retags the publish image.

To dispatch the dry run: Actions -> "Publish image (GHCR, Docker Hub,
cosign, SBOM)" -> Run workflow on `main`, leave `dry_run` checked.
Expected result: green run, summary headed "Dry run (nothing pushed
or signed)", SBOM artifact `oxidation-sbom-<sha>` uploaded, no GHCR
package or Docker Hub repository created. Anything else means stop
and read the mode-step log line (`Mode: publish=...`) before
re-running.

Re-checked 2026-12-22 on `main` `76b8c43` (local checkout clean,
`origin/main` at the same commit): `tests/publish-gate-check.sh`
50 pass / 0 fail, `tests/rechunk-publish-check.sh` all checks passed,
`scripts/rechunk-publish-check.sh` 45 pass / 0 warn / 0 fail with
`integration state: WIRED-DRY-RUN`, `tests/sbom-verify.sh` 26 passed,
`tests/action-pins.sh` 22 actions / 0 unpinned, and all seven
Containerfile COPY sources tracked (`Cargo.toml`, `Cargo.lock`,
`crates/`, `installer/oxidation.ks.in`, `installer/gui/index.html`,
`rootfs/`, `selinux/`), none excluded by `.containerignore`. The
baseline dispatch leaves `rechunk_dry_run` unchecked. This is static
readiness only. The runner build, smoke, and SBOM upload then passed in
[run 51127286347](https://github.com/chrispan0/oxidation/actions/runs/51127286347) on `e0370f7`. A dry run publishes no
image, and a later release commit needs its own run.

## Publish gate: `ghcr-release` environment reviewers

The `publish` job declares `environment: ghcr-release`; the `gate`
and `dry-run` jobs declare no environment, so a dry run never
creates, waits on, or proves this gate. The environment is only a
human gate once required reviewers are configured on it in repo
Settings, and that configuration is not in git: it must be done by
hand, before the first publish. If a publish runs first, GitHub
auto-creates `ghcr-release` with no protection rules and that run
publishes without an approval.

Exact one-time setup (repo admin, signed in as the repo owner):

1. Open the repository on GitHub -> **Settings** -> **Environments**
   -> **New environment**.
2. Name it exactly `ghcr-release` (matching `publish.yml`) ->
   **Configure environment**. If `ghcr-release` already exists in
   the list, open it instead and check the rules below are set; an
   existing name alone proves nothing.
3. Under **Environment protection rules**, tick **Required
   reviewers**, add the maintainer account (and a second trusted
   reviewer if one exists), then **Save protection rules**.
4. Leave **Prevent self-review** unticked while the maintainer is
   the only reviewer: with it ticked, the person who pushed the
   release tag or dispatched the publish cannot approve it, and
   with no second reviewer the publish job waits forever. Tick it
   only once a second reviewer is added.
5. Optionally set **Deployment branches and tags** to **Selected
   branches and tags** and add two rules: branch `main` and tag
   `v*`. Those are the only refs the gate script lets publish, so
   the environment then refuses anything else even earlier. Do not
   add a wait timer unless a deliberate delay is wanted.
6. Save, then re-open **Settings** -> **Environments** ->
   `ghcr-release` and confirm the required reviewers are listed.
   That listing, not this document, is the evidence the gate is on.

What approval looks like afterwards: a `vX.Y.Z` tag push (or a
`dry_run=false` dispatch from `main`) runs the read-only `gate`
job, then the `publish` job pauses as **Waiting** before it builds,
logs in, or holds any write token. A required reviewer opens the
run in the **Actions** tab, clicks **Review deployments**, ticks
`ghcr-release`, and clicks **Approve and deploy** (or **Reject**,
which cancels the publish job with nothing pushed). Approving is
the deliberate publish act: check the run's ref and commit are the
intended release first. A dry run is unaffected and never asks.

The only stored secret is the Docker Hub token (plus its username),
held as `ghcr-release` environment secrets as above; GHCR and
signing need none. The job requests exactly:

- `contents: read`: checkout.
- `packages: write`: push to GHCR as the job `GITHUB_TOKEN`.
- `id-token: write`: OIDC identity for cosign keyless signing and
  the provenance attestation.
- `attestations: write`: store the provenance attestation.

The elevated scopes exist only on the `publish` job; the `gate` and
`dry-run` jobs are `contents: read` only, so a dry run holds no
write token and never logs in or signs. Only the unique
`stage-<run_id>-<run_attempt>` scratch tag is written before
verification; every production tag (version, `sha-<short>`, minor,
`main`, `latest`) moves only after signature, SBOM attestation and
provenance verify in both registries, and only to that digest. The publish job sits behind the
`ghcr-release` GitHub Environment;
once required reviewers are configured on it in repo Settings
(before the first publish: GitHub auto-creates a missing
environment unprotected), a tag push still needs a human approval.

First publish note: GHCR creates the `oxidation` package and Docker
Hub creates the `oxidation` repository on first push. Afterwards,
check the package settings on GitHub (link it to this repository,
set visibility to public if the image is meant to be pullable
without auth) and the repository settings on Docker Hub (public,
description pointing at this repo). Those are one-time manual steps
the workflow cannot do.

## Verifying a published image

**Nothing is published yet, so there is nothing to verify today.** You need
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/), and
the GitHub CLI (`gh`) for provenance.

Always verify by digest, not by mutable tag. Get the digest from the
workflow summary, or pull the tag first and then inspect it. Inspecting
without pulling reports whatever stale copy is cached locally, not the
currently published image:

```sh
podman pull ghcr.io/chrispan0/oxidation:latest
podman image inspect ghcr.io/chrispan0/oxidation:latest \
  --format '{{ .Digest }}'
```

The printed digest already includes its `sha256:` prefix; use it whole
after the `@` in the commands below (`@<digest>`, not
`@sha256:<digest>`).

Set the exact workflow identity, ref and commit of the run that
created the evidence (from the run summary), then verify each registry
separately: signatures and attestations do not cross registries.
Replace `<namespace>` with the configured `DOCKERHUB_NAMESPACE`:

```sh
digest='sha256:REPLACE_ME'
ref='refs/tags/v1.0.0'
commit='REPLACE_WITH_FULL_COMMIT_SHA'
identity="https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@$ref"
for image in ghcr.io/chrispan0/oxidation docker.io/<namespace>/oxidation; do
  cosign verify \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$image@$digest"
  cosign verify-attestation --type spdxjson \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$image@$digest"
  gh attestation verify "oci://$image@$digest" --bundle-from-oci \
    --repo chrispan0/oxidation \
    --cert-identity "$identity" \
    --source-ref "$ref" --source-digest "$commit"
done
```

`gh attestation verify` checks the SLSA v1 build provenance stored in
that registry. For a re-verified locked version, `ref` and `commit` are
those of the run that originally signed it.

GHCR and Docker Hub must report the same digest for the same tag;
if they ever differ, stop: do not deploy either copy until the
conflict is investigated (see [failure modes](#failure-modes)).

The SBOM is also attached to every workflow run as the
`oxidation-sbom-<sha>` artifact, and can be generated locally for any
built image:

```sh
scripts/build-image.sh localhost/oxidation:dev
scripts/sbom.sh localhost/oxidation:dev sbom.spdx.json   # needs syft
scripts/verify-sbom.sh sbom.spdx.json                     # offline shape check
```

`scripts/sbom.sh` runs `scripts/verify-sbom.sh` itself, so a malformed
SBOM fails generation and therefore the publish workflow before any
push. The check is structural (SPDX version, document fields, unique
SPDXIDs, relationships that resolve, package names); it does not prove
the SBOM is complete or that it describes what runs on a host.
`tests/sbom-verify.sh` covers it with fixtures. For what is pinned and
what is not in the build, see [reproducibility.md](reproducibility.md).

## Failure modes

There is no transaction across registries and no registry
compare-and-swap. Correctness relies on the workflow being the only
writer (the constant concurrency group plus reviewer approval); never
push these repositories by hand during a run. There is no automated
rollback. Never re-tag, replace, or delete a full version tag to retry.
To retry, start a new dispatch with `dry_run=false` on the same tagged
ref and commit (not a re-run of the failed attempt, which can collide
with its SBOM artifact), and approve it again in `ghcr-release`.

Recovery by stage (read the summary's attempted and confirmed writes
first):

- **Config or login fails** (missing `DOCKERHUB_*` or bad token):
  nothing was written. Fix the cause and retry. Never publish GHCR-only.
  An inspection error after staging can leave scratch tags in either
  registry, but no production alias has moved. Inspect the write log.
- **SBOM generation fails:** stops before any push. Retry after fixing.
- **Version conflict** (the full version exists with different digests,
  its digest is missing from one repository, or its evidence does not
  verify): stop. Do not
  delete or overwrite it. Investigate by hand; repairing a missing copy
  means copying the original digest with
  `skopeo copy --all --preserve-digests` and verifying its original
  evidence, never a rebuild.
- **Stage push, copy or readback fails, or digests differ:** only
  `stage-<run_id>-<run_attempt>` may exist. Leave it (it is never
  deployed or reused) and retry; the retry rebuilds and gets a new
  stage tag and probably a new digest.
- **Signing, attestation, provenance or verify fails:** no production
  tag moved. The staged digest is not a release. Retry; record and
  verify only the digest the retry reports.
- **Promotion fails part way, times out, or loses the acknowledgement:**
  treat the write as unknown. Inspect every tag in both registries by
  digest. If the full version reached either registry, it is now
  locked: a retry re-verifies that digest and finishes the missing
  version copy and aliases. A partly moved alias (for example `latest`
  in GHCR only) is stale, not wrong; the retry repoints it.
- **Stale aliases after a newer release:** never retry or replay an
  older release once a newer one has moved `latest` or a minor alias;
  that would roll the aliases back. Repoint by hand to the newest
  verified digest and record it. A stale `sha-<short>` never blocks a
  rebuild.

## Host-side bootc policy

The image does not install an Oxidation signature policy, and there are no
Oxidation bootc policy keys. GHCR blocker 6 remains open. Signature verification
is manual until host-side enforcement is configured and verified.

Run `scripts/bootc-policy-check.sh [policy.json]` to check a candidate file
offline with Python 3. With no argument it checks `/etc/containers/policy.json`.
The guard expects a rejecting global default and a Docker-only policy with a
signature requirement covering `ghcr.io/chrispan0/oxidation` at repository,
namespace, or registry scope. It refuses permissive GHCR rules, including tag
and digest overrides and the Docker default. It accepts file-backed
`sigstoreSigned` or GPG `signedBy` requirements and checks that each absolute
key path resolves to a regular file without world-write permission.

A pass covers policy shape and key-file metadata. The guard does not validate
key contents, check the publish workflow's keyless identity, install a policy,
or exercise bootc. The keyless trust configuration, host integration, and a
bootc test proving unsigned images are rejected are still needed.
See the [containers policy format](https://github.com/containers/image/blob/main/docs/containers-policy.json.5.md)
and [bootc verification behavior](https://bootc.dev/bootc/security.html).

## Not yet done

- No image has been published to GHCR or Docker Hub. A dry run passed on
  2026-12-22 on `e0370f7` ([run 51127286347](https://github.com/chrispan0/oxidation/actions/runs/51127286347)). The
  release commit needs its own. The Docker Hub environment setting names
  and namespace were verified by name on 2026-12-23 UTC, but
  authentication is unproven by any run; if any of the three values is
  missing, a publish fails closed at mirror config validation.
- Host-side enforcement: `scripts/bootc-policy-check.sh` validates a
  candidate signature policy offline, but no policy is installed in
  the image and no bootc policy keys exist, so a host does not yet
  only stage updates signed by this workflow. Until host integration
  is configured and verified, verification is manual as above.
- Reproducible builds and a verification rebuild (also in
  `docs/security.md`).
