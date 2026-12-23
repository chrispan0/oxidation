# Supply chain: publishing, signing, SBOM, provenance

Status: workflow landed, no image published yet, to GHCR or to its
Docker Hub mirror (`docker.io/cpan0/oxidation`). The maintainer reports
(2026-12-22) the Docker Hub token is stored in the `ghcr-release`
environment; no run has proven it, and required reviewers on that
environment are not verified. The first real publish is a deliberate act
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
3. On a real publish only: validates the Docker Hub mirror
   configuration (below) before building, then pushes the same
   SBOM'd image ID to `ghcr.io/chrispan0/oxidation` (canonical) and
   to `docker.io/<DOCKERHUB_NAMESPACE>/oxidation` (mirror), failing
   if the two registries do not record the exact same **digest**.
   It then signs that digest with cosign keyless (GitHub OIDC, no
   stored key), attests the SBOM to it
   (`cosign attest --type spdxjson`), creates a GitHub
   build-provenance attestation pushed to the registry
   (`actions/attest-build-provenance`), and verifies its own
   signature and SBOM attestation before reporting success. Every
   one of those steps runs **once per registry**: a cosign
   signature or attestation lives in a single registry repository,
   so signing GHCR does not sign the Docker Hub copy. Mutable tags
   move in both registries only after both verify, and only to the
   verified digest.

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
  before anything builds. Tags pushed:
  `v1.0.0`, `v1.0`, `latest`, `sha-<short>`. Prerelease tags
  (`v1.1.0-rc1`) get only the full version and `sha-<short>`, no
  `latest`, no minor alias.
- **Publish by dispatch:** Run workflow with `dry_run` unchecked,
  from `main` (pushes `main`, `latest`, `sha-<short>`) or from a
  release tag. A publish dispatch from any other branch is refused by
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
  and re-runs the gate itself before building. The `dry-run` job is
  read-only and its build phase is byte-identical to publish's
  (enforced by `scripts/rechunk-publish-check.sh`).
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
write token and never logs in or signs. Only the immutable
`sha-<short>` tag is pushed before signing; mutable tags
(version/minor/`main`/`latest`) move only after signature and SBOM
attestation verify, and only to that verified digest. The publish job sits behind the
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

Signature (identity is this repo's publish workflow; tighten the
regexp to `@refs/tags/v.*` for releases):

```sh
cosign verify \
  --certificate-identity-regexp 'https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/chrispan0/oxidation@<digest>
```

SBOM attestation (SPDX JSON predicate):

```sh
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp 'https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/chrispan0/oxidation@<digest>
```

Build provenance (GitHub artifact attestation):

```sh
gh attestation verify oci://ghcr.io/chrispan0/oxidation@<digest> \
  --repo chrispan0/oxidation
```

The Docker Hub mirror verifies the same way, with the same digest
and the same workflow identity, against its own repository (replace
`<namespace>` with the configured `DOCKERHUB_NAMESPACE`):

```sh
cosign verify \
  --certificate-identity-regexp 'https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  docker.io/<namespace>/oxidation@<digest>
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp 'https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  docker.io/<namespace>/oxidation@<digest>
gh attestation verify oci://docker.io/<namespace>/oxidation@<digest> \
  --repo chrispan0/oxidation
```

GHCR and Docker Hub must report the same digest for the same tag;
if they ever differ, the mirror is stale or wrong and GHCR wins.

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

- **Push succeeds, signing fails:** an unsigned image exists under
  only the immutable `sha-<short>` tag; mutable tags have not moved.
  Do not announce or deploy it. Fix the cause and re-run
  the workflow (dispatch with `dry_run=false` from the same ref, or
  re-push the tag). A re-run rebuilds the image, and builds are
  not bit-for-bit reproducible ([reproducibility.md](reproducibility.md)),
  so the re-run may push and sign a different digest than the failed
  run: record the digest the re-run actually produces, verify that
  digest, and announce only it. Never assume the original digest is
  the one that got signed. Consumers verifying signatures are
  protected either way.
- **SBOM generation fails:** the run stops before any push. The image
  is never published without an SBOM.
- **Verify step fails after signing:** treat the release as not
  published; investigate before pointing anyone at the digest.
- **Docker Hub config missing:** the publish job fails before
  building, naming the missing `DOCKERHUB_*` values; nothing is
  pushed to either registry. Complete the setup above; do not work
  around it by publishing GHCR-only.
- **Mirror push or signing fails after the GHCR sha tag pushed:**
  mutable tags have not moved in either registry. Fix the cause
  (token scope/expiry is the first suspect) and re-run. The re-run
  rebuilds, so it may push and sign a new digest rather than the
  original one; record and verify the re-run digest as the release
  digest before announcing anything. Do not announce the GHCR copy
  as the release while the mirror is behind.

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
  release commit needs its own. The Docker Hub environment configuration is
  maintainer-reported and unproven by any run; if any of the three
  values is missing, a publish fails closed at mirror config
  validation.
- Host-side enforcement: `scripts/bootc-policy-check.sh` validates a
  candidate signature policy offline, but no policy is installed in
  the image and no bootc policy keys exist, so a host does not yet
  only stage updates signed by this workflow. Until host integration
  is configured and verified, verification is manual as above.
- Reproducible builds and a verification rebuild (also in
  `docs/security.md`).
