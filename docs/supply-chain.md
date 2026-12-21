# Supply chain: publishing, signing, SBOM, provenance

Status: workflow landed, no image published yet. The first real publish
is a deliberate act (tag push or manual dispatch); until then this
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
3. On a real publish only: pushes to `ghcr.io/chrispan0/oxidation`,
   signs the pushed **digest** with cosign keyless (GitHub OIDC, no
   stored key), attests the SBOM to that digest
   (`cosign attest --type spdxjson`), creates a GitHub build-provenance
   attestation pushed to the registry
   (`actions/attest-build-provenance`), then verifies its own
   signature and SBOM attestation before reporting success.

Podman pushes a single manifest rather than a buildx index with
attestation manifests, which bootc/podman clients handle poorly.
Signatures and attestations live beside the image (cosign `.sig`/`.att`
tags, provenance referrer), never inside the image index.

## Dry run vs publish

- **Dry run (default):** Actions tab -> "Publish image (GHCR, cosign,
  SBOM)" -> Run workflow, leave `dry_run` checked. Builds, lints,
  smokes, generates and uploads the SBOM, installs cosign and prints
  its version. No registry login, no push, no signing, no secrets
  used. Safe on any branch.
- **Publish by tag (the release path):** push a `v*` tag, e.g.
  `git tag -s v0.1.0 && git push origin v0.1.0`. Tags pushed:
  `v0.1.0`, `v0.1`, `latest`, `sha-<short>`. Prerelease tags
  (`v0.2.0-rc1`) get only the full version and `sha-<short>` — no
  `latest`, no minor alias.
- **Publish by dispatch:** Run workflow with `dry_run` unchecked.
  From `main` this pushes `main`, `latest`, `sha-<short>`; from another
  branch, `<branch>` and `sha-<short>` (never `latest`). Prefer the
  tag path for anything called a release.
- Forks and pull requests can never publish: the mode step forces dry
  unless the repo is `chrispan0/oxidation` and the event is a tag push
  or an explicit `dry_run=false` dispatch.

## Credentials and permissions

No stored secrets. The job requests exactly:

- `contents: read` — checkout.
- `packages: write` — push to GHCR as the job `GITHUB_TOKEN`.
- `id-token: write` — OIDC identity for cosign keyless signing and
  the provenance attestation.
- `attestations: write` — store the provenance attestation.

The elevated scopes are granted for the whole job but only exercised
by publish-gated steps; a dry run never logs in or signs. Optional
hardening later: put the publish job behind a GitHub Environment with
required reviewers, so a tag push still needs a human approval.

First publish note: GHCR creates the `oxidation` package on first
push. Afterwards, check the package settings on GitHub: link it to
this repository and set visibility to public if the image is meant to
be pullable without auth. That is a one-time manual step the workflow
cannot do with `GITHUB_TOKEN`.

## Verifying a published image

Always verify by digest, not by mutable tag. Get the digest from the
workflow summary, or:

```sh
podman image inspect ghcr.io/chrispan0/oxidation:latest \
  --format '{{ .Digest }}'
```

Signature (identity is this repo's publish workflow; tighten the
regexp to `@refs/tags/v.*` for releases):

```sh
cosign verify \
  --certificate-identity-regexp 'https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/chrispan0/oxidation@sha256:<digest>
```

SBOM attestation (SPDX JSON predicate):

```sh
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp 'https://github.com/chrispan0/oxidation/.github/workflows/publish.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/chrispan0/oxidation@sha256:<digest>
```

Build provenance (GitHub artifact attestation):

```sh
gh attestation verify oci://ghcr.io/chrispan0/oxidation@sha256:<digest> \
  --repo chrispan0/oxidation
```

The SBOM is also attached to every workflow run as the
`oxidation-sbom-<sha>` artifact, and can be generated locally for any
built image:

```sh
scripts/build-image.sh localhost/oxidation:dev
scripts/sbom.sh localhost/oxidation:dev sbom.spdx.json   # needs syft
```

## Failure modes

- **Push succeeds, signing fails:** an unsigned image exists under the
  pushed tags. Do not announce or deploy it. Fix the cause and re-run
  the workflow (dispatch with `dry_run=false` from the same ref, or
  re-push the tag); signing is by digest, so re-running signs the same
  content. Consumers verifying signatures are protected either way.
- **SBOM generation fails:** the run stops before any push. The image
  is never published without an SBOM.
- **Verify step fails after signing:** treat the release as not
  published; investigate before pointing anyone at the digest.

## Not yet done

- No image has been published; the dry-run path is the only one
  exercised so far, and only once it is run in Actions.
- Host-side enforcement: `bootc` signature policy so a host only
  stages updates signed by this workflow (planned in
  `docs/security.md`). Until then, verification is manual as above.
- Reproducible builds and a verification rebuild (also in
  `docs/security.md`).
