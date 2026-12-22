# Reproducibility

Status: **not reproducible bit-for-bit, and not claimed to be.** Two
builds of the same commit are expected to produce different image IDs
today. This page says which inputs are pinned, which are not, and how to
collect evidence, so nobody has to guess. Nothing here has been verified
on a published image because none exists
([supply-chain.md](supply-chain.md)).

## What is pinned

- **Base image:** `quay.io/almalinuxorg/almalinux-bootc:10` by `@sha256`
  digest in the `Containerfile` (`ARG BASE_IMAGE`). Bumping it is a
  deliberate change ([base-image.md](base-image.md)).
- **Rust workspace dependencies:** `Cargo.lock` is tracked and copied
  into the builder stage. CI builds and tests with `--locked`.
- **Self-built Rust tools** (sudo-rs, starship, zoxide, bottom): exact
  versions as build args, installed with `cargo install --locked`
  ([rust-tools.md](rust-tools.md)).
- **GitHub Actions:** every third-party Action is pinned to a full commit
  SHA, enforced by `tests/action-pins.sh`.

## What is not pinned

- **The workspace `cargo build` inside the image build has no
  `--locked`.** `Cargo.lock` is copied in, so a consistent lock file is
  used, but cargo is not told to fail if it would need to change it.
  Adding the flag is a `Containerfile` change that has not been made or
  build-tested here.
- **dnf packages** (the server package set and EPEL) install at their
  latest versions at build time. Two builds on different days can differ
  in package versions, and therefore in layers.
- **The builder's Rust toolchain** comes from the base image's `dnf`
  `cargo`/`rust` packages, not a pinned `rustc` version.
- **Timestamps and layer metadata.** No `SOURCE_DATE_EPOCH` handling or
  timestamp normalisation exists, so even identical inputs are not
  expected to give an identical image ID.
- **`podman build --pull=newer`** is what `scripts/build-image.sh` and
  CI use, which is safe for a digest-pinned base but means the base is
  re-pulled when the registry has a newer copy of that reference.
- **bootc-image-builder** defaults to an unpinned `:latest`
  ([release-gates.md](release-gates.md)).
- **Rechunking** (`scripts/rechunk-image.sh`) is a publish-prep dry run,
  not part of the published artifact.

## Collecting evidence

Offline audit of the inputs above, no build needed:

```sh
scripts/reproducibility-check.sh            # FAIL on regressions, WARN on known gaps
scripts/reproducibility-check.sh --strict   # warnings fail too (currently exits 1)
```

Compare two local builds of one commit (needs podman; the image comparison
and the package-set comparison answer different questions):

```sh
scripts/build-image.sh localhost/oxidation:a
scripts/build-image.sh localhost/oxidation:b
scripts/reproducibility-check.sh --image localhost/oxidation:a localhost/oxidation:b
scripts/sbom.sh localhost/oxidation:a a.spdx.json
scripts/sbom.sh localhost/oxidation:b b.spdx.json
scripts/reproducibility-check.sh --sbom a.spdx.json b.spdx.json
```

How to read the result:

| Image ID | Package sets | Meaning |
|---|---|---|
| identical | identical | Reproduced on this host for this run. One data point, not a guarantee. |
| differ | identical | Expected today: metadata or timestamps. Same inventory. |
| differ | differ | Package versions moved between builds (unpinned dnf or a changed base). |

The `--sbom` comparison looks only at package name and version; it
ignores the SBOM document name, namespace, and timestamps. An SBOM is an
inventory of what Syft found. It does not prove provenance or that the
host runs that image ([supply-chain.md](supply-chain.md)).

## Path to a reproducibility claim

Roughly, in order, none of it done: `--locked` on the workspace build;
a pinned package snapshot or version lock for dnf; a pinned Rust
toolchain; timestamp normalisation; a CI job that builds twice and
compares. Until the last one exists and passes, the accurate statement
is "inputs are partly pinned".
