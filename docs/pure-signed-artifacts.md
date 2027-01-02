# Oxidation Pure: signed alpha artifacts

Status: **signing pipeline live; signed alpha artifacts exist,
nothing published.** The workflow builds rootfs + keyless
qcow2/ISO (pinned kernel donor,
[pure-kernel-donor.md](pure-kernel-donor.md)) + SBOM + manifest,
and the sign job (behind the `pure-alpha` environment's required
reviewer) produces the cosign bundles below. Signed bundles are
held unpublished pending a publish decision. This page
is the design contract for alpha rootfs/qcow2/ISO artifacts and
the verify instructions a downloader will use. Legacy container
image signing is [supply-chain.md](supply-chain.md); Secure Boot
and A/B update-manifest keys are separate and offline
([pure-boot-update.md](pure-boot-update.md)).

## Artifact set (alpha)

One version, one commit, one manifest. Filenames:

```text
oxidation-pure-<version>-bronze-x86_64-rootfs.tar.gz   (component rootfs)
oxidation-pure-<version>-bronze-x86_64.qcow2           (keyless, pinned donor kernel)
oxidation-pure-<version>-bronze-x86_64.iso             (keyless UEFI, same bundle)
kernel-donor.txt         kernel donor provenance (version, RPM
                         hashes, signing fingerprint; see
                         pure-kernel-donor.md)
manifest.json            schema oxidation-pure-artifacts/v1: version,
                         codename, channel, arch, git_rev, keyless,
                         per-artifact name/kind/size/sha256
SHA256SUMS               sha256sum -c compatible
sbom.spdx.json           SPDX SBOM from Cargo.lock (primary)
sbom-rootfs.spdx.json    SPDX SBOM from rootfs scan (supplementary)
<file>.sigstore.json     cosign keyless bundle per signed file
<rootfs>.sbom.sigstore.json  cosign SBOM attestation bundle
provenance.sigstore.json GitHub build-provenance (SLSA) bundle
```

Rootfs, qcow2, and ISO are all built by the workflow
(`include_qcow2`/`include_iso` default true). The qcow2/ISO
are keyless: `OX_PURE_KEYLESS=1` means no seed key, no console
seed, and no host key in the image, and the manifest gate
below re-checks that on the finished bytes. The kernel comes
from the pinned donor fetch
([pure-kernel-donor.md](pure-kernel-donor.md)); a hash or
signature mismatch fails the build closed. All three artifacts
join the same manifest, signing, SBOM attestation, and
provenance path.

## Keyless gate (non-negotiable)

Public artifacts contain **no SSH key material**: no baked
`authorized_keys`, no pre-generated host key, no private key of
any kind. Operator keys arrive by first-boot/cloud-init seed;
host keys are generated on first boot. This is the 1.0 qcow2
lesson applied before the fact.

`scripts/pure-artifacts.py manifest` enforces it and fails
closed on: a `PRIVATE KEY` PEM header anywhere in an artifact
(tar members scanned individually, blobs scanned as bytes), a
non-empty `authorized_keys` tar member, or an SSH host private
key member (`ssh_host_*_key`, bare `host_key`). Empty
`authorized_keys` is fine; first boot fills it. The workflow
gate also refuses to run with `OX_PURE_AUTHORIZED_KEYS` set.
Offline tests: `tests/pure-artifacts.sh`.

## Pipeline

`.github/workflows/pure-alpha-artifacts.yml`, `workflow_dispatch`
only, `dry_run=true` by default, mirroring `publish.yml`:

1. **gate** (read-only): validates version/codename, refuses
   keyed builds, and decides signing: only `dry_run=false`,
   only in `chrispan0/oxidation`, only from `main` or a `v2*`
   tag.
2. **build** (read-only): static-musl workspace build
   (`x86_64-unknown-linux-musl`, musl-tools for ring's C/asm),
   uutils coreutils 0.13.0 `feat_os_unix_musl`, rootfs assembly
   via `scripts/pure-build-rootfs.sh`, pinned kernel donor
   fetch (cached, SHA256+GPG verified) and keyless qcow2/ISO
   via `scripts/pure-build-vm.sh` + `scripts/pure-build-iso.sh`,
   Syft SBOMs, manifest + SHA256SUMS + keyless gate, unsigned
   artifact upload. A dry
   run stops here and says so in the summary; dry-run files must
   never be published as a release. The runner musl path is
   staged and unproven until the first dispatch goes green (the
   proof rootfs used a `rust:alpine` builder,
   [pure-libc.md](pure-libc.md)).
3. **sign** (only job with `id-token`/`attestations` write,
   behind the `pure-alpha` GitHub Environment): re-runs the gate
   checks, downloads the exact unsigned artifact, re-verifies
   hashes, then:
   - `cosign sign-blob` keyless (GitHub OIDC → Fulcio/Rekor) for
     every artifact plus `manifest.json`, `SHA256SUMS`, and the
     SBOMs, one `.sigstore.json` bundle each;
   - `cosign attest-blob --type spdxjson` binding the SBOM to
     the rootfs tarball;
   - `actions/attest-build-provenance` over the artifact set;
   - in-job verification of every signature and attestation
     before upload. A signature that does not verify fails the
     run; nothing is uploaded signed-but-unverified.
4. **No release is created.** A human downloads the signed run
   artifact, re-verifies locally (below), and uploads to a
   GitHub Release by hand. Nothing is published from a dirty
   tree; the manifest carries the exact `git_rev`.

There is no release signing key to steal, rotate, or leak:
keyless signing identity is the workflow itself
(`pure-alpha-artifacts.yml` on `main`/`v2*`), recorded in Rekor.
That identity is also the limit: it proves this workflow built
these bytes from this commit, not that the bytes are safe, CVE
free, or audited. Security scan results stay in
[security-scans.md](security-scans.md).

## SBOM honesty

Syft cannot see inside static binaries. `sbom.spdx.json` is
generated from `Cargo.lock`, the inventory the Oxidation
binaries were built from; `sbom-rootfs.spdx.json` is a
supplementary directory scan. uutils coreutils (and nushell /
ntpd-rs / sudo-rs when they join the rootfs) are pinned external
components recorded in [pure-libc.md](pure-libc.md); they must be
added to the SBOM generation in the same change that adds them
to the artifact, or the SBOM under-reports and must say so in
the release notes. The kernel donor's exact version and source
pin ship as `kernel-donor.txt` hashed into the manifest; it is
not yet an SPDX package entry, and the SBOM under-reports
until it is.

## Verify a download

```sh
# 1. Hashes against the manifest (offline, no tools beyond python3)
python3 scripts/pure-artifacts.py verify --dir .
sha256sum -c SHA256SUMS

# 2. Cosign keyless signatures (identity = this workflow on main/v2*)
python3 scripts/pure-artifacts.py verify --dir . --cosign
# or per file:
cosign verify-blob \
  --bundle oxidation-pure-<version>-bronze-x86_64-rootfs.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/chrispan0/oxidation/\.github/workflows/pure-alpha-artifacts\.yml@refs/(heads/main|tags/v2.*)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  oxidation-pure-<version>-bronze-x86_64-rootfs.tar.gz

# 3. SBOM attestation bound to the rootfs
cosign verify-blob-attestation \
  --bundle oxidation-pure-<version>-bronze-x86_64-rootfs.tar.gz.sbom.sigstore.json \
  --type spdxjson \
  --certificate-identity-regexp '^https://github\.com/chrispan0/oxidation/\.github/workflows/pure-alpha-artifacts\.yml@refs/(heads/main|tags/v2.*)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  oxidation-pure-<version>-bronze-x86_64-rootfs.tar.gz

# 4. Build provenance (SLSA) per artifact
gh attestation verify oxidation-pure-<version>-bronze-x86_64-rootfs.tar.gz \
  --repo chrispan0/oxidation
```

Check `manifest.json` too: `git_rev` must be the release commit,
`keyless` must be `true`, and the artifact hashes must match
what you downloaded. A bundle that verifies against a different
workflow path or ref is not an Oxidation Pure release, whatever
the filename says.

## Open gates before first signed alpha

- `pure-alpha` environment required reviewers configured in repo
  Settings (until then it is a named placeholder).
- SBOM completeness for external components: the kernel donor
  ships as `kernel-donor.txt` provenance hashed into the
  manifest, but is not yet an SPDX package entry in
  `sbom.spdx.json`.
- Alpha product gates themselves (persistent root, installer,
  console password, default-deny firewall) in
  [pure.md](pure.md). Signing a proof image does not make it a
  release.
