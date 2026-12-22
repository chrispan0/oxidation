# Image size audit

Measured 2026-12-21 on the laptop, `podman image inspect` size
(uncompressed layer bytes, amd64). Base is the pinned AlmaLinux 10 bootc
image; "before" is `localhost/oxidation:w4-security` built from `de041cd`.

| Image | Size (bytes) | Size |
|---|---|---|
| AlmaLinux 10 bootc base (pinned digest) | 1,558,568,515 | 1.56 GB |
| Oxidation before (two dnf layers) | 1,987,644,181 | 1.99 GB |
| Oxidation after (one dnf layer) | 1,919,205,280 | 1.92 GB |

Saving: 68,438,901 bytes (68.4 MB, 3.4%) with an identical RPM set
(521 packages, `rpm -qa` diff empty), identical overlay configs,
Plymouth theme still embedded in the initramfs, `oxidation` SELinux
module still loaded in the policy store, and `bootc container lint`
passing (14 checks).

## Where the bytes were

Oxidation's own layers before the merge:

| Layer | Size |
|---|---|
| dnf server packages (fish, helix, atuin, Cockpit, cloud-init, ...) | 238 MB |
| Plymouth + SELinux module + dracut initramfs rebuild | 165 MB |
| Rust userspace + self-built tools (`COPY --from=builder`) | 25.3 MB |

The packages Oxidation adds over the base total only ~168 MB installed
(largest: fish 41 MB, helix 21 MB, atuin 16 MB, uutils-coreutils 14 MB,
cloud-init 6.7 MB, Cockpit ~9 MB across its packages). The rest of the
layer bytes were copies of state files that every dnf/semodule
transaction rewrites in full:

- `/usr/share/rpm/rpmdb.sqlite`: 43 MB, recopied by each dnf layer.
- `/etc/selinux/targeted/active` policy store: 16 MB, recopied when
  SELinux packages install and again when `semodule -i` runs.
- The rebuilt initramfs: 92 MB. This one is unavoidable while the
  Plymouth theme must be embedded (see below); the base image's copy
  stays in its layer underneath regardless.

So the fix is structural, not package removal: package install, rootfs
overlay, Plymouth theme selection, SELinux module compile/install and
the dracut rebuild now happen in a single `RUN` layer (335 MB instead
of 238 + 165 MB). Keep it that way: adding a second dnf or semodule
layer re-adds ~60 MB of dead copies. The overlay is applied after dnf
inside that layer so Oxidation configs still win over package files.

Two packages that used to arrive as side effects of the split
transactions are now named explicitly so they cannot silently drop
out: `dnf-plugins-core` (was an epel-release weak dep) and
`selinux-policy-extra` / `selinux-policy-targeted-extra` (came with
the old selinux-policy-devel transaction).

## Levers considered and not taken

- **Drop the dracut rebuild (~92 MB layer).** Biggest single lever,
  but the initramfs would no longer contain Plymouth or the Oxidation
  theme, losing the branded early-boot splash
  (docs/boot-splash.md). Feature loss, not a trim.
- **`tsflags=nodocs` (~9 MB measured across the added packages).**
  Removes man pages and docs for the added packages only; fish's help
  system is its man pages. Inconsistent with the base image, which
  keeps its docs. Rejected.
- **English-only locales for added packages (~2 MB).** Mostly
  firewalld translations. Small, and makes the added packages behave
  differently from the base. Rejected.
- **starship `--no-default-features` / dropping starship (13.3 MB).**
  Already documented in docs/rust-tools.md; loses battery/notify
  prompt modules. Product call, not a silent trim.
- **dracut `--compress "zstd -19"` (~4 MB measured: 92 MB -> 88 MB
  initramfs).** Costs minutes of single-threaded build time (or
  `-T0`, whose output varies with thread count and weakens
  `--reproducible`). Rejected for now.
- **Vacuuming rpmdb.sqlite (~1.5 MB).** Poking the rpmdb with sqlite
  in the Containerfile for 0.07% is not worth the fragility.
- **Removing base-image firmware/docs/locales.** Deleting files in a
  later layer does not shrink the OCI image; the base layers still
  carry them. It would only shrink the deployed filesystem, and
  firmware removal hurts hardware support (nvidia-gpu-firmware alone
  is 106 MB of the base). This only becomes an image-size lever if
  the published image is rechunked/squashed (see below).

## Rechunked publish prep (measured locally, not yet published)

`scripts/rechunk-image.sh` is the publish-prep step for a rechunked
OCI image. It is deliberately not a publish path:

- **Dry run by default.** It audits the local image layers
  (`podman image inspect` size/arch/`containers.bootc` label/layer
  count, plus the largest `podman history` layers), prints the exact
  planned command, and prints the measured numbers below. It changes
  nothing.
- **`--apply` is local only.** Source and output must be
  `localhost/...` tag refs (defaults `localhost/oxidation:dev` ->
  `localhost/oxidation:rechunked`, `--max-layers 128`); registry and
  digest refs, `--push`/`--publish`/`--sign` flags, and publish
  environment variables are refused. The script contains no registry
  push, signing, or attestation step at all.
- **Tool:** `rpm-ostree compose build-chunked-oci --bootc
  --format-version=2`, which rebuilds layers from the final
  filesystem grouped by RPM package, so unchanged packages keep
  byte-identical layer digests across releases and bootc clients skip
  them. Plain `--apply` needs `rpm-ostree` on the host and exits 3
  with a plain blocker when it is missing.
- **`--apply --in-image`** uses the `rpm-ostree` shipped inside the
  source image (2026.3 in the measured image), so no host install is
  needed: the source is exported to an isolated containers-storage
  under the cache dir, rechunked there by a `--privileged` rootless
  container running the source image, and imported back into host
  storage. Host storage is never mounted into the tool container.
- **After a local rechunk** the script re-audits the output, checks
  `containers.bootc=1`, and runs `bootc container lint` plus the
  `oxctl status` smoke in the rechunked image.

### Measured 2026-12-21 (laptop, rootless, in-image route)

Source `localhost/oxidation:w5-size` (amd64, the 1.92 GB image
above; it predates the wave 7 web UI, so it has no
`oxidation-web` binary), `--max-layers 128`, rechunk wall time
~110 s for the `build-chunked-oci` step. Nothing was pushed or
signed; the output exists only in local storage as
`localhost/oxidation:rechunked-w9`.

| Metric | Source | Rechunked | Delta |
|---|---|---|---|
| Image size, uncompressed (inspect) | 1,919,210,912 B | 1,799,692,876 B | -119,518,036 B (-119.5 MB, -6.2%) |
| oci-dir total, gzip layers | 1,103,962,312 B | 989,221,489 B | -114,740,823 B (-114.7 MB, -10.4%) |
| Layers | 71 | 129 | +58 |
| Largest layer | 335 MB (dnf) | 211 MB (unpackaged + initramfs) | -124 MB |
| Median layer | - | 7.7 MB | - |

Content identity, all measured on the rechunked output: `rpm -qa`
identical to the source (521 packages, diff empty),
`ostree.final-diffid` unchanged, labels preserved plus
`oxidation.rechunked=1`, SELinux `oxidation` module present in the
policy store, initramfs 96,119,386 B, `bootc container lint` 14
checks passed (1 skipped), `oxctl status` OK. The saving lands
inside the old estimate (90-150 MB uncompressed); the compressed
saving is larger than expected because dead copies of the rpmdb and
SELinux store do not compress to nothing.

Not measured yet: any update delta. The update win (unchanged
package chunks skipped; config/Rust-only changes drop from a
~25-335 MB layer re-download to changed chunks, kernel bumps to
roughly kernel+initramfs chunks) is still the design claim of
build-chunked-oci, not an Oxidation measurement. First rechunked
publish is still a full download for existing deployments (no shared
layer digests with the plain build).

Blockers before `publish.yml` may ship a rechunked image, in order:

1. ~~Run `--apply` and record the measured audit~~ Done 2026-12-21
   via `--in-image` (above), on the w5 image. Re-measure on the
   current `main` image before publishing; layer count 129 at
   `--max-layers 128` (cap plus the reserved layer) is acceptable
   for podman 5+, tune only if a client proves otherwise.
2. ~~Prove content identity~~ Done for the w5 image (above). Repeat
   `rpm -qa` diff + lint on the exact publish candidate.
3. Wire rechunking into `publish.yml` **before** SBOM generation, so
   the SBOM, cosign signature, and provenance attestation all bind to
   the rechunked digest, never the plain build. Keep the existing
   dry-run/publish gating exactly as it is. Wave 10 dry-run step
   done: opt-in `rechunk_dry_run` dispatch input (default off, tag
   pushes never set it) runs `scripts/rechunk-publish-check.sh`
   (static gating/order audit; state WIRED-DRY-RUN) plus
   `rechunk-image.sh --dry-run` after build+lint and before SBOM.
   It does not rechunk or retag, so SBOM/signature/provenance still
   bind to the plain build. The `--apply` wiring (rechunk locally,
   point `LOCAL_IMAGE` at the rechunked ref before SBOM, gate it so
   a plain dry run SBOMs what it claims) is still open, as is
   re-measuring on the current `main` image (step 1). The checker
   also warns that publish actions are tag-pinned, not SHA-pinned,
   in a privileged (id-token/packages/attestations) job; pinning
   them and deciding on an environment approval for tag publishes
   are pre-release blockers, separate from rechunk.
4. Test `bootc upgrade` from a non-rechunked deployment to the
   rechunked image (and rollback), plus the arm64 image, before any
   `v*` tag. This also produces the first real update-delta number.
