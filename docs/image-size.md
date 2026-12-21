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

## Next lever if size matters more

Publish a rechunked OCI image (`rpm-ostree compose build-chunked-oci`
or `bootc container rechunk` in the publish workflow). Rechunking
rebuilds layers from the final filesystem, so dead copies (base
initramfs, old rpmdb/policy store) disappear and layer boundaries
follow packages, which also improves bootc update deltas. It changes
the publish pipeline and needs its own test pass (signing, SBOM,
update from a non-rechunked deployment), so it was not folded into
this trim.
