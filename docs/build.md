# Building Oxidation OS

## One-command boot proof

From the repository root:

```sh
scripts/boot-proof.sh
```

Run on an x86_64 host with at least 20 GB free, rootless and rootful
Podman, QEMU, OpenSSH, Python 3, and OVMF for UEFI. The script uses KVM
when available. Base is AlmaLinux 10 bootc pinned by digest; budget
roughly 20 GB free (built image a few GB, qcow2 sparse). Add
`--dry-run` to check prerequisites and print the plan. If forwarded
ports 2222/9090 are held by the virt-manager VM, run
`OX_SSH_PORT=2223 OX_COCKPIT_PORT=9091 scripts/boot-proof.sh`.
A dirty checkout requires `--allow-dirty`. The record then says
`git_dirty=yes` because the image includes working-tree changes.

The image is stamped with its Git revision, so the age guard accepts a
cache-hit rebuild with an older `Created` timestamp when its clean revision
matches `HEAD`. Stale images with dirty or mismatched revisions are still refused.
Cached package layers can still be older than the revision, so a matching
label proves source identity, not package freshness.

| Leg | Check and failure triage |
|---|---|
| `preflight` | Checks tools, disk space, checkout and forwarded ports. If sudo authentication fails, check your sudo access. |
| `keygen` | Creates a throwaway Ed25519 key in a private temporary directory. Check permissions and OpenSSH errors here. Only the public key goes to the rootful builder. |
| `build-image` | Builds `localhost/oxidation:dev` from the checkout with rootless Podman. Read the image build output on failure. |
| `load-image` | Transfers the image into rootful Podman and compares image IDs. Check the load and inspect output. |
| `build-qcow2` | Converts the current image with bootc-image-builder. A failed conversion leaves `BUILD-INCOMPLETE.txt` beside the artifacts. Check the builder output. A qcow2 with an embedded key is a test artifact. |
| `verify` | Checks the disk, checksum, manifest, build timestamp, Git revision, image ID, and embedded public-key fingerprint. Rebuild if they disagree. The disk and manifest checksums must both match their pre-boot values before the script writes a proof record. |
| `boot-check` | Boots a snapshot and waits for a serial marker or SSH banner. Inspect `output/boot-test-serial.log` if QEMU exits early or times out. |
| `ssh-auth` | Authenticates as `oxidation` with the throwaway key and checks systemd as PID 1, a booted image in `bootc status --json`, and systemd state `running`. `--allow-degraded` explicitly accepts and records `degraded`. Check the reported SSH or guest status error. |
| `record` | Writes `output/qcow2/boot-proof.txt` with `result=pass`, artifact identity, timestamps and guest evidence. Check output directory permissions if the write fails. |

The script lists every host sudo command before requesting credentials.
`sudo -v` may ask for your password up front. The subsequent calls
usually use cached credentials, which can expire during the build.
They are `sudo podman load`, `sudo podman image inspect`, and
`sudo env OX_QCOW2_SSH_PUBKEY_FILE=… scripts/build-qcow2.sh`.
Inside the guest the probe may use `sudo -n bootc status --json`,
which cannot prompt. The temporary private key is removed on exit.
The proof record carries the result, and the build manifest keeps
`boot_tested=no`. The script moves an earlier proof record aside
before replacing its artifact.

This proof passed in CI on commit `4250336`
([gate record](release-gates.md#qcow2-boot-proof)). A pass covers only the
commit and artifact it names. A plain-ext4 virt-manager VM can show that systemd runs as
PID 1. A bootc proof also requires an authenticated guest session and
a booted image reported by bootc.

## Installer ISO

To build an ISO that installs with your own settings, follow the
[operator guide](operator-guide.md#option-c-installer-iso-with-your-own-settings).
To prove an unattended install and first boot, use
`scripts/iso-install-test.sh` ([guide](installer-live.md#prove-an-unattended-install-and-first-boot)).
The check below is weaker: it stops when the installer starts.

The ISO variant uses an existing fresh `localhost/oxidation:dev` in
rootful Podman. Refresh the image with the qcow2 flow above or build
it with `scripts/build-image.sh` and load it with
`podman save localhost/oxidation:dev | sudo podman load`.

```sh
OX_ISO_BOOT_MARKER='<extended regex for a line observed in the installer serial log>' scripts/boot-proof.sh --iso
```

Set the marker from a real installer serial log. The script fails
closed if it is unset, invalid, spans multiple lines, or matches an empty line. Add
`--dry-run` to see the QEMU plan and its scratch-disk path. The host
sudo calls are `sudo -v`, `sudo podman image inspect`, and
`sudo scripts/build-iso.sh`. QEMU attaches the ISO as a CD-ROM and
uses one temporary writable scratch disk with networking disabled.
The script stops QEMU when it observes the marker and records
`result=installer-reached-only` in `output/bootiso/boot-proof-iso.txt`.
Installation completion and boot of the installed system remain
unverified. For `boot-iso` failures, read the printed serial tail and
check the marker and `OX_ISO_BOOT_TIMEOUT`.

For a standalone qcow2 build, see `scripts/build-qcow2.sh --help`.
For VPS deployment, upload a suitable qcow2 or raw artifact to your
provider and configure the user and keys through cloud-init.

## ARM64

`scripts/build-arm64.sh` builds `localhost/oxidation:dev-arm64`. The
pinned base digest is a multi-arch index including arm64, and the
Containerfile has no arch-specific downloads. On an x86_64 host the
build still needs qemu-aarch64 binfmt registration (admin once, no
rootless route): without it the arm64 base pulls fine rootless but
every RUN step dies with `Exec format error`. Until that is enabled,
the native `ubuntu-24.04-arm` matrix job in `.github/workflows/image.yml`
is the ARM64 build/lint/smoke proof; qcow2/ISO/boot-test for arm64
remain unproven.
