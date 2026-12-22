# Live installer GUI prototype

The prototype validates installer answers and exports them from a browser.
It runs a dry run and leaves the Install button disabled. Destructive
installation in `oxidation-installer` is unimplemented.

## Start it in a live session

For a live environment containing the Oxidation root filesystem, add both
arguments to the kernel command line:

```text
oxidation.live=1 systemd.wants=oxidation-installer-gui.service
```

`systemd.wants=` requests a one-time start during boot.
`ConditionKernelCommandLine=oxidation.live=1` gates the service. The image
preset disables the unit and the Containerfile leaves it out of the
enable list. For a manual preview, run `oxidation-installer --gui`.

Open `http://127.0.0.1:7878/` in a browser in the live session. The service
listens only on IPv4 loopback. If the live session already offers SSH and
you have an account, forward the port from your workstation:

```sh
ssh -N -L 127.0.0.1:7878:127.0.0.1:7878 user@live-host
```

Then open the same URL in your workstation browser.

## Validate and export answers

Complete Disk, Network, User, SSH, and Update, then choose **Validate on
server (dry run)** on Review. The server checks the values using the CLI
answer-file validator. Fix any reported errors and validate again.
On success, the response includes a redacted dry-run plan and an
answer-file section. **Download answer file** saves that section as
`oxidation-answers.toml`. If you supplied a password hash, it appears in
the answer-file section and download, just as it does with
`--interactive --output`. Keep that file private.

## Render a Kickstart and preview the ISO build

Review the exported file and make sure it satisfies the
[Kickstart requirements](installer.md#kickstart). Use a real SSH public
key and check the target disk and image. The rendered Kickstart locks root
and admin passwords, omits any answer-file password hash, and ships with
no known password.

```sh
oxidation-installer --kickstart --answer-file oxidation-answers.toml > oxidation.ks
scripts/build-iso.sh --dry-run --kickstart oxidation.ks localhost/oxidation:dev
```

Replace `localhost/oxidation:dev` with the image intended for installation.
Anaconda's `clearpart` erases the selected disk when the Kickstart is used
for a real installation.

The BIB ISO has yet to be boot-tested. A real BIB build requires
rootful Podman (sudo locally or the CI ISO proof workflow);
bootc-image-builder refuses rootless Podman. A rootless proof ISO
installed and booted 2026-12-22 (see below), which does not prove the
BIB ISO.

## Preview the ISO live-GUI wiring (dry run only)

```sh
scripts/build-iso.sh --dry-run --live-gui localhost/oxidation:dev
```

`--live-gui` renders the bootc-image-builder config that would wire the
GUI into the ISO boot without a hand-set kernel flag:
`[customizations.kernel] append = "oxidation.live=1
systemd.wants=oxidation-installer-gui.service"`, plus a non-destructive
guard Kickstart (locked root, SELinux enforcing, and deliberately no
`clearpart`, `autopart`, partitioning, or `ostreecontainer` directive,
so this mode can never be the destructive install path). It is mutually
exclusive with `--kickstart`, and it fails closed if
`scripts/live-gui-check.sh` finds the unit/preset/listener wiring has
drifted. The default ISO dry-run renders no `oxidation.live` argument,
so the GUI is never enabled by accident.

A real `--live-gui` build is refused, on purpose. Two things are
unverified until an actual ISO boot test: whether the builder's kernel
append lands on the ISO boot or on the installed system (the latter
would start the dry-run GUI on every boot of an installed machine), and
whether `oxidation-installer-gui.service` and the installer binary
exist in the ISO boot environment at all, since the Anaconda
environment is not the payload root filesystem. Lifting the refusal
needs that boot test as evidence, in its own change. Until then the
live-session path above still requires a separate live environment,
and no ISO is claimed to boot into the GUI.

## Check ISO readiness without building

`scripts/iso-readiness-check.sh` is a dry check (no sudo, network, or
Podman): installer GUI/Kickstart assets present, the Containerfile
copies them to the paths the Rust build embeds, the live GUI unit
wiring passes `scripts/live-gui-check.sh`, `build-iso.sh --dry-run`
renders an Anaconda ISO command with and without a rendered Kickstart
and without enabling the live GUI, and the `--live-gui` dry-run config
TOML-parses with the exact kernel append and no destructive Kickstart
directive while real, combined, and repeated `--live-gui` invocations
are refused.

`scripts/iso-boot-test.sh --structural` checks the ISO's boot layout.
The default `--check` mode also boots it in QEMU and looks for a serial
marker or SSH banner. Exit 3 is inconclusive. Review the serial log and
any screendump for boot evidence. The check leaves `boot_tested=no` and
has yet to run on a real BIB ISO; it ran on the rootless proof ISO
above via iso-install-test.sh. The live GUI's kernel append scope still requires separate evidence.

## Prove an unattended install and first boot

`scripts/iso-install-test.sh` closes the gap `iso-boot-test.sh` leaves.
It needs no sudo and never touches a real disk. The ISO itself may come
from a CI artifact or a sudo build, because bootc-image-builder refuses
rootless Podman.

```
scripts/iso-install-test.sh --key ~/.ssh/oxidation-test --verify-manifest output/bootiso/install.iso
scripts/iso-install-test.sh --dry-run --key ~/.ssh/oxidation-test   # print both QEMU commands only
```

Phase 1 boots the ISO (read-only CD-ROM, UEFI) against a new empty
scratch disk and waits for QEMU to exit. Phase 2 boots only that disk
and polls key-only SSH on `localhost:2223` (`OX_SSH_PORT`; Cockpit is
forwarded on `OX_COCKPIT_PORT`, default 9091), so a VM on 2222 is not
disturbed.

Requirements on the ISO: the Kickstart must power off or reboot when the
install finishes, because QEMU runs with `-no-reboot` and its exit is the
finished signal. It must also authorize the public half of `--key` for
`--user` (default `oxidation`). The key must be mode 600.

Evidence printed on success: ISO sha256, install duration, SSH user,
PID 1 is systemd, systemd state `running` (`--allow-degraded` also
accepts `degraded`), `getenforce`, and the booted image from
`bootc status --json`. Serial logs and any timeout screendump go to
`--log-dir` (default `output/iso-install-test`).

Exit codes: 0 all probes passed; 1 failure (including QEMU exiting in
under `OX_ISO_INSTALL_MIN_SECONDS`, default 60, or SSH not working within
`--boot-timeout`); 2 usage error; 3 inconclusive, the installer was still
running at `--timeout` (slow TCG or a Kickstart that never powers off).
Exit 3 proves nothing either way.

The target must not exist or be an empty regular file, and may not alias
the ISO, its checksum or the manifest. A `--target` you supply is always
kept; otherwise the temp disk is deleted unless `--keep-target`.

Limits: this proves that this ISO installs and boots on a scratch disk.
It is not a Secure Boot test (OVMF without vars, so the installed disk
must boot via the EFI/BOOT fallback), not a live-GUI check, and not bootc
image-builder provenance. It never edits the manifest or `boot_tested`.
Running it from CI is a separate dispatch-workflow track and is not
wired by this script.

`tests/iso-manifest-guards.sh` uses fake Podman and a text fixture to
check artifact finalization. A failed checksum read, ISO size lookup,
or build timestamp lookup keeps `BUILD-INCOMPLETE.txt` in place.

## Rootless proof ISO (non-sudo, not bootc-image-builder)

`bootc-image-builder` refuses rootless Podman, so the BIB ISO needs
sudo locally or the dispatch-only CI ISO proof workflow. For local
install/boot evidence without sudo, `scripts/build-iso-rootless-proof.sh`
remasters a checksum-pinned AlmaLinux boot ISO with xorriso, embedding
the Oxidation image as an OCI layout at `/container` plus an unattended
Kickstart (`ostreecontainer --transport=oci`, key-only `oxidation`
user, `poweroff`):

```sh
scripts/build-iso-rootless-proof.sh --ssh-pubkey-file ~/.ssh/id_ed25519.pub
scripts/live-gui-iso-check.sh output/rootless-proof/oxidation-proof.iso
scripts/iso-install-test.sh --key ~/.ssh/id_ed25519 \
  output/rootless-proof/oxidation-proof.iso
```

This is a proof ISO, not a BIB ISO: no `/.treeinfo`, AlmaLinux
Anaconda installer environment, manifest `mode=rootless-proof-not-bib`
and `boot_tested=no`. It proves install and first boot of the embedded
image; it does not prove the BIB ISO or Secure Boot.

Recorded run, 2026-12-22: proof ISO SHA-256
`8100ff8fe0d4c96a2c33bfc874a21c631aa25d91fb6fccaa74ebecdd388c456e`
(AlmaLinux 10.3 boot ISO base, Oxidation image
`localhost/oxidation:wave28-bootproof`), unattended install 115s,
installed disk booted with key-only SSH as `oxidation`, PID 1 systemd,
systemd running, SELinux Enforcing, booted deployment
`ostree-unverified-image:oci:/run/install/repo/container` via
rpm-ostree status (`bootc status` is root-only).

## Live GUI gate: kernel append is not enough

`scripts/live-gui-iso-check.sh <iso>` checks both legs: the ISO boot
entry carries `oxidation.live=1` + `systemd.wants=...`, and
Anaconda's `/images/install.img` contains the GUI unit and
`/usr/libexec/oxidation-installer`. On 2026-12-22 a rootless proof ISO
built with `--live-gui-args` passed the append leg and failed the
install.img leg: the Anaconda environment is not the payload root
filesystem and contains no Oxidation unit or binary. A kernel append
alone therefore cannot start the GUI in the ISO boot environment,
whether it comes from BIB `[customizations.kernel]` or a hand-edited
grub entry. Lifting the `--live-gui` real-build refusal needs a live
rootfs ISO (GUI in the live squashfs) or GUI injection into
install.img, then a boot test showing the GUI answering on loopback.
Until then real `--live-gui` BIB builds stay refused.
