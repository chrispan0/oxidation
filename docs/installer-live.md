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
`oxidation-answers.toml`. The GUI is SSH-key-only. It does not accept or
download password hashes. For [password-backed sudo](installer.md#password-backed-sudo),
add a crypt hash offline to a private copy and opt in at render time.

## Render a Kickstart and preview the ISO build

Review the exported file and make sure it satisfies the
[Kickstart requirements](installer.md#kickstart). Use a real SSH public
key and check the target disk and image. The default command below locks
both passwords and omits any answer-file hash. The admin can log in with
an SSH key but has no root access.

```sh
oxidation-installer --kickstart --answer-file oxidation-answers.toml > oxidation.ks
scripts/build-iso.sh --dry-run --kickstart oxidation.ks localhost/oxidation:dev
```

Replace `localhost/oxidation:dev` with the image intended for installation.
Anaconda's `clearpart` erases the selected disk when the Kickstart is used
for a real installation.

A real BIB build requires rootful Podman (sudo locally or the CI ISO proof
workflow) because bootc-image-builder refuses rootless Podman. The CI
workflow's BIB ISO installed and booted on 2026-12-22 on commit `c217443`
([gate record](release-gates.md#ci-iso-proof)), without the GUI. The rootless
proof ISO below is a separate artifact.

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

A real `--live-gui` build is refused, on purpose, and the root cause
is now pinned down (2026-12-22). BIB's `[customizations.kernel]`
append sets installed-system kernel arguments, not ISO-boot
arguments, so building this config as-is would start the dry-run GUI
on every boot of the installed system. And BIB installer
customizations are only Kickstart contents and Anaconda module
enable/disable: there is no knob to inject files into Anaconda's
`install.img`, which is the installer environment rather than the
payload root filesystem and contains no Oxidation GUI unit or
binary. So this config can never start the GUI in the installer.
The dry-run prints a warning to that effect. Lifting the refusal
needs an upstream BIB feature (ISO-boot kernel arguments plus
install.img file injection, or a live rootfs ISO type), not just a
boot test. Until then no BIB ISO is claimed to boot into the GUI;
the rootless proof route below injects the GUI into `install.img`
itself.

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
any screendump for boot evidence. The check leaves `boot_tested=no`. The
structural mode has passed on a BIB ISO in CI
([gate record](release-gates.md#ci-iso-proof)). The live GUI's kernel append scope still requires separate evidence.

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
It is not a Secure Boot test, not a live-GUI check, and not bootc
image-builder provenance. Install and boot share one scratch copy of the
OVMF variables, so UEFI boot entries survive. It never edits the manifest
or `boot_tested`. `.github/workflows/iso-proof.yml` runs it in CI.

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
scripts/iso-install-test.sh --key ~/.ssh/id_ed25519 \
  output/rootless-proof/oxidation-proof.iso
```

`scripts/live-gui-iso-check.sh` is not part of this plain proof
procedure: on an ISO built without `--live-gui-args` it is expected
to fail (no GUI boot args, and no GUI unit or binary in
`install.img`). With `--live-gui-args` (below) the builder injects
the GUI and already gates the manifest on that check passing.

This is a proof ISO, not a BIB ISO: no `/.treeinfo`, base-distro
Anaconda installer environment, manifest `mode=rootless-proof-not-bib`
and `boot_tested=no`. It proves install and first boot of the embedded
image; it does not prove the BIB ISO or Secure Boot.

Both ISO routes rebrand before checksum/manifest
(`scripts/rebrand-iso.sh`, fail-closed): ISO volume label
`OXIDATION_1_0_AZURE` (the name Ventoy and firmware show), GRUB menu
titles with the stage2 `LABEL=` rewritten in lockstep, and
`/images/product.img`, Anaconda's supported branding overlay
(`installer/anaconda-branding/`), which replaces the installer
`.buildstamp`, os-release, Anaconda profile (`efi_dir=oxidation`),
sidebar/topbar artwork and stylesheet in the installer environment.
The BIB route (`scripts/build-iso.sh`) applies the same rebrand to
the builder's `install.iso`; the beta workflow stages the download
as `oxidation-1.0-azure-x86_64.iso`. Upstream mirror URLs, GPG key
paths and package vendor metadata are unchanged, and the honest base
attribution stays in these docs.

With `--live-gui-args` the builder also injects the GUI unit and
binary, taken from the payload image itself, into Anaconda's
`install.img` (`scripts/inject-live-gui-install-img.sh`: squashfs
pseudo-file transcode preserving modes, owners and SELinux labels,
root-owned unit `0644`/`systemd_unit_file_t` and binary
`0755`/`bin_t`, exactly two paths added or the build fails), puts
`oxidation.live=1 systemd.wants=oxidation-installer-gui.service` on
the ISO boot entry, and refuses to write the manifest/checksum
unless `scripts/live-gui-iso-check.sh` passes on the finished ISO.
The Kickstart gains a `%pre` probe that curls
`http://127.0.0.1:7878/` in the installer environment and logs
`OXIDATION_LIVE_GUI_HTTP=<code>` (plus unit status/journal on
failure) to the serial console without blocking the install. That
marker, not the structural gate, is the evidence the GUI actually
starts in the installer environment.

Recorded run, 2026-12-22: proof ISO built with `--live-gui-args`
(SHA-256
`937f2b06d8de65393d0da516fb66dbf09033aa03105c20a34c3ae265b103209a`,
image `localhost/oxidation:dev`, AlmaLinux 10.3 boot ISO base)
passed `live-gui-iso-check.sh` (`live_gui_gate=pass` in the
manifest), booted in QEMU with `OXIDATION_LIVE_GUI_HTTP=200` on the
serial console during Anaconda `%pre`, installed unattended in
146s, and the installed disk booted key-only SSH, systemd
`running`, SELinux Enforcing, with no `oxidation.live` on the
installed kernel command line. That is GUI-in-installer evidence
for the rootless proof ISO only, not for a BIB ISO. Note the GUI is loopback-only
and the proof Kickstart still installs unattended: this proves the
GUI runs alongside Anaconda, not that a user can drive an install
from it. A usable live installer still needs a live session with a
browser or SSH port-forward, as above.

Recorded run, 2026-12-22: proof ISO SHA-256
`8100ff8fe0d4c96a2c33bfc874a21c631aa25d91fb6fccaa74ebecdd388c456e`
(AlmaLinux 10.3 boot ISO base, Oxidation image
`localhost/oxidation:wave28-bootproof`), unattended install 115s,
installed disk booted with key-only SSH as `oxidation`, PID 1 systemd,
systemd running, SELinux Enforcing, booted deployment
`ostree-unverified-image:oci:/run/install/repo/container` via
rpm-ostree status (`bootc status` is root-only).

## Personal interactive graphical ISO (rootless)

`scripts/build-iso-rootless-proof.sh --interactive-gui
--ssh-pubkey-file <pubkey>` builds the same rootless remaster with a
graphical Anaconda Kickstart instead of the unattended text proof:
`graphical` + `inst.graphical` (never `inst.text`), prefilled
locale/keyboard/timezone/network, root locked, and deliberately
no `ignoredisk`/`clearpart`/`autopart`/`part`, so no disk is touched
until the person at the console picks an Installation Destination and
begins the install. It reboots after install instead of powering off.
No user is pre-created: a Kickstart user greys out the User Creation
spoke (verified 2026-12-23), so with root locked Anaconda requires
creating an admin user with a password in the GUI, giving
console/Cockpit/sudo access. The given SSH key is installed by a
`%post` script for every regular user created, so key login works
whatever username is chosen. There is no `sshkey` directive: it
crashes Anaconda at "Creating users" when that user was not created
(verified 2026-12-23). Anaconda enables Begin Installation even with no
user created and root disabled (verified 2026-12-23), so the `%post`
fallback also creates a locked `oxidation` wheel admin with the key
and NOPASSWD sudo in that case; set a password with `passwd` after
first SSH login if Cockpit/console access is wanted. Because it embeds a named person's public key it is a
personal VM/machine ISO, never a public download; the public beta ISO
is `scripts/build-iso.sh --public-beta` (no embedded user or key).
The manifest records `installer_mode=interactive-graphical` and
`disk_directives=none-user-selected`.

## Live GUI gate: kernel append is not enough

`scripts/live-gui-iso-check.sh <iso>` checks both legs: the ISO boot
entry carries `oxidation.live=1` + `systemd.wants=...`, and
Anaconda's `/images/install.img` contains the GUI unit and
`/usr/libexec/oxidation-installer`. On 2026-12-22 a rootless proof ISO
built with `--live-gui-args` (append only, at the time) passed the
append leg and failed the install.img leg: the Anaconda environment
is not the payload root filesystem and contains no Oxidation unit or
binary. A kernel append alone therefore cannot start the GUI in the
ISO boot environment, whether it comes from BIB
`[customizations.kernel]` (which in any case targets the installed
system, above) or a hand-edited grub entry. The rootless proof
builder now does the GUI injection into `install.img` and gates the
manifest on this check; the `%pre` serial marker is the boot
evidence. Real `--live-gui` BIB builds stay refused until BIB can
inject into `install.img` or ship a live rootfs ISO.
