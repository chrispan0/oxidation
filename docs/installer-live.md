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

The ISO has yet to be boot-tested. A real ISO build remains blocked in
this development environment because it requires rootful Podman and sudo
access. Today's build script produces an Anaconda installer ISO.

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
has yet to run on a real Oxidation ISO because the rootful build needs
sudo. The live GUI's kernel append scope still requires separate evidence.

`tests/iso-manifest-guards.sh` uses fake Podman and a text fixture to
check artifact finalization. A failed checksum read, ISO size lookup,
or build timestamp lookup keeps `BUILD-INCOMPLETE.txt` in place.
