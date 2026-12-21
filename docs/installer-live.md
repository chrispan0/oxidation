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
access. Today's build script produces an Anaconda installer ISO. The
live-session GUI boot path described above requires a separate live
environment.

## Check ISO readiness without building

`scripts/iso-readiness-check.sh` is a dry check (no sudo, network, or
Podman): installer GUI/Kickstart assets present, the Containerfile
copies them to the paths the Rust build embeds, the live GUI unit
wiring passes `scripts/live-gui-check.sh`, and `build-iso.sh --dry-run`
renders an Anaconda ISO command with and without a rendered Kickstart.
Passing it does not prove the ISO boots; that still needs a rootful
build and a boot test.
