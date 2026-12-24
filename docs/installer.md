# Installer

`oxidation-installer` (crates/oxidation-installer) is answer-file driven
and dry-run-first. It is std-only Rust: a small TOML-ish parser for the
subset below, validation, hardware probes from `/sys` + `/proc`, an
interactive prompt flow, and a printed install plan.

**Destructive installation is still unimplemented in `oxidation-installer`.**
Its dry-run describes the proposed bootc install flow. The separate
Kickstart output can instruct Anaconda to erase and install to a disk.

## Usage

```
oxidation-installer --check                       # hardware probes
oxidation-installer --print-example               # answer-file template
oxidation-installer --kickstart [--answer-file FILE [--output NEWFILE]]
oxidation-installer --kickstart --answer-file FILE --use-password-hash --output NEWFILE
oxidation-installer --answer-file FILE --dry-run  # validate + print plan
oxidation-installer --answer-file FILE --validate-only
oxidation-installer --answer-file FILE --safety-check   # destructive-install gate, read-only
oxidation-installer --answer-file FILE --exec-plan      # validated execution plan, dry run only
oxidation-installer --answer-file FILE --disposable-check     # disposable-image gate, read-only
oxidation-installer --answer-file FILE --disposable-rehearsal # GPT write inside image file only
oxidation-installer --dry-run                     # labelled EXAMPLE plan
oxidation-installer --interactive [--output FILE] # prompts, then plan
oxidation-installer --tui [--output FILE]
oxidation-installer --tui-frame [STEP]
oxidation-installer --gui [--port N]
oxidation-installer                               # interactive on a TTY
```

Exit codes: `0` ok, `1` I/O error, `2` invalid answer file / usage.
Warnings (tag-only image pin, permissive SELinux, `wipe = false`,
missing SSH key for Kickstart) print but do not fail validation.
Dry-run, validation, preflight and Kickstart output state that the
default Kickstart gives the locked, key-only admin NOPASSWD sudo
(the key is root-equivalent).

## Answer file

TOML-ish subset only: `[section]` headers, `key = value` where value is
a quoted string, integer, `true`/`false`, or an array of quoted
strings; `#` comments (a `#` inside a quoted string is literal).
Anything else, unknown sections/keys, and duplicate keys are errors
with line numbers. Typos must not silently install the wrong thing.

```toml
[system]
hostname = "oxidation-01"        # RFC hostname
timezone = "America/Toronto"     # UTC or Area/City
locale = "en_US.UTF-8"
selinux = "enforcing"            # enforcing | permissive (no disabled)
secure_boot = true

[disk]
device = "/dev/vda"              # whole disk only: /dev/vda, /dev/nvme0n1,
                                 # /dev/mmcblk0 (partitions rejected)
wipe = true
efi_size_mib = 512               # 128..=4096
boot_size_mib = 1024             # 512..=8192
# serial = "WD-12345678"         # safety pin: exact probed serial
# size_bytes = 68719476736       # safety pin: exact size in bytes

# [safety]                       # destructive-install gate, see below
# wipe_phrase = "WIPE /dev/vda SERIAL WD-12345678"
# backup_verified = true
# backup_location = "/mnt/backup/vda.img"  # not on the target disk
# rollback_plan = "boot rescue USB and restore the disk image"

[image]
ref = "ghcr.io/chrispan0/oxidation:v1.0.0"   # planned release tag, or use a digest pin

[user]
name = "admin"                   # lowercase login, never root
ssh_authorized_keys = ["ssh-ed25519 AAAA... admin@example"]
# password_hash = "$6$..."       # only with --use-password-hash; keep private

[network]
mode = "dhcp"
# address = "192.0.2.10/24"      # for mode = "static", set address and gateway
# gateway = "192.0.2.1"
# dns = ["192.0.2.53"]
```

Validation rules worth knowing:

- A plaintext `password` key anywhere is rejected. `password_hash` accepts
  complete `$y$`, `$6$`, `$5$`, `$2b$` or `$2y$` crypt values only. SHA
  rounds are canonical decimal 1000 through 999999999, bcrypt costs are
  two digits 04 through 31, and every other field uses the crypt alphabet.
  Whitespace, quotes, escapes, `#`, extra `$` separators and other
  Kickstart syntax fail. Validation checks the shape, not whether the
  password works. A hash alone validates but Kickstart needs an SSH key.
  Crypt-like values elsewhere and in CLI arguments are refused without echo.
- SSH keys must start with a recognised key type
  (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-*`, `sk-ssh-ed25519@openssh.com`).
- The optional `[network]` section defaults to DHCP. DHCP forbids
  `address`, `gateway`, and `dns`, including an empty DNS list.
  Static mode requires an IPv4 or IPv6 CIDR `address` and a `gateway`
  IP. Prefix lengths range from 0 to 32 for IPv4 and 0 to 128 for IPv6.
  The optional `dns` list accepts IPv4 and IPv6 addresses.
  Existing files can still use `dhcp = true` or `dhcp = false` in
  place of `mode`. The same validation rules apply.
- `image.ref` must pin a tag or digest; digest pins get no warning.

## `--check` probes

Architecture, UEFI presence (`/sys/firmware/efi`), Secure Boot state
(parsed from the `SecureBoot-*` efivar), TPM device, total memory,
x86-64-v3 CPU flags (the EL10 baseline, only meaningful on x86_64),
and block devices from `/sys/block` with sizes/models/removable flag.
Everything is read-only and works in a container (it just reports
"no UEFI / no disks" there).

## Dry-run plan

The plan names the GPT layout (EFI vfat, `/boot` ext4, immutable root
xfs/OSTree layout, with correct partition naming for `vda1` vs
`nvme0n1p1`), the equivalent
`bootc install to-disk --source-imgref docker://<ref> <disk>` command,
the first-boot seed (cloud-init/Ignition: hostname, timezone, locale,
SELinux mode, admin user with key count, password hash redacted,
network), services to enable, and the update/rollback story afterwards
(`oxctl update-check`, `bootc upgrade`, `oxctl rollback-list`).

## Destructive-install safety check

`--safety-check` evaluates, read-only, the gate a future destructive
install must pass: pinned disk serial + exact size matching the
probed disk, refusal of system/live-media/mounted/swap disks, the
exact `WIPE <device> SERIAL <serial>` phrase, off-disk backup and
rollback declarations, and partition-plan validation (GPT reserves,
alignment, minimum sizes, fits the disk). Exit `0` means every guard
passed, `1` means an unreadable answer file, and `2` means a failed
check or invalid input. Passing executes nothing. `--check` prints serials and byte
sizes for pinning, and the dry-run plan shows the gate state.
Full design and threat model: [installer-safety.md](installer-safety.md).
Run `oxidation-installer --answer-file answers.toml --safety-check` in a
trusted live environment on the machine whose disk will be erased, not
on the build host. Stop if it fails. The renderer does not run this probe
and Anaconda's `clearpart` does erase the selected disk.

Use `--exec-plan` to review the proposed arguments and gates after the disk
safety, backup evidence, and preflight checks pass. See the
[execution-plan dry run](installer-safety.md#execution-plan-dry-run) for the
required evidence and checks.

## Interactive mode

Prompts for hostname, timezone, target disk (defaulting to the first
disk `--check` sees), wipe confirmation, image ref, admin user, SSH key
or password hash, DHCP vs static networking, and telemetry consent
(default no; explains the aggregate payload, that yes opts in to
`https://telemetry.oxidation.me` via the shipped weekly timer, and
turn-off via the client's `opt-out --send-delete`). The GUI front end is held to the next
beta and is not an Azure gate. A password-only answer
file validates but cannot render a Kickstart. Invalid answers
re-prompt with a hint; EOF takes defaults and lets final validation
report what is missing rather than hanging. `--output FILE` writes the
answers back out as an answer file (round-trips through the parser),
so the same settings can be saved and reviewed as an answer file.
Static settings require both an address and a gateway in each wizard.

## Terminal wizard

Run `oxidation-installer --tui` and enter one command per line. It starts
with the installer defaults and requires you to select a disk and
explicitly acknowledge the wipe before advancing.

| Step | Fields |
| --- | --- |
| Disk | `disk`, `wipe`, `efi_size_mib`, `boot_size_mib` |
| Network | `dhcp`, `address` (CIDR), `gateway`, `dns` (comma-separated IPs) |
| User | `hostname`, `timezone`, `locale`, `username` |
| SSH | `ssh_key` (appends one public key), `password_hash` (private file only) |
| Update | `image` (an OCI reference with a tag or digest) |
| Review | Review the plan and enter `confirm` |

Use `field=value` on the current step and `n` or `next` to validate and
advance. Boolean fields accept `yes`, `no`, `true`, or `false`. An empty
value clears `address`, `gateway`, `dns`, all SSH keys via `ssh_key=`,
or the password hash via `password_hash=`. Use `b` or `back` to return
to an earlier step. Password hashes are redacted in frames and the plan.

Review confirmation validates the full configuration, prints the dry-run
plan, and exits with code `0`. With `oxidation-installer --tui --output FILE`,
successful confirmation also saves the answer file and prints its path.
On Unix, the file is created with mode `0600` because it may contain a
password hash. If the destination already exists, the wizard leaves it
untouched and exits with code `2`.

Use `q` or `quit` to abort. End of input also aborts. Both exit with code
`1` and write no answer file. The wizard only performs a dry run.
`--output` saves answers with `--tui` and `--interactive`, or the rendered
file with `--kickstart --answer-file FILE`. Terminal input can echo as
you type. For private media use the file method below instead of pasting
credentials into a wizard.

Run `oxidation-installer --tui-frame [STEP]` to print a single frame using
the built-in example. Omit `STEP` for Disk or supply `disk`, `network`,
`user`, `ssh`, `update`, or `review`. An unknown step exits with code `2`.

## Browser GUI prototype

Run `oxidation-installer --gui` and open
`http://127.0.0.1:7878/`. Use `--gui --port N` to choose a port from
1 through 65535. The server listens on IPv4 localhost only. Stop it with
Ctrl-C.

Use Back and Next to move through the same six steps. The browser is
SSH-key-only: it has no hash field, rejects a submitted hash without
echoing it and never puts one in its plan or download. Enter one public key
per line. Use **Validate on server (dry run)** to check the answers and
unlock **Download answer file**. Review warns that the admin has no root
access by default. The browser controls download permissions. Make a
private copy before adding a hash offline. The Install button stays
disabled. See the
[live GUI prototype guide](installer-live.md) for boot activation and
exporting answers to Kickstart.

## Kickstart

Render a standalone Anaconda Kickstart from a validated answer file:

```sh
umask 077
mkdir -p output
work=$(mktemp -d "$PWD/output/installer.XXXXXXXX") || exit 1
answers="$work/answers.toml"
cargo build -p oxidation-installer
target/debug/oxidation-installer --print-example > "$answers"
# Edit the answer file with your real SSH public key, target disk, and image.
target/debug/oxidation-installer --kickstart --answer-file "$answers" --output "$work/locked.ks"
```

Running `--kickstart` alone emits a labeled example with an unusable
sample SSH key. Replace all placeholders before installing, including
the sample key and any `@@…@@` markers if adapting the raw template in
`installer/oxidation.ks.in`. Verify the disk, image, and public key
against the target. **Anaconda's `clearpart` erases the selected disk.**

The renderer requires `disk.wipe = true`, enforcing SELinux, and at
least one SSH public key. It emits a DHCP or static network directive
from the answer file. Static IPv4 uses an address and dotted netmask.
Static IPv6 uses an address with a prefix length and disables IPv4.
The directive includes the gateway and any configured DNS servers.
The renderer emits a UEFI/GPT
layout. By default it locks the root and admin passwords and omits any
answer-file hash, so stdout and the Kickstart contain no password.
Because a locked password can never satisfy wheel's
password-required `sudo` (and root is locked too), a `%post` drop-in
(`/etc/sudoers.d/oxidation-admin`) grants the admin NOPASSWD sudo:
the SSH key is root-equivalent. stderr and a comment in the
Kickstart say so. Set a password and remove that file to require
one for sudo, or use password-backed sudo below. `--output NEWFILE` writes the same
locked content to a new 0600 file.

### Password-backed sudo

Use a strong, unique password per host. On a trusted machine, start with
the private answer file above, with no active `password_hash` entry.
The installer allows reopening `[user]`. In Bash, `mkpasswd` prompts
without putting the password in argv or shell history. Pipe the hash
directly into the file rather than printing it on the terminal:

```bash
set -o pipefail
chmod 600 "$answers" && printf '\n[user]\n' >> "$answers" &&
  mkpasswd -m yescrypt | sed 's/^/password_hash = "/; s/$/"/' >> "$answers"
```

Stop on error. Do not pass hashes as CLI arguments, paste them into the
browser, or commit the file. Run the [safety check](#destructive-install-safety-check)
on the target with the final answer file. Then opt in on the build host:

```sh
target/debug/oxidation-installer --kickstart --answer-file "$answers" --use-password-hash --output "$work/private.ks"
```

This flag needs both a file and `--output`. The output must not exist,
including as a symlink, and is created as 0600. Output and errors never
print the hash. Only the admin line becomes
`user --name=ADMIN --groups=wheel --iscrypted --password=HASH`. Root stays
`rootpw --lock`. Key-only SSH is unchanged and an SSH key is still
required. This mode adds no passwordless sudo; sudo uses the
embedded password.

The file embeds the hash, which allows offline guessing. Restrict the
answer file, Kickstart, builder `config.toml` and ISO to the operator.
`scripts/build-iso.sh --dry-run --kickstart` refuses a private Kickstart
without printing its contents. See
[credentials and private media](installer-safety.md#kickstart-credentials-and-private-media).
Installed behavior is unproven, so run the
[VM checks](operator-guide.md#root-access-on-an-installed-host).

The answer-file Secure Boot setting is not enforced by the Kickstart.

## ISO build and dry-run

```sh
scripts/build-iso.sh --dry-run
scripts/build-iso.sh --dry-run --public-beta localhost/oxidation:dev
scripts/build-iso.sh --dry-run --kickstart "$work/locked.ks" --output-dir "$work/iso" localhost/oxidation:dev  # locked file only
scripts/build-iso.sh --dry-run --live-gui localhost/oxidation:dev
```

`--public-beta` is the only mode whose ISO may be handed to anyone
else. It renders a graphical, interactive Anaconda installer (the
Localization, Network, Payloads, Storage, Timezone and Users modules)
with root locked and no embedded user, password or SSH key. The
Kickstart answers nothing destructive: no `clearpart`, `autopart`,
`part`, `ignoredisk` or `zerombr`, so the person installing chooses
the language, keyboard, timezone, network/hostname, installation
destination and partitioning, and creates the first admin account
(wheel, so sudo works with the password they set) in the User
Creation spoke. That account logs in on the console and Cockpit;
SSH password authentication is disabled in the image, so add an SSH
key after first login before relying on remote access. The
`Beta ISO` GitHub workflow (dispatch only) builds this ISO, audits
the Kickstart actually embedded in it, boots it in QEMU to the
installer summary hub with a blank scratch disk, verifies the disk
is untouched, and attaches the ISO to the workflow run as an
artifact. It creates no release and pushes no image.

Neither other ISO is a public download. The default (no flag) build
only adds a credential-less `oxidation` user to the builder's own
installer defaults, so it is neither interactive nor able to log
in. The CI ISO proof and rootless proof ISOs embed a throwaway SSH
key and an unattended Kickstart that erases a named disk. A private
`--kickstart` ISO embeds whatever account or key that Kickstart
carries. Keep all three private.

`--live-gui` previews the live GUI ISO wiring (kernel append
`oxidation.live=1 systemd.wants=oxidation-installer-gui.service` plus a
non-destructive guard Kickstart with no `clearpart`/`autopart`). It is
dry-run only and mutually exclusive with `--kickstart`; real builds are
refused because BIB's kernel append targets the installed system and
BIB cannot inject the GUI into Anaconda's `install.img`, which lacks
it. The rootless proof builder injects the GUI into `install.img`
instead. See the
[live GUI guide](installer-live.md#preview-the-iso-live-gui-wiring-dry-run-only).

Dry-run prints the shell-escaped Podman invocation and the TOML
configuration, including a locked Kickstart, without invoking Podman or
writing files. It uses the
host architecture to choose the default output directory. Kickstart
embedding uses Python 3 from the host.

For a real build, run the script from a root shell with the intended
image already in rootful Podman storage and at least 20 GiB free on the
output filesystem. Use the same arguments without `--dry-run`. The ISO
is written at `<output-dir>/bootiso/install.iso`, with `output/` for
x86_64 and `output-arm64/` for aarch64 when unspecified.

For a rendered Oxidation Kickstart, the script removes its standalone
`ostreecontainer` directive. Handwritten Kickstarts must omit it. The
positional image passed to the script determines what the ISO installs.
A real build writes the Kickstart into `config.toml` and the ISO. For a
private Kickstart use a fresh `--output-dir`. The builder creates a new
`bootiso` directory (0700), suppresses external builder logs and protects
the config and ISO (0600). The default build configuration supplies no
login credential. See the
[bootc-image-builder Kickstart documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/using_image_mode_for_rhel_to_build_deploy_and_manage_operating_systems/creating-bootc-compatible-base-disk-images-by-using-bootc-image-builder).

The bootc-image-builder (BIB) ISO from `scripts/build-iso.sh` installed and
booted in CI on 2026-12-22 on commit `c217443`
([gate record](release-gates.md#ci-iso-proof)). That run used the workflow's
own Kickstart, not one rendered by `oxidation-installer`. Building it needs
rootful Podman (sudo locally or the CI workflow). A separate
[rootless proof ISO](installer-live.md#rootless-proof-iso-non-sudo-not-bootc-image-builder)
installed unattended through Anaconda in 115s on 2026-12-22, and the
installed disk booted with key-only SSH, systemd `running`, and SELinux
Enforcing. Neither run proves `oxidation-installer`. A BIB ISO cannot start
the [live GUI](installer-live.md#live-gui-gate-kernel-append-is-not-enough),
because Anaconda's `install.img` contains no Oxidation GUI. The rootless
proof builder can inject it.
Upgrade and rollback from a signed release image are unproven; an
unsigned local KVM lab passed on older commits
([scope](release-gates.md#local-upgrade-and-rollback-proof)). See
[First boot](first-boot.md) for the independent staging tool.

`oxidation-installer --answer-file FILE --validate-only --json` prints
one JSON object: `valid`, `answer_file`, `errors`, `warnings`, and a
non-secret `summary` (hostname, timezone, locale, disk, image, network
mode, SELinux, Secure Boot). Password hashes, SSH keys, and safety pins
are never included. Exit 0 when valid, 2 when invalid, 1 when the file
cannot be read. Warnings include the default no-root-access notice.
Destructive installation remains unimplemented.
