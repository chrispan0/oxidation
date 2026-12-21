# Installer

`oxidation-installer` (crates/oxidation-installer) is answer-file driven
and dry-run-first. It is std-only Rust: a small TOML-ish parser for the
subset below, validation, hardware probes from `/sys` + `/proc`, an
interactive prompt flow, and a printed install plan.

**It does not install yet.** No path partitions, formats, or writes to a
disk. `--dry-run` prints exactly what a real run would do; that honesty
is deliberate until the bootc install path is exercised end to end in a
VM (see roadmap: qcow2/raw/ISO via bootc-image-builder, Anaconda/bootc
ISO). When the destructive path lands it must require an explicit flag
plus the validated answer file, and re-check that the target disk is
not the live root.

## Usage

```
oxidation-installer --check                       # hardware probes
oxidation-installer --print-example               # answer-file template
oxidation-installer --answer-file FILE --dry-run  # validate + print plan
oxidation-installer --answer-file FILE --validate-only
oxidation-installer --dry-run                     # labelled EXAMPLE plan
oxidation-installer --interactive [--output FILE] # prompts, then plan
oxidation-installer                               # interactive on a TTY
```

Exit codes: `0` ok, `1` I/O error, `2` invalid answer file / usage.
Warnings (tag-only image pin, permissive SELinux, `wipe = false`,
password-only login) print but do not fail validation.

## Answer file

TOML-ish subset only: `[section]` headers, `key = value` where value is
a quoted string, integer, `true`/`false`, or an array of quoted
strings; `#` comments (a `#` inside a quoted string is literal).
Anything else, unknown sections/keys, and duplicate keys are errors
with line numbers — typos must not silently install the wrong thing.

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

[image]
ref = "ghcr.io/chrispan0/oxidation:0.1.0"   # tag or @sha256: digest pin

[user]
name = "admin"                   # lowercase login, never root
ssh_authorized_keys = ["ssh-ed25519 AAAA... admin@example"]
# password_hash = "$6$..."       # crypt hash only

[network]
dhcp = true
# address = "192.0.2.10/24"      # static: dhcp = false plus address
# gateway = "192.0.2.1"
# dns = ["192.0.2.53"]
```

Validation rules worth knowing:

- A plaintext `password` key anywhere is rejected. Use SSH keys
  (preferred) and/or `password_hash`; at least one login method is
  required, so an install can never lock itself out.
- SSH keys must start with a recognised key type
  (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-*`, `sk-ssh-ed25519@openssh.com`).
- Static networking requires a CIDR `address`; `address`/`gateway`
  with `dhcp = true` is a conflict error. Gateway/DNS must be IPs.
- `image.ref` must pin a tag or digest; digest pins get no warning.

## `--check` probes

Architecture, UEFI presence (`/sys/firmware/efi`), Secure Boot state
(parsed from the `SecureBoot-*` efivar), TPM device, total memory,
x86-64-v3 CPU flags (the EL10 baseline — only meaningful on x86_64),
and block devices from `/sys/block` with sizes/models/removable flag.
Everything is read-only and works in a container (it just reports
"no UEFI / no disks" there).

## Dry-run plan

The plan names the GPT layout (EFI vfat, `/boot` ext4, immutable root
xfs/OSTree layout, with correct partition naming for `vda1` vs
`nvme0n1p1`), the equivalent
`bootc install to-disk --source-imgref docker://<ref> <disk>` command,
the first-boot seed (cloud-init/Ignition: hostname, timezone, locale,
SELinux mode, admin user with key count — password hash redacted,
network), services to enable, and the update/rollback story afterwards
(`oxctl update-check`, `bootc upgrade`, `oxctl rollback-list`).

## Interactive mode

Prompts for hostname, timezone, target disk (defaulting to the first
disk `--check` sees), wipe confirmation, image ref, admin user, SSH key
or password hash, and DHCP vs static networking. Invalid answers
re-prompt with a hint; EOF takes defaults and lets final validation
report what is missing rather than hanging. `--output FILE` writes the
answers back out as an answer file (round-trips through the parser),
so an interactive session becomes a reproducible unattended install.
