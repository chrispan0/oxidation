# Oxidation Pure installer, persistent var, first-boot identity, guard default

Status: alpha track, staged. This is the contract implemented by
`oxidation-pure-install`, `oxidation-pure-firstboot`,
`oxidation-init --pure`, and the Pure rootfs bundle
(`scripts/pure-build-vm.sh`), proven end to end by
`scripts/pure-install-proof.py` (image file) and
`scripts/pure-installer-iso-proof.py` (live ISO hub install
to a blank disk, installed boot/login/persistence, live mode
intact).

## Disk layout

```text
p1  ESP     FAT32   \EFI\BOOT\BOOTX64.EFI          (oxidation-boot, or
                                                     shim with --shim)
                    \EFI\BOOT\mmx64.efi            (MokManager, --shim only)
                    \EFI\BOOT\grubx64.efi          (signed oxidation-boot,
                                                     --shim only)
                    \EFI\oxidation\oxidation-sb.der (public cert, --shim only)
                    \EFI\oxidation\slot.conf       (A/B state, 27 bytes)
                    \EFI\oxidation\slot-{a,b}\vmlinuz
                    \EFI\oxidation\slot-{a,b}\initrd.img
p2  root-a  ext4    slot A root filesystem (label root-a, ro at runtime)
p3  root-b  ext4    slot B root filesystem (label root-b)
p4  var     ext4    persistent var (label oxidation-var, >= 256 MiB)
```

Var survives A/B updates and rollback. It holds everything that is
machine identity or operator state:

```text
/var/home/<admin>/.ssh/authorized_keys   admin keys (0600, admin-owned)
/var/lib/oxidation/ssh/host_key          SSH host key (0600, admin-owned)
/var/lib/oxidation/ssh/host_key.pub
/var/lib/oxidation/ssh/config            daemon config (system-managed)
/var/lib/oxidation/hostname              machine hostname
/var/log/oxidation-init.log              PID 1 log
/var/log/oxidation-ssh-audit.log         hash-chained SSH audit log
/var/tmp                                 1777
```

## Installer

`oxidation-pure-install` is scriptable (`--out` image file or
block device; block devices require `--erase-block-device`)
and the live ISO carries it plus the hub payload
(`/usr/lib/oxidation/installer/{vmlinuz,oxidation-boot.efi}`,
static `/bin/mke2fs`).

**Live ISO hub install:** GRUB offers "Oxidation Pure (live /
trial)" and "Oxidation Pure (install to disk)" (`ox.install=1`,
straight to the hub); the first-boot wizard also asks Live vs
Install. The hub-and-spoke TUI (VGA + serial, no graphical
stack) walks welcome/language (English only in alpha),
destination, network & hostname (DHCP or static IPv4; Wi-Fi
is configured after install), admin user + user-set password
(12-256 characters, typed twice, Argon2id, no generated
password, optional SSH key), then a summary that requires
typing the exact disk name (for example `vda`) before
anything is written. Progress and done/reboot screens follow;
nothing is written until that confirmation, and a wrong name
returns to the hub with disks untouched.

Destination safety: disks are enumerated from `/sys/block`
(size/model/serial/removable shown); boot/install media
(ISO/Ventoy/ESP/seed volume labels), mounted and swap disks,
read-only and too-small disks are excluded with reasons
shown. The installed rootfs is staged from the running live
root (contents of `/proc`, `/sys`, `/dev`, `/run`, `/var`,
`/tmp`, `/root`, `/home` excluded, skeleton recreated),
with the installer payload, installer binary, static
`mke2fs`, and any seed identity stripped, and baked-secret
refusal re-checked on the staged tree. The slot initrd is
generated from that staged root (uncompressed newc cpio), so
the ISO carries no second rootfs copy; the tradeoff is a
larger ESP initrd. Layout: 512 MiB ESP, root-a/root-b each
`clamp(disk/16, 1 GiB, 4 GiB)`, var takes the rest. Writes
are fsynced; partition-table reread is best-effort (sysfs
poll, reported honestly; the new table is certain after
reboot).

Before touching the output image it validates the hostname and the
admin public key (plain `ssh-ed25519` only; private key material is
rejected), checks payloads exist, and refuses a rootfs containing
build-time key material (`host_key`, `ssh_host_*_key`, `id_*`).
Disk/partition GUIDs are fresh random per install
(`--deterministic-guids` exists only for reproducible proof
images).

It writes the GPT and ESP in pure Rust, formats ext4 via
`mke2fs -d` (documented C gap, see docs/pure-boot-update.md),
installs slot A kernel/initramfs/rootfs, and injects the admin
public key, hostname, and (with `--console-password-file`) the
Argon2id hash of the console password into var — plaintext never
touches the disk image. There is no SSH host key on the
installed disk.

```sh
oxidation-pure-install --out disk.img --bootloader BOOTX64.EFI \
  --kernel vmlinuz --initrd-a initrd.img --rootfs-a rootfs/ \
  --hostname pure-01 --admin-user oxidation \
  --console-password-file ./console-password \
  --ssh-key-file ~/.ssh/id_ed25519.pub
# OXIDATION_PURE_INSTALL_OK ... admin_keys=1 host_key=firstboot console=password var=ext4
```

## Boot order (PID 1, `oxidation-init --pure`)

1. Mount pseudo-filesystems, load the module list from
   `/etc/oxidation/pure.conf` (storage, ext4, nftables, net).
2. Device manager coldplug runs after the static module list:
   sysfs modaliases resolve through `modules.alias`/`modules.dep`
   (built-ins skipped via `modules.builtin`), `/dev/disk/by-label`
   links are created, the optional firmware bundle path is set,
   and the kobject uevent socket opens for hotplug. Unshipped
   drivers are logged, never fatal (`ox.devmgr=off` rescue).
3. If the bootloader passed `oxidation.slot=<a|b>` this is an
   installed disk: label-check and mount p4 (`oxidation-var`) on
   `/var` (`nosuid,nodev`), mount the slot root read-only on
   `/sysroot` and verify its label matches the chosen slot.
   Direct-kernel boots with no disk run on ephemeral var and log
   `OXIDATION_PURE_VAR_EPHEMERAL` — identity does not persist.
4. **switch_root** (installed disks): verify the slot root has a
   runnable PID 1, parseable config and slot-release, move
   var/dev/proc/sys/run/tmp into it, delete the initramfs
   contents, move the slot root onto `/` (`MS_MOVE`) and
   `chroot(".")` — not `chroot("/sysroot")`, which left the
   caller chrooted and made the kernel refuse
   `unshare(CLONE_NEWUSER)` with EPERM, breaking rootless
   compose (measured and guest-proven 2026-12-31: enforcing
   boot, `compose up`/`ps`/`down` OK, 0 AVC) — and exec
   stage 2 PID 1 from the persistent
   read-only root (`OX_PURE_STAGE=2` plus a one-shot root-only
   handoff file stage 1 leaves on the moved `/run`, consumed by
   stage 2; the env marker alone is never trusted because the
   kernel copies unknown `NAME=value` cmdline tokens into init's
   environment, so a forged `OX_PURE_STAGE=2` is refused
   fail-closed with `OXIDATION_PURE_STAGE_REFUSED`,
   `OXIDATION_PURE_SWITCH_ROOT_OK`, ready `root=persistent`). Failure before the chroot rolls the
   mounts back, withholds network services, and leaves the
   console as rescue; `ox.switch_root=off` is the explicit
   rescue escape. SELinux tries enforcing in alpha (own policy
   loaded by PID 1, permissive fallback documented in
   docs/pure-selinux-gates.md; zero-AVC soak is the beta gate).
5. First boot (`oxidation-pure-firstboot`, on by default):
   generate the Ed25519 host key from `/dev/urandom` if absent,
   keep it if present, refuse to silently rotate a corrupt one;
   if var has no credential yet, obtain the first one from a
   seed volume or the console wizard (next section; existing var
   identity always wins and seeds are then ignored, not even
   parsed); write the system-managed daemon config (Pure
   profile, port 22, key paths and audit log on var); enforce
   ownership/modes; refuse symlinked key paths. Hostname, admin
   user and seed static network config come from var unless the
   kernel command line overrides them (`ox.hostname=`, `ox.ip=`).
6. Guard (`oxidation-guard apply`, on by default): default-deny
   nftables input/forward, loopback + established + essential
   ICMP allowed, DHCP replies (`udp 67->68`) and SSH (`tcp 22`,
   source rate-limited) allowed. Applied **before** networking so
   the DHCP exchange itself is filtered. `ox.guard=off` is the
   rescue escape.
7. Networking (DHCP with documented static fallback), then
   services: agent, web (loopback only), SSH (russh, admin uid,
   port 22).

Fail closed: if var cannot be mounted on an installed disk, or
firstboot or guard fails, PID 1 logs
`OXIDATION_PURE_FAIL_CLOSED` and withholds the ssh/web/agent
services. The console stays up for rescue. There is no mode where
the machine offers network login with an ephemeral host identity
or without the firewall, unless the operator explicitly disabled
the guard.

The non-root admin daemon binds port 22 via
`net.ipv4.ip_unprivileged_port_start=0` (PID 1, config
`unprivileged_ports=on`). The supervisor has no ambient
capability support yet; ambient `CAP_NET_BIND_SERVICE` is the
replacement and the tradeoff is tracked, not hidden.

## First credential seeding (keyless images)

A keyless release image carries no admin key and no console
password seed. Without a first credential, firstboot fails
closed and PID 1 withholds network services — correct, but the
operator needs a way in. In precedence order, when var has no
credential yet:

1. **OXSEED USB seed.** A partition/filesystem labelled `OXSEED`
   (FAT32, ext4 or ISO9660) with `oxidation-seed.toml` at its
   root, mounted read-only (`ro,nosuid,nodev,noexec`) by
   firstboot via `/dev/disk/by-label`:

   ```toml
   admin_user = "chris"
   hostname = "pure-01"
   ssh_authorized_keys = ["ssh-ed25519 AAAA... laptop"]
   # console_password_hash = "$argon2id$..."  # optional, hash only

   [network]
   address = "192.168.1.50/24"
   gateway = "192.168.1.1"
   dns = ["1.1.1.1", "9.9.9.9"]

   [wifi]
   ssid = "HomeNet"
   pmk_hex = "0123...64 hex chars...cdef"
   ```

   Validation is strict and loud: Ed25519 keys only (what the
   SSH daemon can use), private key material and plaintext
   `console_password` refused, unknown/duplicate keys refused,
   static gateway must be inside the subnet, 64 KiB size cap.
   The `[wifi]` table provisions WPA2-PSK: `ssid` (1-32 bytes)
   plus `pmk_hex`, the 64-hex PMK/passphrase hash (alias
   `passphrase_hash`; generate it with `oxidation-wpa pmk
   <ssid> --passphrase-file PATH` on a machine you trust). A
   plaintext wifi `passphrase` is refused like
   `console_password`. The PMK is still credential-equivalent
   for that SSID, so it lands only in
   `/var/lib/oxidation/wifi.conf` at 0600 (consumed by
   `oxidation-wpa connect --wifi-config`), is never logged
   (redacted Debug, errors never echo values), and the seed
   wipe/marker rules below apply unchanged. A seed without
   `[wifi]` removes any stale `wifi.conf`. Non-UTF-8 SSIDs
   cannot be spelled in the seed.
   Applied once: `/var/lib/oxidation/seed-applied` records the
   source and seed SHA-256, later boots ignore the volume, and
   firstboot best-effort zeroes and removes the seed file after
   a successful apply (`--no-seed-wipe` opts out; the marker is
   authoritative either way). Static network config lands in
   `/var/lib/oxidation/network.conf` (pure.conf syntax) and PID 1
   adopts it unless `ox.ip=` was given. Remove the stick after
   first boot regardless.
2. **NoCloud `cidata` seed.** The cloud-init subset
   (`meta-data`/`user-data`: `local-hostname`,
   `ssh_authorized_keys`, `users[].name` +
   `users[].ssh_authorized_keys`) on a volume labelled `cidata`
   (or `CIDATA`), mapped onto the same identity. Pure is
   single-admin: keys for several users are an error, and an
   RSA/ECDSA-only seed fails loudly instead of booting to a
   login nobody can use. Imperative user-data (`runcmd`,
   `packages`, shell scripts) is rejected. The same parser backs
   `oxidation-cloudinit apply` and the OCI metadata fetch; only
   the NoCloud volume path is wired into first boot.
3. **Image seed files** (`/etc/oxidation/admin-authorized-keys`,
   `console-shadow.seed`): proof bundles only. Keyless images
   have neither; the installer strips both from installed roots.
4. **Console wizard.** With no seed, firstboot prompts on the
   local consoles (VGA and serial, prompts mirrored, answers
   accepted from either; never the network, networking is
   still withheld). It opens with Live / trial
   vs Install to disk; Install runs the hub above (when the
   boot carries no installer payload it says so and offers
   to continue live). Live setup then asks:
   admin username, hostname, then paste an SSH public key, or
   set your own console password (echo off, at least 12
   characters, typed twice). There is no generated or default
   password option. Answers are bounded and strict: an
   over-long or non-UTF-8 line is refused and re-prompted
   rather than truncated into a different answer, passwords
   are 12-256 characters with no control characters, and at
   most four SSH keys are taken. Nothing is
   written until the operator confirms the summary with `YES`.
   Ctrl-C at any prompt aborts with nothing written. The
   intro states the idle deadline, 600 s per answer by default
   (`firstboot_wizard_timeout_secs` in pure.conf,
   `ox.wizard_timeout=` on the cmdline, `ox.wizard=off`
   disables), resetting after every answer; timeout, EOF or
   abort writes nothing and the machine stays fail-closed. The console getty then offers to
   rerun first-boot setup on Enter instead of a dead login
   prompt, so live media is recoverable without a reboot; the
   rerun uses the same configured per-answer idle limit as
   the boot-time run (PID 1 passes it to the getty), so the
   wizard intro states the real limit there too. An
   SSH-key-only identity materialises a locked console shadow
   (`admin:!` / `root:!`), so the getty can tell that state
   apart from unfinished setup: it says console login is
   locked and points at SSH instead of offering a rerun that
   would loop or a password prompt that can never succeed. A present-but-invalid seed volume is a
   hard error, not a silent fall-through to the wizard: fix or
   remove it and reboot, the boot log says why.

A console-password-only identity (wizard or seed hash, no SSH
key) is a valid first login: services start, SSH simply has no
authorized key yet. The chosen admin name is recorded in
`/var/lib/oxidation/admin-user` and adopted by PID 1 for the
getty/shell identity on this and later boots.

## Proof

```sh
scripts/pure-build-vm.sh
cargo build --release -p oxidation-pure
(cd boot/oxidation-boot && cargo build --release --target x86_64-unknown-uefi)
scripts/pure-install-proof.py output/pure output/pure-install-proof
```

The proof installs to a fresh disk image with a fresh admin key,
verifies with debugfs that var has the admin key and **no** host
key before first boot, boots under OVMF through the Rust
bootloader, checks var/root mounts, first-boot host key
generation, guard, DHCP lease, SSH with the installer key, seed
key rejection, external web blocked, writes a marker over SFTP,
reboots from the console, and verifies the same host fingerprint
(`host_key=existing`), the marker over SSH, and host
key/marker/audit log persisted on var after poweroff.

`scripts/pure-boot-test.py` covers the direct-kernel path
(ephemeral var): guard and firstboot markers, SSH on 22, DHCP,
external web blocked.

`scripts/pure-seed-proof.py` covers the keyless first-run
paths: keyless ISO + OXSEED seed disk to SSH login as the seed
admin (seed file wiped afterwards, static IP adopted), keyless
ISO with no seed staying fail-closed, wizard timeout with no
input, a full wizard run over the serial console to SSH login,
and keyless ISO + NoCloud cidata seed disk to SSH login.

## Honest gaps

- A/B update swaps kernel+initramfs on the ESP plus the root
  partition payload; the running root is the slot partition
  after switch_root. The slot root is mounted `ro,nodev`
  (no `nosuid`: the setuid `newuidmap`/`newgidmap` helpers
  rootless compose needs must keep their privilege on exec,
  guest-proven 2026-12-31; `/var` keeps `nosuid,nodev`).
  Sudo is still absent from the image — sudo auth is a named
  gap, not a silent break.
- ext4 formatting/population is `mke2fs -d` (C, e2fsprogs) under
  the documented exception in docs/pure-boot-update.md:
  build hosts and the live initramfs only (static, pinned
  e2fsprogs, packaging/installer/build-mke2fs.sh; built in a
  digest-pinned Alpine container in CI, because a glibc
  host's musl-tools sysroot has no `linux/unistd.h` for
  e2fsprogs, measured 2026-12-29), stripped
  from the installed root, fixed argv, gated by
  tests/pure-c-exceptions.sh. The guard's
  kernel handoff is direct nfnetlink (no `nft` binary).
- Rootfs binaries are static musl, checked at build time
  (scripts/pure-build-vm.sh fails on any dynamic binary; no glibc
  fallback). Coldplug only loads shipped modules; there is no
  udev rules engine and no firmware user-helper (kernel direct
  load from the optional bundle only).
- Console login is the admin password (Argon2id shadow on var,
  root locked by default, lockout + audit log; getty lines are
  capped at 8192 bytes and non-UTF-8 or over-long lines are
  refused whole as failed attempts, never truncated into a
  credential to verify, and every prompt has a whole-line
  input deadline -- 600 s username/press-Enter, 180 s
  password, fixed in shipped builds with no env/config/seed/
  cmdline override, and the shadow path fixed on var with
  no env/config/seed/cmdline redirect -- after which the partial line is
  discarded and the getty re-prompts without counting a
  failure); SSH is key-only admin. Without `--console-password-file` at install, a seed,
  or a wizard password, the console is locked and SSH is the
  only login. A password-only first identity has no SSH key
  until the operator adds one from the console; there is no
  in-shell key-management command yet. Seed volumes are
  unauthenticated by design (physical media, public keys only):
  anyone who can attach media before first boot can seed their
  key, which is the same trust as the console wizard and the
  installer. exFAT seed sticks are not read (FAT32/ext4/ISO9660
  only). WiFi provisioning is part of the seed format (`[wifi]`
  PMK hash, above); starting the supplicant from `wifi.conf`
  at boot is still integration work. SELinux tries enforcing
  in alpha with a permissive fallback (zero-AVC soak is the
  beta gate) and Secure Boot signed artifacts remain gates.
  Brush ships as `/bin/sh` (oxsh is authenticator/fallback),
  the Rust WPA2 supplicant is the WiFi path (no iwd), Intel
  firmware is an optional bundle, and youki containers are
  alpha scope.
- Bare-metal install mileage (real NVMe/SATA/USB targets,
  Ventoy media, Secure Boot/MokManager on hardware) is still
  owed; the hub is QEMU/OVMF-proven only. The hub runs in the
  firstboot SELinux domain in alpha (a dedicated installer
  domain transition is unwired), language is English only,
  Wi-Fi is not configured in the hub, and aarch64 and live-AP
  WiFi proof are not done.
