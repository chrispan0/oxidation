# Oxidation Pure installer, persistent var, first-boot identity, guard default

Status: alpha track, staged. This is the contract implemented by
`oxidation-pure-install`, `oxidation-pure-firstboot`,
`oxidation-init --pure`, and the Pure rootfs bundle
(`scripts/pure-build-vm.sh`), proven end to end by
`scripts/pure-install-proof.py`.

## Disk layout

```text
p1  ESP     FAT32   \EFI\BOOT\BOOTX64.EFI          (oxidation-boot)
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

`oxidation-pure-install` is scriptable and has an interactive TUI
with a typed `INSTALL` confirmation. Alpha target is a disk image
file; it refuses non-regular-file targets (real block-device
install needs the destructive-action/privilege story, still an
alpha gate).

Before touching the output image it validates the hostname and the
admin public key (plain `ssh-ed25519` only; private key material is
rejected), checks payloads exist, and refuses a rootfs containing
build-time key material (`host_key`, `ssh_host_*_key`, `id_*`).
Disk/partition GUIDs are fresh random per install
(`--deterministic-guids` exists only for reproducible proof
images).

It writes the GPT and ESP in pure Rust, formats ext4 via
`mke2fs -d` (documented C gap, see docs/pure-boot-update.md),
installs slot A kernel/initramfs/rootfs, and injects **only** the
admin public key and hostname into var. There is no SSH host key
on the installed disk.

```sh
oxidation-pure-install --out disk.img --bootloader BOOTX64.EFI \
  --kernel vmlinuz --initrd-a initrd.img --rootfs-a rootfs/ \
  --hostname pure-01 --admin-user oxidation \
  --ssh-key-file ~/.ssh/id_ed25519.pub
# OXIDATION_PURE_INSTALL_OK ... admin_keys=1 host_key=firstboot var=ext4
```

## Boot order (PID 1, `oxidation-init --pure`)

1. Mount pseudo-filesystems, load the module list from
   `/etc/oxidation/pure.conf` (storage, ext4, nftables, net).
2. If the bootloader passed `oxidation.slot=<a|b>` this is an
   installed disk: label-check and mount p4 (`oxidation-var`) on
   `/var` (`nosuid,nodev`), mount the slot root read-only on
   `/sysroot` and verify its label matches the chosen slot.
   Direct-kernel boots with no disk run on ephemeral var and log
   `OXIDATION_PURE_VAR_EPHEMERAL` — identity does not persist.
3. First boot (`oxidation-pure-firstboot`, on by default):
   generate the Ed25519 host key from `/dev/urandom` if absent,
   keep it if present, refuse to silently rotate a corrupt one;
   seed admin `authorized_keys` from
   `/etc/oxidation/admin-authorized-keys` only if var has none
   (var keys always win over the image seed); write the
   system-managed daemon config (Pure profile, port 22, key paths
   and audit log on var); enforce ownership/modes; refuse
   symlinked key paths. Hostname identity comes from var unless
   the kernel command line overrides it.
4. Guard (`oxidation-guard apply`, on by default): default-deny
   nftables input/forward, loopback + established + essential
   ICMP allowed, DHCP replies (`udp 67->68`) and SSH (`tcp 22`,
   source rate-limited) allowed. Applied **before** networking so
   the DHCP exchange itself is filtered. `ox.guard=off` is the
   rescue escape.
5. Networking (DHCP with documented static fallback), then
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

## Honest gaps

- Running root is still the initramfs userspace; the slot root
  partition is mounted read-only and verified, but `switch_root`
  into it is the next alpha step. A/B update therefore swaps
  kernel+initramfs on the ESP plus the root partition payload.
- ext4 formatting/population is `mke2fs -d` (C, e2fsprogs) in the
  installer; the guard's kernel handoff is the `nft` binary (C)
  until the nfnetlink backend lands. Both are named gaps with
  Rust replacements tracked in docs/pure-boot-update.md and
  docs/pure-guard.md.
- Rootfs binaries are dynamically linked glibc with copied libs
  (static musl rootfs is the base track); module list is static,
  no device manager/coldplug beyond devtmpfs.
- Console login is passwordless root (local console only); SSH is
  key-only admin. Console password, SELinux policy load, and
  Secure Boot signed artifacts remain alpha gates.
- Block-device install, aarch64, and WiFi are not done.
