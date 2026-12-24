# Installer destructive-install safety design

Status: **design + dry-run guards only.** `oxidation-installer` still
cannot partition, format, wipe, or install to a disk. This document
defines the gate a future destructive implementation must pass, and
the code (`crates/oxidation-installer/src/safety.rs`) already
evaluates that gate read-only via `--safety-check`.

## Threat model

The realistic installer disasters, in order:

1. **Wrong disk selected** - `/dev/sda` vs `/dev/sdb`, device names
   reshuffled between boots, identical twin drives.
2. **Disk swapped after the answer file was written** - the file was
   correct last week; the hardware changed.
3. **Installing over the running system or the install media itself.**
4. **A boolean waved through** - `wipe = true` copied from an example
   file nobody read.
5. **No way back** - the wiped disk held the only copy of something,
   or the install fails halfway with no rescue path.
6. **A partition layout that does not fit** - discovered mid-write.

## Guard layers

Every guard fails closed. A missing value is a blocker, not a prompt
to continue.

### 1. Disk identity pinning (serial + exact size)

The answer file must pin both:

```toml
[disk]
device = "/dev/vda"
serial = "WD-12345678"     # probed serial / WWID, exact match
size_bytes = 68719476736   # exact size in bytes, exact match
```

`--check` prints each disk's serial and byte size for pinning. The
safety check probes `/sys/block/<dev>/device/serial` (falling back to
WWID) and multiplies the sysfs sector count by 512 bytes, even on a
disk with 4096-byte logical blocks. Refusals:

- serial or size not pinned in the answer file;
- probed disk reports no serial (identity unverifiable - this is the
  common case for virtio disks without a serial, and it refuses);
- serial mismatch or size mismatch (swapped / different disk);
- zero reported size.

Serial + size together distinguish twin drives of the same model and
catch a same-serial-label mistake against a different capacity.

### 2. System-disk refusal

Absolute, even when identity matches. Refused when any partition of
the target disk:

- is mounted at `/` (running root),
- holds the live install media (`/run/initramfs/live`, `/live`,
  `/run/live*`),
- has any mounted filesystem at all, or
- backs active swap.

Detection reads `/proc/mounts` and `/proc/swaps`, maps partition
devices to their parent disk (`sda2`→`sda`, `nvme0n1p2`→`nvme0n1`,
`mmcblk0p1`→`mmcblk0`), and follows stacked block devices through
their sysfs dependencies to the underlying disks. Removable
media and existing partitions are warnings, not blockers: a USB
target can be legitimate, but the operator is told to check it is
not the install stick, and how many partitions a wipe would erase.

### 3. Explicit wipe phrase

`wipe = true` alone never authorises anything. The answer file must
contain the exact, case-sensitive phrase bound to device and serial:

```toml
[safety]
wipe_phrase = "WIPE /dev/vda SERIAL WD-12345678"
```

A phrase copied from another machine, for another device, or for a
disk that has since been swapped does not match. The phrase is
checked twice: statically against the pinned serial during answer
validation, and again against the probed serial in `--safety-check`.

### 4. Backup / rollback plan

```toml
[safety]
backup_verified = true
backup_location = "/mnt/backup/vda-2026-12-21.img"  # or a URI
rollback_plan = "boot rescue USB and restore the disk image"
```

Required: `backup_verified = true`, a backup location that is an
absolute path or URI **and not on the target disk** (a backup the
wipe would erase is not a backup), and a rollback plan of at least 10
bytes after trimming. These are operator declarations. The safety check
does not verify backup contents or test the recovery plan.

### 5. Partition-plan validation

The GPT layout (EFI vfat, `/boot` ext4, immutable root xfs taking the
rest) is built from the probed size and independently validated:

- exactly `[efi, boot, root]`, in order, no overlaps;
- 1 MiB alignment; nothing inside the 1 MiB GPT head reserve;
- nothing overrunning the disk or its 1 MiB backup-GPT tail reserve;
- EFI 128–4096 MiB, `/boot` 512–8192 MiB;
- root at least 8192 MiB, so the immutable root plus one rollback
  deployment fit.

A hand-edited or future-generated layout goes through the same
validator (`validate_partition_plan`), not just the built-in builder.

## Running the gate

Run both commands in a trusted live environment on the target machine,
not on the build host. The probe reads that machine's `/sys` and `/proc`.
Populate the pins and safety declarations above before the second command.

```sh
oxidation-installer --check                                   # serials + byte sizes
oxidation-installer --answer-file answers.toml --safety-check # read-only gate
```

Exit `0` only when every guard passes. Exit `1` means the answer file
could not be read and `2` means invalid input, probe failure or a blocked
gate. Passing still executes nothing: destructive
install is unimplemented, and the report says so. The dry-run plan
(`--dry-run`) also prints the gate state (pinned / NOT PINNED,
phrase set / MISSING) so an unpinned example can never look ready.

The interactive, TUI, and GUI flows remain dry-run only and do not
collect safety pins; a destructive install will require an answer
file that passes `--safety-check`. The Kickstart renderer is the one
existing path that can erase a disk (via Anaconda `clearpart`); run
`--safety-check` against the same answer file before using a
rendered Kickstart, and treat a failed gate as a stop. Neither rendering
nor Anaconda runs this gate. The Kickstart selects the disk by name, not
by the pinned serial. Recheck after any disk or configuration change.

## Kickstart credentials and private media

A known default password would give anyone with it the same access on
every install. The GUI is SSH-key-only. The default Kickstart locks both
passwords and omits `[user].password_hash` even if supplied, so stdout
does not expose it. The locked admin gets NOPASSWD sudo via a
`%post` drop-in, since password-required sudo could never
authenticate; the admin key is therefore root-equivalent.

Only `--kickstart --answer-file answers.toml --use-password-hash --output NEWFILE`
embeds a validated crypt hash for the `wheel` admin. Plaintext is rejected.
Both modes require an SSH key and keep `rootpw --lock` and key-only SSH.
Neither grants passwordless sudo. See
[Password-backed sudo](installer.md#password-backed-sudo).

An exposed hash lets anyone test password guesses offline.
`--output` creates a new 0600 file in either mode, but that protection
does not follow copies. Restrict the answer file, Kickstart, builder
`config.toml` and ISO to the operator.
Keep them out of Git, logs and published artifacts. Remove unneeded copies.
`scripts/build-iso.sh --dry-run --kickstart` refuses a private Kickstart
without printing it. A private build needs a fresh `bootiso` directory,
suppresses builder output and protects `config.toml` and the ISO (0600).

## Execution-plan dry run

```sh
oxidation-installer --answer-file answers.toml --exec-plan
```

The installer runs the existing safety evaluation against a read-only disk
probe, checks backup evidence and host preflight, then prints a validated
execution plan. A refusal lists blockers and exits with status 2. The plan
stores arguments as data and quotes them for display only. Destructive
installation remains unimplemented and none of the listed commands run.
The displayed `bootc install to-filesystem` flags are unverified against real bootc.

In addition to the existing `[safety]` fields, the execution plan requires
`backup_sha256` (64 hexadecimal digits with a nonzero digest),
`backup_size_bytes` (a positive byte count), `backup_verified_at` (Unix
seconds within the last 30 days, with up to 300 seconds of future clock
skew), and `backup_restore_tested = true`. These fields record the operator's
evidence. For a local backup file (absolute path or `file://` URI) the
evidence is verified, not attested: the installer streams the file
read-only and requires the exact recorded size and SHA-256, a canonical
path off `/dev`, and no pre-existing GPT capture file beside it. Other
URIs remain operator-attested behind out-of-band gates. An absolute
backup file path yields a proposed checksum command and an
identity-bound GPT capture beside the image; the capture is
create-exclusive so a retry cannot overwrite the original GPT. Preflight checks UEFI, Secure Boot when requested, the required
executables on PATH, and an image reference pinned to a SHA-256 digest.

The validator allowlists programs and pins each program's argument shape
(so a read-only tool cannot be turned destructive by flags, and `mkfs`
can only target a planned partition), rejects control characters, shell
metacharacters and `..` components in argument tokens, and confines any
embedded `/dev/` path to the probed target and its first three partitions.
Destructiveness is derived from the arguments, not trusted from a step
flag, and the point of no return must be the first filesystem format.
Rollback steps carry a machine-readable failure condition, never just
prose. Each destructive step has a re-probe gate immediately before it. A future executor would need to compare
the disk and its usage against the expected state for that step, accounting
for the partition changes and mounts introduced by the plan. It would also
need device locking to address changes between the check and the write.

The first filesystem format is the point of no return. Rollback steps apply
only on failure. Before the first format, the plan calls for restoring the
captured GPT where applicable. At or after that point, the gate calls for
restoring the verified backup image from rescue media. The deterministic
FNV-1a fingerprint covers the target identity and plan contents for review
and change detection. It provides no cryptographic authentication.

## What a destructive implementation must still add

Not implemented, deliberately, until each item is designed and
tested:

- **Re-probe immediately before the first write** and compare with
  the gate result (TOCTOU: the disk can change between check and
  write; device names especially).
- **Exclusive device locking** (`O_EXCL` / flock on the block
  device) held from re-probe through partitioning.
- Re-verify serial/size after locking, before `clearpart`-equivalent
  operations; abort on any drift.
- Refuse if the target gained mounts/swap since the gate ran.
- A written record (answer file hash, identity, plan, phrase
  confirmation) logged to the install media or console before the
  first destructive operation.
- Failure handling mid-install: leave the disk either untouched or
  in a state the documented rollback plan actually covers.
- Tests on disposable VM disks for every refusal path, not just the
  happy path, before any real-hardware use.

## Disposable-image rehearsal (wave 11)

`--disposable-check` and `--disposable-rehearsal` exercise the gate
and the partition step against a disposable VM image file, never a
disk. The answer file names the image and keeps `disk.device` as the
in-VM device name (plan data only; it is never opened on the host):

```toml
[disk]
device = "/dev/vda"
wipe = true
disposable_image = "/home/you/vm/oxidation.img"  # .qcow2, .img, or .raw
serial = "DISP-0123456789abcdef"   # from --disposable-check output
size_bytes = 12884901888           # exact virtual size

[safety]
wipe_phrase = "WIPE DISPOSABLE /home/you/vm/oxidation.img SERIAL DISP-0123456789abcdef"
# plus the usual backup_verified / backup_location / backup_sha256 /
# backup_size_bytes / backup_verified_at / backup_restore_tested /
# rollback_plan evidence
```

Hard refusals, all fail-closed: a block or loop device as the image,
any path resolving under `/dev`, `/proc`, or `/sys`, a symlink, a
non-regular file, a hardlinked file (another name could matter), a
file owned by another uid, an image that is mounted or attached to a
loop device, a qcow2 container mislabelled `.img`/`.raw` (or a raw
file labelled `.qcow2`), a loop/ram `disk.device`, a tag-pinned
image ref, and a backup that aliases the target. The serial is
derived from the canonical path, dev/inode, file/virtual sizes, and
mtime/ctime, so replacing the file or its contents in place changes
the serial and the wipe phrase stops matching; a rehearsal write
re-pins too, deliberately. Backup evidence is the same as the real-disk gate: fresh,
restore-tested, and a local backup is hashed, not attested.

`--disposable-check` is read-only and prints the serial, virtual
size, and exact wipe phrase to pin. `--disposable-rehearsal`
opens the image, re-probes mounts/loop/holders with the handle held,
and re-checks dev/inode/size/link count on the opened handle. A
residual race remains: std-only Rust has no flock/O_NOFOLLOW, so a
mount or loop attach in the final instant before the write cannot be
fully excluded; the handle identity check bounds the write to the
gated file regardless. For a raw/`.img` image it then
writes a real protective MBR and primary/backup GPT inside the file
(backup GPT first, synced, then primary, so an interruption leaves
one complete copy; stale partition-head and reserve signatures are
zeroed around the copies) and
re-reads it to verify signatures, header/entry CRCs, and partition
LBAs against the plan. For `.qcow2` every step is simulated --
writing a raw GPT would corrupt the container -- and the container
SHA-256 is proven unchanged. Filesystem, install, and bootloader
steps are always simulated: no command is executed and no block
device is opened in either mode. This rehearses the gate and
partitioning only; it is not a destructive install and does not
make one safe on real hardware.
