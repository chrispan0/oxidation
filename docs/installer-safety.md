# Installer destructive-install safety design

Status: **design + dry-run guards only.** `oxidation-installer` still
cannot partition, format, wipe, or install to a disk. This document
defines the gate a future destructive implementation must pass, and
the code (`crates/oxidation-installer/src/safety.rs`) already
evaluates that gate read-only via `--safety-check`.

## Threat model

The realistic installer disasters, in order:

1. **Wrong disk selected** — `/dev/sda` vs `/dev/sdb`, device names
   reshuffled between boots, identical twin drives.
2. **Disk swapped after the answer file was written** — the file was
   correct last week; the hardware changed.
3. **Installing over the running system or the install media itself.**
4. **A boolean waved through** — `wipe = true` copied from an example
   file nobody read.
5. **No way back** — the wiped disk held the only copy of something,
   or the install fails halfway with no rescue path.
6. **A partition layout that does not fit** — discovered mid-write.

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
WWID) and the sector count × logical block size. Refusals:

- serial or size not pinned in the answer file;
- probed disk reports no serial (identity unverifiable — this is the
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
`mmcblk0p1`→`mmcblk0`), and resolves one level of device-mapper
slaves (`/dev/mapper/...` → `dm-N` → underlying disks). Removable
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
wipe would erase is not a backup), and a rollback plan of at least a
sentence. These are attestations, not proofs — the installer cannot
verify backup contents — but requiring them in the file forces the
decision to be made and recorded before, not after, the wipe.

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

```sh
oxidation-installer --check                                   # serials + byte sizes
oxidation-installer --answer-file answers.toml --safety-check # read-only gate
```

Exit `0` only when every guard passes; exit `2` with the full
blocker list otherwise. Passing still executes nothing: destructive
install is unimplemented, and the report says so. The dry-run plan
(`--dry-run`) also prints the gate state (pinned / NOT PINNED,
phrase set / MISSING) so an unpinned example can never look ready.

The interactive, TUI, and GUI flows remain dry-run only and do not
collect safety pins; a destructive install will require an answer
file that passes `--safety-check`. The Kickstart renderer is the one
existing path that can erase a disk (via Anaconda `clearpart`); run
`--safety-check` against the same answer file before using a
rendered Kickstart, and treat a failed gate as a stop.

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
