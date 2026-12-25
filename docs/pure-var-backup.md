# Oxidation Pure: /var backup and restore drill (2026-12-25)

Status: procedure + limits. The tool is `oxidation-backup`
(docs/backup.md): std-only, manifest + browseable `data/` tree,
SHA-256 per file, dry-run by default, `--apply` explicit. On the
appliance it installs at `/usr/libexec/oxidation-backup`; in Pure
it must ship in the rootfs as `/bin/oxidation-backup` (packaging
fix in the same change as this page — before that fix the Pure
rootfs did not contain it at all, and `oxctl` has no backup
subcommand, so a Pure host had no backup path). The
user-files wipe/restore drill has run and passed
(2026-12-25, evidence at the bottom of this page); the
identity-file / whole-`/var` restore drill below is still
owed, and this page does not claim it has run.

## What must survive

Everything that makes the machine itself lives on the persistent
`var` partition (label `oxidation-var`), which updates and
rollback never touch (docs/pure-boot-update.md). A backup that
misses any of these is not a restore, it is a reinstall:

- SSH host key: `/var/lib/oxidation/ssh/host_key` (0600,
  generate-once; firstboot refuses to rotate an invalid key, so
  losing it changes the machine's identity to every client).
- Web token: `/var/lib/oxidation/web-token` (0600, generate-once;
  losing it locks the operator out of the dashboard until they
  read a new one over SSH/console).
- Admin `authorized_keys` and hostname/seed state under
  `/var/lib/oxidation/`.
- Container state: image store and named volumes under `/var`
  (oxctl compose / oxidation-contain paths). Volumes are data,
  not cache; image layers are re-pullable but are backed up by
  default because a restore on an offline LAN cannot re-pull.
- Update channel selection and any staged-update state.

Config that lives in the read-only rootfs (`/etc/oxidation/*.conf`
defaults) is not backed up; operator edits belong in `/var` or
are re-applied declaratively. If an operator edited a rootfs
config in place, that edit is lost on update and on restore —
by design, and stated here so it is not a surprise.

## Snapshot

Whole-`/var` snapshots need root: measured in-guest
2026-12-25, the admin account (uid 1000) gets
`Permission denied` on root-only files and the image ships no
sudo/doas, so today an operator can snapshot user-scoped
sources (e.g. `/var/home/oxidation`, verified) but not the
identity files above from the admin account. A privilege path
(or a root-run snapshot service) is an open alpha decision;
until then this page's whole-`/var` procedure assumes a root
shell (console/rescue).

Quiesce writers first where consistency matters (stop containers
or use their own dump); the tool's live-`/var` consistency is
best-effort. Destination must be separate storage (USB, another
host, a second disk) — a snapshot on the same `var` partition
does not survive losing that partition, which is the case this
drill exists for.

```sh
oxidation-backup snapshot --source /var --dest /mnt/backup/host-a
oxidation-backup snapshot --source /var --dest /mnt/backup/host-a --apply
oxidation-backup verify --snapshot /mnt/backup/host-a
```

Note the tool excludes `/var/lib/oxidation/backups` from a `/var`
walk, so default-destination snapshots are not recursively
copied; an explicit `--dest` on separate storage is still the
recommended form. Verify before trusting: checksums detect
corruption, but the manifest is unsigned, so snapshots are only
as trustworthy as the storage they sit on.

## Restore drill (the proof that is owed)

Run in QEMU against an installed disk from the alpha bundle:

1. Boot, firstboot, seed admin key. Record: host key fingerprint,
   web token hash, hostname, a marker file in a container volume,
   `oxidation-backup verify` clean on a fresh snapshot to a
   second disk image.
2. Power off. Wipe the `var` partition (reformat or zero it) —
   simulate disk replacement, not just file deletion.
3. Boot rescue/install media, mount the fresh `var` at
   `<mnt>/var`, restore with `--target-root <mnt>`:
   `oxidation-backup restore --snapshot <snap> --target-root
   <mnt> --apply` (preview first without `--apply`; `--force`
   only for reviewed differing paths). Restore nests the full
   source path under the target root (measured 2026-12-25:
   snapshot of `/var` restored to `<target>/var/...`), so the
   target root is the parent of the `var` mount, not the mount
   itself.
4. Reapply ownership and SELinux labels the tool does not
   preserve (see limits), then boot the installed disk.
5. Assert: SSH answers with the **same** host key fingerprint,
   web login works with the **same** token, hostname and admin
   key unchanged, container volume marker intact, agent/web
   `/healthz` 200, no firstboot regeneration of identity.

Pass means all five assertions on the integrated image. Anything
less is reported as the specific leg that failed.

## Limits (from docs/backup.md, restated for Pure)

- No encryption, compression, incrementals, or deduplication.
  Snapshots contain the host key and web token in cleartext:
  encrypt the destination storage or treat it as a credential.
- Ownership is recorded but never restored; timestamps, xattrs,
  ACLs, and SELinux labels are not preserved. Hard links copy as
  separate files. Sockets/FIFOs/devices are skipped.
- Restore has no rollback if it errors after writing. Restore
  into an isolated root and inspect before booting it.
- No schedule, timer, or retention policy ships; `list`/`prune`
  exist, running them is the operator's decision. Keep at least
  one verified snapshot on storage `prune` is never pointed at.
- A snapshot is not a substitute for the A/B slot story: updates
  roll back code, backups restore state. Both are needed; neither
  covers the other's failure.

## User-files drill evidence (2026-12-25)

Decision (Chris, 2026-12-25): backup scope for the admin
account is user files only. No sudo/doas ships, and the
whole-`/var` snapshot as uid 1000 failing with
`Permission denied` is the expected, accepted behaviour —
not a blocker. Identity files above still need a root shell
(console/rescue) to snapshot; that drill remains owed and
is not claimed here.

Measured 2026-12-25 in QEMU/KVM on BITSoc against the
keyless alpha bundle at `1df3bdf` (manifest `keyless: true`;
image-identical to `3068aa5`), booting a copy of the dist
qcow2 with an ephemeral seed key, admin `oxidation`
(uid 1000). Markers under `~/drill` (text file, nested note,
empty file, 64 KiB random blob, one symlink) were hashed,
then:

```sh
oxidation-backup snapshot --source /var/home/oxidation --dest /tmp/backup-drill --apply
oxidation-backup verify --snapshot /tmp/backup-drill
oxidation-backup verify --snapshot /tmp/backup-drill --expect-manifest-sha256 <digest printed by snapshot>
rm -rf ~/drill
oxidation-backup restore --snapshot /tmp/backup-drill --target-root /tmp/restored
oxidation-backup restore --snapshot /tmp/backup-drill --target-root /tmp/restored --apply --expect-manifest-sha256 <digest>
```

Result: every leg passed. Snapshot reported 5 files,
5 directories, 1 symlink, 65676 bytes; verify passed plain
and with the pinned manifest digest; the restore dry-run
wrote nothing; the applied restore recreated the tree under
`/tmp/restored/var/home/oxidation/drill` with SHA-256
hashes identical to the pre-wipe values for all four files,
and the symlink was recreated pointing at `marker.txt`.
Appending one byte to a copy of the snapshot payload made
`verify` exit 1. The whole-`/var` leg reproduced the
expected uid-1000 `Permission denied` (exit 1).

Note the defaults are root-scoped (`list-sources` shows
`/etc` and `/var/lib`, default destination
`/var/lib/oxidation/backups`), so the user-files form above
needs the explicit `--source` and a user-writable `--dest`
on separate storage. This updates the status line at the
top of this page for the user-files scope only.
