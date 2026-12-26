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
owed, and this page does not claim it has run. Scope is
settled (Chris, 2026-12-25): backup for the admin account is
user files only, and the tool defaults now match that — no
privilege path is planned or shipped.

## What must survive (root-shell scope)

The identity files in this section are **not** in the admin
account's backup scope. They are listed so the root-shell
procedure below has a checklist, not because the default
snapshot covers them: it does not, by decision.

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

The default snapshot is user files only: with no `--source`
the tool snapshots the invoking user's home directory (`$HOME`,
which SSH sets to `/var/home/<admin>`; `/var/home` if `$HOME`
is unset or unusable) into `$HOME/backups/snapshot-<unix_secs>`
(`list-sources` prints the resolved defaults). The destination
parent is excluded from the walk, so earlier snapshots are not
copied into later ones. That default destination is on the
same disk; for a backup that survives losing it, pass an
explicit `--dest` on separate storage.

Whole-`/var` snapshots are root-only, permanently: measured
in-guest 2026-12-25, the admin account (uid 1000) cannot read
root-only files and the image ships no sudo/doas. That is the
accepted behaviour, not a gap to close with a privilege path.
The tool now refuses `--source /var` (and `--source /`) for a
non-root user up front, with a message saying so, instead of
failing partway on the first root-only file. Explicit
root-scoped sources such as `/etc` or `/var/lib` likewise need
a root shell (console/rescue); the procedure below assumes
one.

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

Note the tool excludes the default destination parent
(`$HOME/backups`, and the legacy `/var/lib/oxidation/backups`)
from a walk that strictly contains it, so earlier snapshots
are not recursively copied; an explicit `--dest` on separate
storage is still the recommended form. Verify before trusting: checksums detect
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

At drill time the defaults were root-scoped (`/etc` and
`/var/lib`, destination `/var/lib/oxidation/backups`), which
is why the drill used an explicit `--source` and `--dest`.
The defaults have since been aligned with the decision:
`list-sources` now shows the invoking user's home directory
and `$HOME/backups`, and a bare `oxidation-backup snapshot`
is the user-files form (an explicit `--dest` on separate
storage is still recommended). The whole-`/var` leg above
now fails fast with a root-only refusal message instead of a
mid-walk `Permission denied`; both are the expected result
for uid 1000. This updates the status line at the top of
this page for the user-files scope only.
