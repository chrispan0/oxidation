# Oxidation OS backup prototype

`/usr/libexec/oxidation-backup` is a std-only Unix command-line tool. The `Containerfile` installs it in the image at `/usr/libexec/oxidation-backup`, which is not on `PATH`. That is all the wiring there is: the image has no systemd service or timer for it, no retention policy, and nothing that quiesces services before a snapshot. Nothing runs it unless you do, and no run on a booted Oxidation host is recorded yet.

Backup scope for a normal account is user files only (decision, 2026-12-25), and the defaults match: no `sudo` is needed or shipped on Pure. Whole-`/var` and other root-scoped sources (`/etc`, `/var/lib`) need a root shell; the tool refuses `--source /var` (and `--source /`) for a non-root user with a clear message instead of failing partway on root-only files. The examples below use the installed path on a booted host. From a source checkout, replace `/usr/libexec/oxidation-backup` with `cargo run -p oxidation-backup --`, or build with `cargo build -p oxidation-backup` and use `target/debug/oxidation-backup`.

A snapshot holds a manifest and a browseable `data/` tree. This layout lets operators inspect individual files with ordinary filesystem tools, verify each payload independently, and preview the target paths before restoring. Snapshot and restore need no tar program or other external commands.

## Take and verify a snapshot

Run the snapshot command as a dry-run first. With no `--source` it snapshots your home directory (`$HOME`, which is `/var/home/<admin>` on Pure; `/var/home` if `$HOME` is unset or unusable), and with no `--dest` it writes `$HOME/backups/snapshot-<unix_secs>`. `list-sources` prints the resolved defaults. The default destination is on the same disk as the source, so use an explicit destination on separate storage when the snapshot needs to survive loss of the source disk. An explicit destination keeps the same name between preview and apply.

```sh
/usr/libexec/oxidation-backup list-sources
/usr/libexec/oxidation-backup snapshot --dest /mnt/backup/host-a
/usr/libexec/oxidation-backup snapshot --dest /mnt/backup/host-a --apply
/usr/libexec/oxidation-backup verify --snapshot /mnt/backup/host-a
```

Root-scoped sources are explicit and root-shell only, for example from a rescue console: `oxidation-backup snapshot --source /var --dest /mnt/backup/host-a --apply`. See [pure-var-backup.md](pure-var-backup.md) for that procedure and its limits.

Verification returns a nonzero exit status for a malformed manifest, a payload mismatch, or an I/O failure. It checks file sizes and SHA-256 digests, entry kinds, symlink targets, and missing and extra entries under `data/`. Parent directories synthesized for individual sources, such as `data/etc` for a source of `/etc/hostname`, are allowed. For verify and restore, `--snapshot` can point to a symlink such as `latest`. The manifest itself must be a regular file.

## Compare snapshots

```sh
/usr/libexec/oxidation-backup diff --from /mnt/backup/host-a --to /mnt/backup/host-b
```

`diff` reads both manifests and reports added, removed, and changed paths in path order, followed by a count of each. For changed paths it names the fields that differ, including kind, size, mode, SHA-256 hash, UID, GID, and symlink target. It ignores creation times, source lists, and record order. The comparison leaves both snapshots untouched and does not read or verify their `data/` trees.

The exit status is 0 when the entries match, 1 when they differ or a manifest cannot be read or parsed, and 2 for invalid command arguments. Manifest errors are printed to standard error.

## Manifest format

`MANIFEST.oxb` is a UTF-8 text file with one record per line and tab-separated fields. The first three lines are:

```text
OXB<TAB>1
created<TAB><Unix seconds>
sources<TAB><source><TAB><source>...
```

Each subsequent line has kind (`file`, `dir`, or `symlink`), permission mode in octal, size in bytes, SHA-256 as 64 hex digits, numeric UID, numeric GID, and the relative path. Symlinks have one additional field for the saved target. Directories and symlinks have size `0` and a digest field of `-`. Absolute sources lose the leading slash, so `/etc/hostname` becomes `data/etc/hostname` in the snapshot and `etc/hostname` relative to the restore root.

Path fields encode backslash, tab, newline, and carriage return using `\\`, `\t`, `\n`, and `\r`. Other bytes outside printable ASCII use `\xHH`, including non-UTF-8 filename bytes. Symlink targets retain their original spelling, including relative or absolute references.

## Safety and limits

- Snapshot and restore default to dry-run. A restore dry-run defaults to `/`. Restore with `--apply` requires an explicit `--target-root` and exits with usage status 2 if the flag is missing. Restore verifies the payload both before planning and before applying. Absolute entry paths, parent traversal, duplicate entry paths, and non-directory ancestors in the manifest are rejected.
- Snapshot walks record symlinks without following them and skip sockets, FIFOs, devices, and children that vanish during the walk. A missing source root is an error. Entries found to have vanished during apply are counted as skipped and omitted from the manifest. A destination under a source is excluded by canonical prefix, along with the staging directory. The walk also excludes the default destination parent (`$HOME/backups`, and the legacy `/var/lib/oxidation/backups`) whenever it is strictly inside a source tree, so earlier default snapshots are not copied into later ones. You can explicitly source that directory or one of its descendants.
- Snapshot creation uses a private sibling directory named `<dest>.partial-<pid>`. It syncs each copied file, then flushes and attempts to sync the manifest before renaming the staging directory into place. It attempts to sync the destination parent after the rename. An existing destination is refused, and a failed snapshot attempts to remove its staging directory. The rename provides atomic publication on the destination filesystem with best-effort crash durability.
- Restore skips identical entries. Content or mode differences on existing files, changed symlink targets, and changes of entry kind require `--force`. New manifest directories start with mode `0700`, and directory modes are applied in the final pass. A nonempty directory cannot be replaced, even with force. Restore syncs each copied file before renaming it into place and attempts to sync its parent afterward. Restore has no rollback if it encounters an error after writing.
- Use trusted storage, snapshots, and restore targets. The checksums detect corruption, and the manifest has no signature or authentication. Keep these trees free of concurrent changes while the tool runs. Symlinks are recreated as saved and can point outside the restore root when later accessed.
- The format has no encryption, compression, incremental snapshots, or deduplication. Ownership is recorded but never restored. Hard links are copied as separate files. Timestamps, xattrs, ACLs, and SELinux labels are not preserved.
- Consistency on a live source tree (home directory or, from a root shell, `/var/lib`) is best-effort. Quiesce writers before applying a snapshot. For databases and similar services, use their supported backup or shutdown procedures to get a consistent view.

## Restore runbook

1. Select a trusted snapshot and run `/usr/libexec/oxidation-backup verify --snapshot /mnt/backup/host-a`. Resolve any reported failures before continuing.
2. Prepare an isolated restore root and preview the restore.

   ```sh
   /usr/libexec/oxidation-backup restore --snapshot /mnt/backup/host-a --target-root /mnt/recovery
   ```

3. Check the target root and review the plan summary. The preview shows the first ten entries. Apply into the recovery root, using `--force` only after confirming the differing paths can be replaced.

   ```sh
   /usr/libexec/oxidation-backup restore --snapshot /mnt/backup/host-a --target-root /mnt/recovery --apply
   ```

4. Inspect the restored data and validate the services that use it. Reapply required ownership, ACLs, and SELinux labels before use. For a restore into the live root, quiesce affected services first, specify `--target-root /` explicitly, and review the plan again before applying.

## Listing and retention

`list` shows what a destination holds. `prune` removes the oldest snapshots beyond a count you choose. Both work on a directory of `snapshot-<unix_secs>` snapshots, the layout the default destination produces. Snapshots taken with a custom `--dest` name are only seen if the name follows that pattern.

```sh
/usr/libexec/oxidation-backup list --dest ~/backups
/usr/libexec/oxidation-backup prune --dest ~/backups --keep 7
/usr/libexec/oxidation-backup prune --dest ~/backups --keep 7 --apply
```

`list` prints one line per snapshot, oldest first: name, creation time in Unix seconds (taken from the directory name, not the manifest), and age. It exits 0 and prints `No snapshots found in DIR` when there are none. Size is not shown, because computing it means reading each manifest.

Recommended workflow:

1. Run `list`, then `verify --snapshot` on the newest snapshot. Prune counts snapshots, not their health, so do not prune toward a backup you have not verified.
2. Run `prune` without `--apply`. It prints every snapshot marked `remove` (oldest first) and every one marked `keep`. Read this list; it is exactly what `--apply` will delete.
3. Repeat the same command with `--apply`. Each removal is reported on its own line. A failure is reported per snapshot, the remaining snapshots are still processed, and the exit status is 1 if any removal failed.

Safety rules enforced by `prune`:

- `--keep N` is required and `N` must be at least 1, so the newest snapshot is never removed. Pruning is dry-run unless `--apply` is given. With N or fewer snapshots it prints "Nothing to do" and exits 0.
- A candidate must be a real directory named `snapshot-` followed only by digits and must contain a regular `MANIFEST.oxb`. Anything else under the destination is ignored: other names, `.partial-<pid>` staging directories, plain files, and directories without a manifest.
- Symlinks are never followed or deleted. A symlink named like a snapshot is reported as skipped. The type and marker are checked again immediately before each deletion.
- `--dest` is canonicalized and refused if it is exactly `/`, `/etc`, `/var`, `/var/lib`, `/usr`, `/home`, `/root`, `/boot`, `/bin`, `/sbin`, `/lib`, `/usr/bin`, `/usr/sbin` or `/usr/lib`. A subdirectory such as `~/backups` is allowed. This is a guard against typos, not a sandbox: point `--dest` at the directory that holds only your snapshots.

Limits. Ordering uses the timestamp in the name, so renaming or copying snapshots can change which are considered oldest. Deletion uses `remove_dir_all` and is not atomic, so an interrupted prune can leave a partially deleted snapshot. What remains may have lost files or its manifest. A leftover without a manifest is reported as skipped by `list` and `prune`, and you must remove it by hand. Do not run `prune` while a snapshot is being written to the same destination. There is no lock.

How many snapshots to keep, how often to take them, and when to run `prune` are the operator's decisions. The tool provides no schedule and no default retention count, and nothing runs `prune` automatically. Keep at least one snapshot on separate storage that `prune` is never pointed at.

## Future systemd timer

**These units are not installed.** They are an example of what an administrator could add under `/etc/systemd/system/`. The binary is already in the image; the backup destination and a procedure for quiescing services are not provided. An operator would also need a retention policy and a way to check the resulting snapshots.

```ini
# oxidation-backup.service
[Unit]
Description=Create an Oxidation OS snapshot

[Service]
Type=oneshot
# Defaults follow the invoking user's $HOME, so run as the user
# whose files are being backed up, not as root (root would
# snapshot /root). Set User= and HOME= to that account.
ExecStart=/usr/libexec/oxidation-backup snapshot --apply
```

```ini
# oxidation-backup.timer
[Unit]
Description=Create a daily Oxidation OS snapshot

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

`/usr/libexec/oxidation-backup list --dest DIR --json` and
`/usr/libexec/oxidation-backup verify --snapshot DIR --json` emit one JSON object
(snapshot list with skipped notes; verify result with totals and
mismatches). Exit codes match the text forms: verify is 0 when valid,
1 when mismatches exist.
