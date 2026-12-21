# Oxidation OS backup prototype

`oxidation-backup` is a std-only Unix command-line tool. It is not wired into the Oxidation OS image or systemd. Build it with `cargo build -p oxidation-backup` and use the binary at `target/debug/oxidation-backup`, or run it through Cargo as shown below.

A snapshot holds a manifest and a browseable `data/` tree. This layout lets operators inspect individual files with ordinary filesystem tools, verify each payload independently, and preview the target paths before restoring. Snapshot and restore need no tar program or other external commands.

## Take and verify a snapshot

Run the snapshot command as a dry-run first. The defaults are `/etc` and `/var/lib`, with a destination of `/var/lib/oxidation/backups/snapshot-<unix_secs>`. An explicit destination keeps the same name between preview and apply. Use a destination on separate storage when the snapshot needs to survive loss of the source disk.

```sh
cargo run -p oxidation-backup -- list-sources
cargo run -p oxidation-backup -- snapshot --source /etc --source /var/lib --dest /mnt/backup/host-a
cargo run -p oxidation-backup -- snapshot --source /etc --source /var/lib --dest /mnt/backup/host-a --apply
cargo run -p oxidation-backup -- verify --snapshot /mnt/backup/host-a
```

Verification returns a nonzero exit status for a malformed manifest, a payload mismatch, or an I/O failure. It checks file sizes and SHA-256 digests, entry kinds, symlink targets, and missing and extra entries under `data/`. Parent directories synthesized for individual sources, such as `data/etc` for a source of `/etc/hostname`, are allowed. For verify and restore, `--snapshot` can point to a symlink such as `latest`. The manifest itself must be a regular file.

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
- Snapshot walks record symlinks without following them and skip sockets, FIFOs, devices, and children that vanish during the walk. A missing source root is an error. Entries found to have vanished during apply are counted as skipped and omitted from the manifest. A destination under a source is excluded by canonical prefix, along with the staging directory. The walk also excludes `/var/lib/oxidation/backups` whenever it is strictly inside a source tree. You can explicitly source that directory or one of its descendants.
- Snapshot creation uses a private sibling directory named `<dest>.partial-<pid>`. It syncs each copied file, then flushes and attempts to sync the manifest before renaming the staging directory into place. It attempts to sync the destination parent after the rename. An existing destination is refused, and a failed snapshot attempts to remove its staging directory. The rename provides atomic publication on the destination filesystem with best-effort crash durability.
- Restore skips identical entries. Content or mode differences on existing files, changed symlink targets, and changes of entry kind require `--force`. New manifest directories start with mode `0700`, and directory modes are applied in the final pass. A nonempty directory cannot be replaced, even with force. Restore syncs each copied file before renaming it into place and attempts to sync its parent afterward. Restore has no rollback if it encounters an error after writing.
- Use trusted storage, snapshots, and restore targets. The checksums detect corruption, and the manifest has no signature or authentication. Keep these trees free of concurrent changes while the tool runs. Symlinks are recreated as saved and can point outside the restore root when later accessed.
- The format has no encryption, compression, incremental snapshots, or deduplication. Ownership is recorded but never restored. Hard links are copied as separate files. Timestamps, xattrs, ACLs, and SELinux labels are not preserved.
- Consistency on a live `/var/lib` is best-effort. Quiesce writers before applying a snapshot. For databases and similar services, use their supported backup or shutdown procedures to get a consistent view.

## Restore runbook

1. Select a trusted snapshot and run `oxidation-backup verify --snapshot /mnt/backup/host-a`. Resolve any reported failures before continuing.
2. Prepare an isolated restore root and preview the restore.

   ```sh
   oxidation-backup restore --snapshot /mnt/backup/host-a --target-root /mnt/recovery
   ```

3. Check the target root and review the plan summary. The preview shows the first ten entries. Apply into the recovery root, using `--force` only after confirming the differing paths can be replaced.

   ```sh
   oxidation-backup restore --snapshot /mnt/backup/host-a --target-root /mnt/recovery --apply
   ```

4. Inspect the restored data and validate the services that use it. Reapply required ownership, ACLs, and SELinux labels before use. For a restore into the live root, quiesce affected services first, specify `--target-root /` explicitly, and review the plan again before applying.

## Future systemd timer

A daily timer could trigger an administrator-installed oneshot service once the binary, backup destination, and service quiescing procedure are available. These example units are not installed by the prototype. An operator would also need a retention policy and a way to check the resulting snapshots.

```ini
# oxidation-backup.service
[Unit]
Description=Create an Oxidation OS snapshot

[Service]
Type=oneshot
ExecStart=/usr/local/bin/oxidation-backup snapshot --apply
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
