use super::*;
use sha256::Sha256;

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "oxidation-backup-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(fs::canonicalize(path).unwrap()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn sha(input: &[u8]) -> String {
    to_hex(&hash_reader(input).unwrap())
}

#[test]
fn sha256_empty() {
    assert_eq!(
        sha(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn sha256_abc() {
    assert_eq!(
        sha(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sha256_padding_uses_two_blocks() {
    assert_eq!(
        sha(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn sha256_million_a() {
    assert_eq!(
        sha(&vec![b'a'; 1_000_000]),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn sha256_chunk_boundaries() {
    let input = (0..=255).cycle().take(1025).collect::<Vec<u8>>();
    let expected = hash_reader(input.as_slice()).unwrap();
    for size in [1, 7, 55, 56, 63, 64, 65, 128] {
        let mut hasher = Sha256::new();
        for chunk in input.chunks(size) {
            hasher.update(chunk);
            hasher.update(&[]);
        }
        assert_eq!(hasher.finalize(), expected);
    }
}

struct Fixture {
    temp: Temp,
    source: PathBuf,
    snapshot: PathBuf,
    target: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = Temp::new();
        let source = temp.0.join("etc");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("hostname"), "oxidation\n").unwrap();
        Self {
            source,
            snapshot: temp.0.join("backups/snap"),
            target: temp.0.join("restore"),
            temp,
        }
    }

    fn snapshot(&self) {
        let plan = plan_snapshot(&[&self.source], &self.snapshot).unwrap();
        apply_snapshot(&plan).unwrap();
    }

    fn data_file(&self) -> PathBuf {
        self.snapshot
            .join("data")
            .join(relative(&self.source))
            .join("hostname")
    }

    fn restored_source(&self) -> PathBuf {
        self.target.join(relative(&self.source))
    }
}

fn relative(path: &Path) -> &Path {
    path.strip_prefix("/").unwrap()
}

#[test]
fn diff_reports_manifest_entries_without_a_payload() {
    let temp = Temp::new();
    let from = temp.0.join("from");
    let to = temp.0.join("to");
    fs::create_dir(&from).unwrap();
    fs::create_dir(&to).unwrap();
    let from_manifest = format!(
        "OXB\t1\ncreated\t0\nsources\t/etc\n\
         dir\t755\t0\t-\t0\t0\tremoved\n\
         dir\t755\t0\t-\t0\t0\tsame\n\
         symlink\t777\t0\t-\t0\t0\tlink\ta/b\n\
         dir\t755\t0\t-\t0\t0\tfile\\nname\n\
         file\t644\t3\t{}\t0\t0\tcontent\n",
        sha(b"abc")
    );
    let to_manifest = format!(
        "OXB\t1\ncreated\t1\nsources\t/var\n\
         dir\t755\t0\t-\t0\t0\tsame\n\
         dir\t755\t0\t-\t0\t0\tadded\n\
         file\t644\t3\t{}\t0\t0\tcontent\n\
         file\t600\t3\t{}\t1\t2\tfile\\nname\n\
         symlink\t777\t0\t-\t0\t0\tlink\ta/./b\n",
        sha(b"xyz"),
        sha(b"abc")
    );
    fs::write(from.join(MANIFEST_NAME), &from_manifest).unwrap();
    fs::write(to.join(MANIFEST_NAME), &to_manifest).unwrap();

    let mut output = Vec::new();
    assert!(diff_snapshots(&from, &to, &mut output).unwrap());
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "added \"added\"\n\
         changed \"content\": hash\n\
         changed \"file\\nname\": kind, size, mode, hash, uid, gid\n\
         changed \"link\": target\n\
         removed \"removed\"\n\
         1 added, 1 removed, 3 changed\n"
    );
    assert_eq!(fs::read_dir(&from).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&to).unwrap().count(), 1);
    assert_eq!(
        fs::read_to_string(from.join(MANIFEST_NAME)).unwrap(),
        from_manifest
    );
    assert_eq!(
        fs::read_to_string(to.join(MANIFEST_NAME)).unwrap(),
        to_manifest
    );
}

#[test]
fn diff_ignores_manifest_headers_and_record_order() {
    let temp = Temp::new();
    let from = temp.0.join("from");
    let to = temp.0.join("to");
    fs::create_dir(&from).unwrap();
    fs::create_dir(&to).unwrap();
    let a = "dir\t755\t0\t-\t0\t0\ta\n";
    let b = "dir\t755\t0\t-\t0\t0\tb\n";
    fs::write(
        from.join(MANIFEST_NAME),
        format!("OXB\t1\ncreated\t0\nsources\t/etc\n{a}{b}"),
    )
    .unwrap();
    fs::write(
        to.join(MANIFEST_NAME),
        format!("OXB\t1\ncreated\t1\nsources\t/var\n{b}{a}"),
    )
    .unwrap();
    let mut output = Vec::new();
    assert!(!diff_snapshots(&from, &to, &mut output).unwrap());
    assert_eq!(output, b"0 added, 0 removed, 0 changed\n");
}

#[test]
fn diff_rejects_missing_and_malformed_manifests_without_output() {
    let temp = Temp::new();
    let from = temp.0.join("from");
    let to = temp.0.join("to");
    fs::create_dir(&from).unwrap();
    fs::create_dir(&to).unwrap();
    fs::write(
        from.join(MANIFEST_NAME),
        "OXB\t1\ncreated\t0\nsources\t/etc\ndir\t755\t0\t-\t0\t0\tentry\n",
    )
    .unwrap();
    let mut output = Vec::new();
    assert!(diff_snapshots(&from, &to, &mut output).is_err());
    fs::write(to.join(MANIFEST_NAME), "OXB\t2\n").unwrap();
    assert!(matches!(
        diff_snapshots(&from, &to, &mut output),
        Err(Error::Invalid(_))
    ));
    assert!(diff_snapshots(&to, &from, &mut output).is_err());
    assert!(output.is_empty());
}

#[test]
fn snapshot_verify_restore_round_trip() {
    let f = Fixture::new();
    fs::set_permissions(&f.source, fs::Permissions::from_mode(0o751)).unwrap();
    fs::set_permissions(f.source.join("hostname"), fs::Permissions::from_mode(0o640)).unwrap();
    symlink("hostname", f.source.join("link")).unwrap();
    symlink("../missing\ttarget", f.source.join("dangling")).unwrap();
    f.snapshot();
    assert!(verify_snapshot(&f.snapshot).unwrap().is_valid());
    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    assert!(!f.target.exists());
    assert_eq!(apply_restore(&plan, false).unwrap().created, 4);
    let restored = f.restored_source();
    assert_eq!(fs::read(restored.join("hostname")).unwrap(), b"oxidation\n");
    assert_eq!(
        fs::metadata(restored.join("hostname")).unwrap().mode() & 0o7777,
        0o640
    );
    assert_eq!(fs::metadata(&restored).unwrap().mode() & 0o7777, 0o751);
    assert_eq!(
        fs::read_link(restored.join("link")).unwrap(),
        Path::new("hostname")
    );
    assert_eq!(
        fs::read_link(restored.join("dangling")).unwrap(),
        Path::new("../missing\ttarget")
    );
}

#[test]
fn snapshot_plan_is_read_only_and_rejects_duplicates() {
    let f = Fixture::new();
    let plan = plan_snapshot(&[&f.source], &f.snapshot).unwrap();
    assert_eq!(plan.totals().files, 1);
    assert!(!f.snapshot.parent().unwrap().exists());
    assert!(plan_snapshot(&[&f.source, &f.source], &f.snapshot).is_err());
    assert!(plan_snapshot(&[f.source.join("../etc")], &f.snapshot).is_err());
}

#[test]
fn snapshot_plan_rejects_missing_source_root() {
    let f = Fixture::new();
    let missing = f.source.join("missing");
    assert!(matches!(
        plan_snapshot(&[missing], &f.snapshot),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound
    ));
}

#[test]
fn snapshot_apply_skips_vanished_file() {
    let f = Fixture::new();
    let vanished = f.source.join("vanished");
    fs::write(&vanished, "gone before apply").unwrap();
    let plan = plan_snapshot(&[f.source.as_path(), Path::new("/dev/null")], &f.snapshot).unwrap();
    assert_eq!(plan.totals().files, 2);
    fs::remove_file(&vanished).unwrap();

    let report = apply_snapshot(&plan).unwrap();
    assert_eq!(report.skipped, plan.skipped() + 1);
    assert_eq!(report.totals.files, 1);
    assert!(verify_snapshot(&f.snapshot).unwrap().is_valid());
    assert!(!read_manifest(&f.snapshot, None)
        .unwrap()
        .contains_key(relative(&vanished)));
}

#[test]
fn tampering_refuses_plan_and_stale_apply() {
    let f = Fixture::new();
    f.snapshot();
    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    fs::write(f.data_file(), "tampering\n").unwrap();
    let report = verify_snapshot(&f.snapshot).unwrap();
    assert_eq!(report.mismatches.len(), 1);
    assert!(report.mismatches[0].contains("SHA-256"));
    assert!(matches!(
        plan_restore(&f.snapshot, &f.target),
        Err(Error::VerificationFailed(_))
    ));
    assert!(matches!(
        apply_restore(&plan, true),
        Err(Error::VerificationFailed(_))
    ));
    assert!(!f.target.exists());
}

#[test]
fn manifest_rejects_traversal_and_unknown_version() {
    let f = Fixture::new();
    f.snapshot();
    let manifest = f.snapshot.join(MANIFEST_NAME);
    for path in ["../evil", "/evil", "etc/../evil", "etc/\\x2e\\x2e/evil"] {
        fs::write(
            &manifest,
            format!("OXB\t1\ncreated\t0\nsources\t/etc\ndir\t0755\t0\t-\t0\t0\t{path}\n"),
        )
        .unwrap();
        assert!(plan_restore(&f.snapshot, &f.target)
            .unwrap_err()
            .to_string()
            .contains("unsafe manifest path"));
    }
    fs::write(manifest, "OXB\t2\n").unwrap();
    assert!(verify_snapshot(&f.snapshot)
        .unwrap_err()
        .to_string()
        .contains("unsupported format version"));
}

#[test]
fn nested_destination_and_partial_excluded() {
    let f = Fixture::new();
    fs::create_dir_all(f.snapshot.parent().unwrap()).unwrap();
    let alias = f.temp.0.join("alias");
    symlink(&f.temp.0, &alias).unwrap();
    let partial = partial_path(&f.snapshot);
    fs::create_dir(&partial).unwrap();
    fs::write(partial.join("old"), "incomplete").unwrap();
    let plan = plan_snapshot(&[&f.temp.0], alias.join("backups/snap")).unwrap();
    assert_eq!(plan.dest(), f.snapshot);
    assert!(!plan
        .entries()
        .any(|entry| entry.path.starts_with(relative(&partial))));
    assert!(apply_snapshot(&plan).is_err());
    assert!(partial.join("old").exists());
    fs::remove_dir_all(partial).unwrap();
    apply_snapshot(&plan).unwrap();
    assert!(verify_snapshot(&f.snapshot).unwrap().is_valid());
    assert!(apply_snapshot(&plan).is_err());
}

#[test]
fn default_backup_parent_is_excluded_only_from_strict_ancestors() {
    let backups = Path::new("/var/lib/oxidation/backups");
    for source in ["/", "/var/lib", "/var/lib/oxidation"] {
        assert_eq!(
            default_backup_exclusion(Path::new(source), backups),
            Some(backups)
        );
    }
    for source in [
        "/etc",
        "/var/lib/oxid",
        "/var/lib/oxidation/backups",
        "/var/lib/oxidation/backups/snapshot-1",
    ] {
        assert_eq!(default_backup_exclusion(Path::new(source), backups), None);
    }
}

#[test]
fn defaults_are_user_files_only() {
    let home = Path::new("/var/home/oxidation");
    assert_eq!(default_sources_for(Some(home)), [home.to_owned()]);
    assert_eq!(default_sources_for(None), [PathBuf::from("/var/home")]);
    assert_eq!(
        default_dest_parent_for(Some(home)),
        PathBuf::from("/var/home/oxidation/backups")
    );
    assert_eq!(
        default_dest_parent_for(None),
        PathBuf::from("/var/home/backups")
    );
    for path in default_sources_for(Some(home))
        .into_iter()
        .chain(default_sources_for(None))
        .chain([
            default_dest_parent_for(Some(home)),
            default_dest_parent_for(None),
        ])
    {
        assert!(
            !path.starts_with("/etc") && !path.starts_with("/var/lib"),
            "default path {path:?} is root-scoped"
        );
    }
}

#[test]
fn home_must_be_absolute_and_not_root() {
    for home in ["/var/home/oxidation", "/home/user", "/root"] {
        assert!(valid_home(Path::new(home)), "{home}");
    }
    for home in ["", "relative/home", "/", "/var/home/../etc"] {
        assert!(!valid_home(Path::new(home)), "{home}");
    }
}

#[test]
fn whole_var_and_root_refused_for_non_root_only() {
    for source in ["/var", "/"] {
        let error = root_only_refusal(Path::new(source), Some(1000))
            .unwrap_or_else(|| panic!("{source} as uid 1000 must be refused"));
        let message = error.to_string();
        assert!(message.contains("root-only"), "{message}");
        assert!(message.contains("user files only"), "{message}");
        assert!(root_only_refusal(Path::new(source), Some(0)).is_none());
        assert!(root_only_refusal(Path::new(source), None).is_none());
    }
    for source in ["/var/home", "/var/home/oxidation", "/var/lib", "/etc"] {
        assert!(
            root_only_refusal(Path::new(source), Some(1000)).is_none(),
            "{source} is not a whole-system source"
        );
    }
    // End to end through plan_snapshot when this test runs non-root.
    if effective_uid().is_some_and(|uid| uid != 0) {
        let f = Fixture::new();
        let error = plan_snapshot(&[Path::new("/var")], &f.snapshot).unwrap_err();
        assert!(error.to_string().contains("root-only"), "{error}");
    }
}

#[test]
fn differing_file_requires_force_and_identical_is_skipped() {
    let f = Fixture::new();
    f.snapshot();
    let restored = f.restored_source();
    fs::create_dir_all(&restored).unwrap();
    let file = restored.join("hostname");
    fs::write(&file, "different").unwrap();
    let unrelated = restored.join("unrelated");
    fs::write(&unrelated, "keep").unwrap();
    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    assert!(plan.entries().iter().any(|item| item.requires_force));
    assert!(apply_restore(&plan, false).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"different");
    apply_restore(&plan, true).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"oxidation\n");
    assert_eq!(fs::read(unrelated).unwrap(), b"keep");
    let inode = fs::metadata(&file).unwrap().ino();
    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    assert_eq!(apply_restore(&plan, false).unwrap().identical, 2);
    assert_eq!(fs::metadata(file).unwrap().ino(), inode);
}

#[test]
fn odd_filenames_round_trip() {
    let f = Fixture::new();
    let filename = OsString::from_vec(b"space tab\tnew\ncr\rback\\slash-\xff".to_vec());
    fs::write(f.source.join(&filename), "odd").unwrap();
    f.snapshot();
    let manifest = fs::read_to_string(f.snapshot.join(MANIFEST_NAME)).unwrap();
    assert!(manifest.contains("space tab\\tnew\\ncr\\rback\\\\slash-\\xff"));
    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    apply_restore(&plan, false).unwrap();
    assert_eq!(
        fs::read(f.restored_source().join(&filename)).unwrap(),
        b"odd"
    );
}

#[test]
fn special_file_is_skipped() {
    let f = Fixture::new();
    // /dev/null exercises special-file handling without creating a device or socket.
    let plan = plan_snapshot(&[f.source.as_path(), Path::new("/dev/null")], &f.snapshot).unwrap();
    assert_eq!(plan.skipped(), 1);
    assert_eq!(plan.entries().len(), 2);
    apply_snapshot(&plan).unwrap();
    assert!(verify_snapshot(&f.snapshot).unwrap().is_valid());
}

#[test]
fn verify_reports_extra_missing_and_wrong_symlink_target() {
    let f = Fixture::new();
    symlink("hostname", f.source.join("link")).unwrap();
    f.snapshot();
    let file = f.data_file();
    let dir = file.parent().unwrap();
    fs::remove_file(&file).unwrap();
    fs::write(dir.join("extra"), "extra").unwrap();
    fs::remove_file(dir.join("link")).unwrap();
    symlink("elsewhere", dir.join("link")).unwrap();
    let report = verify_snapshot(&f.snapshot).unwrap();
    assert_eq!(report.mismatches.len(), 3);
    for message in ["extra entry", "missing entry", "symlink target mismatch"] {
        assert!(report
            .mismatches
            .iter()
            .any(|mismatch| mismatch.contains(message)));
    }
}

#[test]
fn verify_reports_size_mismatches_when_manifest_bytes_overflow() {
    let f = Fixture::new();
    f.snapshot();
    let first = f.data_file();
    let second = first.with_file_name("second");
    fs::write(&second, "").unwrap();
    let mut manifest = String::from("OXB\t1\ncreated\t0\nsources\t/etc\n");
    for file in [&first, &second] {
        let path = escape(file.strip_prefix(f.snapshot.join("data")).unwrap());
        let digest = sha(&fs::read(file).unwrap());
        manifest.push_str(&format!(
            "file\t0600\t{}\t{digest}\t0\t0\t{path}\n",
            u64::MAX - 1
        ));
    }
    fs::write(f.snapshot.join(MANIFEST_NAME), manifest).unwrap();
    let report = verify_snapshot(&f.snapshot).unwrap();
    assert_eq!(report.totals.bytes, u64::MAX);
    assert_eq!(report.mismatches.len(), 2);
    assert!(report
        .mismatches
        .iter()
        .all(|message| message.contains("size mismatch")));
}

#[test]
fn verify_and_plan_restore_accept_symlink_to_snapshot() {
    let f = Fixture::new();
    f.snapshot();
    let latest = f.snapshot.with_file_name("latest");
    symlink("snap", &latest).unwrap();
    assert!(verify_snapshot(&latest).unwrap().is_valid());
    let plan = plan_restore(&latest, &f.target).unwrap();
    assert_eq!(plan.snapshot, f.snapshot);
}

#[test]
fn verify_and_plan_restore_reject_symlinked_manifest() {
    let f = Fixture::new();
    f.snapshot();
    let manifest = f.snapshot.join(MANIFEST_NAME);
    let original = f.snapshot.join("original");
    fs::rename(&manifest, &original).unwrap();
    symlink(&original, &manifest).unwrap();
    assert!(matches!(
        verify_snapshot(&f.snapshot),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        plan_restore(&f.snapshot, &f.target),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn forced_directory_replacement_does_not_follow_target_symlink() {
    let f = Fixture::new();
    f.snapshot();
    let restored = f.restored_source();
    fs::create_dir_all(restored.parent().unwrap()).unwrap();
    symlink(&f.source, &restored).unwrap();
    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    assert!(apply_restore(&plan, false).is_err());
    assert_eq!(apply_restore(&plan, true).unwrap().created, 1);
    assert!(fs::symlink_metadata(&restored).unwrap().is_dir());
    assert_eq!(fs::read(restored.join("hostname")).unwrap(), b"oxidation\n");
    assert_eq!(fs::read(f.source.join("hostname")).unwrap(), b"oxidation\n");
}

#[test]
fn force_keeps_nonempty_directories() {
    let f = Fixture::new();
    f.snapshot();
    let unrelated = f.restored_source().join("hostname/unrelated");
    fs::create_dir_all(unrelated.parent().unwrap()).unwrap();
    fs::write(&unrelated, "keep").unwrap();
    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    assert!(apply_restore(&plan, true)
        .unwrap_err()
        .to_string()
        .contains("nonempty directory"));
    assert_eq!(fs::read(unrelated).unwrap(), b"keep");
}

fn fake_snapshot(dest: &Path, secs: u64) -> PathBuf {
    let path = dest.join(format!("snapshot-{secs}"));
    fs::create_dir_all(path.join("data")).unwrap();
    fs::write(path.join(MANIFEST_NAME), "OXB\t1\n").unwrap();
    fs::write(path.join("data/file"), "x").unwrap();
    path
}

fn names(snapshots: &[SnapshotInfo]) -> Vec<&str> {
    snapshots.iter().map(|s| s.name.as_str()).collect()
}

#[test]
fn list_is_oldest_first_and_empty_is_ok() {
    let t = Temp::new();
    assert!(scan_snapshots(&t.0).unwrap().snapshots.is_empty());
    // Numeric, not lexicographic: snapshot-9 is older than snapshot-10.
    for secs in [10, 9, 300] {
        fake_snapshot(&t.0, secs);
    }
    let scan = scan_snapshots(&t.0).unwrap();
    assert_eq!(
        names(&scan.snapshots),
        ["snapshot-9", "snapshot-10", "snapshot-300"]
    );
    assert_eq!(scan.snapshots[0].created, 9);
}

#[test]
fn list_finds_real_snapshot_layout() {
    let f = Fixture::new();
    fs::create_dir_all(&f.target).unwrap();
    let real = f.target.join("snapshot-1700000000");
    apply_snapshot(&plan_snapshot(&[&f.source], &real).unwrap()).unwrap();
    assert_eq!(
        names(&scan_snapshots(&f.target).unwrap().snapshots),
        ["snapshot-1700000000"]
    );
}

#[test]
fn prune_dry_run_deletes_nothing_and_apply_keeps_newest() {
    let t = Temp::new();
    let paths: Vec<_> = (1..=5).map(|secs| fake_snapshot(&t.0, secs)).collect();
    let plan = plan_prune(&t.0, 2).unwrap();
    assert_eq!(
        names(&plan.remove),
        ["snapshot-1", "snapshot-2", "snapshot-3"]
    );
    assert_eq!(names(&plan.keep), ["snapshot-4", "snapshot-5"]);
    assert!(paths.iter().all(|path| path.exists()));

    assert!(apply_prune(&plan).iter().all(|(_, result)| result.is_ok()));
    let exists: Vec<_> = paths.iter().map(|path| path.exists()).collect();
    assert_eq!(exists, [false, false, false, true, true]);
}

#[test]
fn prune_with_count_at_or_below_keep_removes_nothing() {
    let t = Temp::new();
    fake_snapshot(&t.0, 1);
    fake_snapshot(&t.0, 2);
    assert!(plan_prune(&t.0, 2).unwrap().remove.is_empty());
    assert!(plan_prune(&t.0, 9).unwrap().remove.is_empty());
}

#[test]
fn prune_rejects_keep_zero() {
    let t = Temp::new();
    let path = fake_snapshot(&t.0, 1);
    assert!(matches!(plan_prune(&t.0, 0), Err(Error::Invalid(_))));
    assert!(path.exists());
}

#[test]
fn prune_skips_symlink_candidates_and_never_follows_them() {
    let t = Temp::new();
    let outside = t.0.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join(MANIFEST_NAME), "OXB\t1\n").unwrap();
    let dest = t.0.join("backups");
    fs::create_dir(&dest).unwrap();
    symlink(&outside, dest.join("snapshot-1")).unwrap();
    fake_snapshot(&dest, 2);
    fake_snapshot(&dest, 3);
    let plan = plan_prune(&dest, 1).unwrap();
    assert_eq!(names(&plan.remove), ["snapshot-2"]);
    assert!(plan.skipped.iter().any(|note| note.contains("symlink")));
    apply_prune(&plan);
    assert!(fs::symlink_metadata(dest.join("snapshot-1")).is_ok());
    assert!(outside.join(MANIFEST_NAME).exists());
}

#[test]
fn prune_refuses_to_delete_a_candidate_swapped_for_a_symlink() {
    let t = Temp::new();
    let outside = t.0.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join(MANIFEST_NAME), "OXB\t1\n").unwrap();
    let dest = t.0.join("backups");
    fs::create_dir(&dest).unwrap();
    let old = fake_snapshot(&dest, 1);
    fake_snapshot(&dest, 2);
    let plan = plan_prune(&dest, 1).unwrap();
    fs::remove_dir_all(&old).unwrap();
    symlink(&outside, &old).unwrap();
    let results = apply_prune(&plan);
    assert!(results[0].1.is_err());
    assert!(outside.join(MANIFEST_NAME).exists());
}

#[test]
fn prune_leaves_non_snapshots_alone() {
    let t = Temp::new();
    let unrelated = [
        "photos",
        "snapshot-",
        "snapshot-abc",
        "snapshot-1.partial-42",
        "snapshot-1-old",
        "Snapshot-1",
    ];
    for name in unrelated {
        fs::create_dir(t.0.join(name)).unwrap();
        fs::write(t.0.join(name).join(MANIFEST_NAME), "OXB\t1\n").unwrap();
    }
    fs::write(t.0.join("snapshot-7"), "plain file").unwrap();
    // Name matches but no manifest marker: not a candidate.
    fs::create_dir(t.0.join("snapshot-8")).unwrap();
    fake_snapshot(&t.0, 1);
    fake_snapshot(&t.0, 2);
    let plan = plan_prune(&t.0, 1).unwrap();
    assert_eq!(names(&plan.remove), ["snapshot-1"]);
    assert_eq!(plan.skipped.len(), 2);
    apply_prune(&plan);
    for name in unrelated
        .iter()
        .chain(&["snapshot-7", "snapshot-8", "snapshot-2"])
    {
        assert!(t.0.join(name).exists(), "{name} was removed");
    }
}

#[test]
fn list_and_prune_refuse_system_destinations() {
    for dest in ["/", "/etc", "/var", "/usr", "/home"] {
        let path = Path::new(dest);
        if !path.exists() {
            continue;
        }
        assert!(
            matches!(scan_snapshots(path), Err(Error::Invalid(_))),
            "{dest}"
        );
        assert!(
            matches!(plan_prune(path, 1), Err(Error::Invalid(_))),
            "{dest}"
        );
    }
}

/// Rewrite the payload and its manifest entry together, as an attacker with
/// write access to the snapshot would.
fn forge_consistently(f: &Fixture) {
    fs::write(f.data_file(), "evil\n").unwrap();
    let manifest = f.snapshot.join(MANIFEST_NAME);
    let text = fs::read_to_string(&manifest)
        .unwrap()
        .replace(&sha(b"oxidation\n"), &sha(b"evil\n"))
        .replace("\t10\t", "\t5\t");
    fs::write(manifest, text).unwrap();
}

#[test]
fn snapshot_reports_manifest_digest_matching_file() {
    let f = Fixture::new();
    let plan = plan_snapshot(&[&f.source], &f.snapshot).unwrap();
    let report = apply_snapshot(&plan).unwrap();
    let on_disk = sha(&fs::read(f.snapshot.join(MANIFEST_NAME)).unwrap());
    assert_eq!(report.manifest_sha256, on_disk);
    assert_eq!(manifest_digest(&f.snapshot).unwrap(), on_disk);
}

#[test]
fn pinned_verify_accepts_matching_digest_in_any_case() {
    let f = Fixture::new();
    f.snapshot();
    let digest = manifest_digest(&f.snapshot).unwrap();
    assert!(verify_snapshot_pinned(&f.snapshot, Some(&digest))
        .unwrap()
        .is_valid());
    let upper = digest.to_ascii_uppercase();
    assert!(verify_snapshot_pinned(&f.snapshot, Some(&upper))
        .unwrap()
        .is_valid());
    assert!(plan_restore_pinned(&f.snapshot, &f.target, Some(&digest)).is_ok());
}

#[test]
fn consistent_forgery_passes_unpinned_but_fails_pinned() {
    let f = Fixture::new();
    f.snapshot();
    let digest = manifest_digest(&f.snapshot).unwrap();
    forge_consistently(&f);
    // The documented gap: payload and manifest agree, so the plain check passes.
    assert!(verify_snapshot(&f.snapshot).unwrap().is_valid());
    assert!(matches!(
        verify_snapshot_pinned(&f.snapshot, Some(&digest)),
        Err(Error::VerificationFailed(m)) if m[0].contains("manifest SHA-256 mismatch")
    ));
    assert!(matches!(
        plan_restore_pinned(&f.snapshot, &f.target, Some(&digest)),
        Err(Error::VerificationFailed(_))
    ));
    assert!(!f.target.exists());
}

#[test]
fn pinned_apply_rechecks_the_pin_after_planning() {
    let f = Fixture::new();
    f.snapshot();
    let digest = manifest_digest(&f.snapshot).unwrap();
    let plan = plan_restore_pinned(&f.snapshot, &f.target, Some(&digest)).unwrap();
    forge_consistently(&f);
    assert!(matches!(
        apply_restore(&plan, true),
        Err(Error::VerificationFailed(_))
    ));
    assert!(!f.target.exists());
}

#[test]
fn malformed_pins_are_rejected_before_any_work() {
    let f = Fixture::new();
    f.snapshot();
    for bad in [
        "",
        "abc",
        &"g".repeat(64),
        &"a".repeat(63),
        &"a".repeat(65),
        "../x",
    ] {
        assert!(matches!(
            verify_snapshot_pinned(&f.snapshot, Some(bad)),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            plan_restore_pinned(&f.snapshot, &f.target, Some(bad)),
            Err(Error::Invalid(_))
        ));
    }
    assert!(!f.target.exists());
}

#[test]
fn non_utf8_manifest_is_refused() {
    let f = Fixture::new();
    f.snapshot();
    let manifest = f.snapshot.join(MANIFEST_NAME);
    let mut bytes = fs::read(&manifest).unwrap();
    bytes.extend_from_slice(b"\xff\xfe\n");
    fs::write(manifest, bytes).unwrap();
    assert!(matches!(
        verify_snapshot(&f.snapshot),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        plan_restore(&f.snapshot, &f.target),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn pinned_check_does_not_follow_a_symlinked_manifest() {
    let f = Fixture::new();
    f.snapshot();
    let digest = manifest_digest(&f.snapshot).unwrap();
    let manifest = f.snapshot.join(MANIFEST_NAME);
    let real = f.temp.0.join("real-manifest");
    fs::rename(&manifest, &real).unwrap();
    symlink(&real, &manifest).unwrap();
    assert!(verify_snapshot_pinned(&f.snapshot, Some(&digest)).is_err());
    assert!(manifest_digest(&f.snapshot).is_err());
}

#[test]
fn restore_drops_setid_bits_when_ownership_is_not_restored() {
    let f = Fixture::new();
    let tool = f.source.join("hostname");
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o6755)).unwrap();
    f.snapshot();
    let restored = f.restored_source().join("hostname");
    let mode = |path: &Path| fs::metadata(path).unwrap().mode() & 0o7777;

    // Same owner and group as recorded: the bits are safe to keep.
    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    assert_eq!(apply_restore(&plan, false).unwrap().setid_dropped, 0);
    assert_eq!(mode(&restored), 0o6755);
    fs::remove_file(&restored).unwrap();

    // Record another owner and group, as a root-run restore would see.
    let meta = fs::metadata(&tool).unwrap();
    let manifest = f.snapshot.join(MANIFEST_NAME);
    let text = fs::read_to_string(&manifest).unwrap();
    let owned = format!("\t{}\t{}\t", meta.uid(), meta.gid());
    let foreign = format!("\t{}\t{}\t", meta.uid() + 1, meta.gid() + 1);
    fs::write(&manifest, text.replace(&owned, &foreign)).unwrap();

    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    assert_eq!(apply_restore(&plan, false).unwrap().setid_dropped, 1);
    assert_eq!(mode(&restored), 0o755);
}

#[test]
fn trailing_slash_symlink_target_is_a_difference() {
    let f = Fixture::new();
    symlink("hostname", f.source.join("link")).unwrap();
    f.snapshot();
    let relink = |link: &Path, target: &str| {
        fs::remove_file(link).unwrap();
        symlink(target, link).unwrap();
    };

    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    apply_restore(&plan, false).unwrap();
    let restored = f.restored_source().join("link");
    relink(&restored, "hostname/");
    let plan = plan_restore(&f.snapshot, &f.target).unwrap();
    apply_restore(&plan, true).unwrap();
    assert_eq!(fs::read_link(&restored).unwrap().as_os_str(), "hostname");

    let stored = f.snapshot.join("data").join(relative(&f.source));
    relink(&stored.join("link"), "hostname/");
    let report = verify_snapshot(&f.snapshot).unwrap();
    assert_eq!(report.mismatches.len(), 1);
    assert!(report.mismatches[0].contains("symlink target"));
}

#[test]
fn prune_removes_read_only_directories_without_following_symlinks() {
    let f = Fixture::new();
    let chmod = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let outside = f.temp.0.join("outside");
    fs::create_dir(&outside).unwrap();
    chmod(&outside, 0o555);
    let locked = f.source.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("file"), "x").unwrap();
    symlink(&outside, f.source.join("escape")).unwrap();
    chmod(&locked, 0o555);
    f.snapshot();

    remove_snapshot(&f.snapshot).unwrap();
    assert!(!f.snapshot.exists());
    assert_eq!(fs::metadata(&outside).unwrap().mode() & 0o7777, 0o555);
    chmod(&locked, 0o755);
    chmod(&outside, 0o755);
}
