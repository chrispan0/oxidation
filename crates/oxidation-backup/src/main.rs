use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use oxidation_backup::{
    apply_prune, apply_restore, apply_snapshot, default_dest_parent, default_destination,
    default_sources, diff_snapshots, plan_prune, plan_restore_pinned, plan_snapshot,
    scan_snapshots, verify_snapshot_pinned, Error, RestoreAction, Totals,
};

const GENERAL: &str =
    "Usage: oxidation-backup <snapshot|verify|diff|restore|list-sources|list|prune> [options]";
const LIST_SNAPSHOTS: &str = "Usage: oxidation-backup list --dest DIR [--json]\nLists snapshot-<unix_secs> directories containing a manifest, oldest first.";
const PRUNE: &str = "Usage: oxidation-backup prune --dest DIR --keep N [--apply]\nN must be at least 1. Defaults to a dry-run; --apply deletes the oldest snapshots beyond N.";
const SNAPSHOT: &str = "Usage: oxidation-backup snapshot [--source PATH]... [--dest DIR] [--apply]\nDefaults to a dry-run of your home directory (user files only) into $HOME/backups/snapshot-<unix_secs>. Whole-/var snapshots are root-only; no sudo/doas ships.";
const VERIFY: &str = "Usage: oxidation-backup verify --snapshot DIR [--expect-manifest-sha256 HEX] [--json]\nThe manifest is unauthenticated; pass the digest printed by snapshot --apply to detect a rewritten manifest.";
const DIFF: &str = "Usage: oxidation-backup diff --from SNAPSHOT --to SNAPSHOT";
const RESTORE: &str = "Usage: oxidation-backup restore --snapshot DIR [--target-root DIR] [--expect-manifest-sha256 HEX] [--force]\n       oxidation-backup restore --snapshot DIR --target-root DIR --apply [--expect-manifest-sha256 HEX] [--force]\nDefaults to a dry-run under /.";
const LIST: &str = "Usage: oxidation-backup list-sources";

enum Command {
    Help(&'static str),
    List,
    Snapshot {
        sources: Vec<PathBuf>,
        dest: Option<PathBuf>,
        apply: bool,
    },
    Verify {
        snapshot: PathBuf,
        json: bool,
        expect: Option<String>,
    },
    Diff {
        from: PathBuf,
        to: PathBuf,
    },
    Snapshots {
        dest: PathBuf,
        json: bool,
    },
    Prune {
        dest: PathBuf,
        keep: usize,
        apply: bool,
    },
    Restore {
        snapshot: PathBuf,
        target: PathBuf,
        apply: bool,
        force: bool,
        expect: Option<String>,
    },
}

fn path_arg(flag: &str, args: &mut impl Iterator<Item = OsString>) -> Result<PathBuf, String> {
    args.next()
        .filter(|value| !value.is_empty() && !value.as_encoded_bytes().starts_with(b"-"))
        .map(PathBuf::from)
        .ok_or_else(|| format!("{flag} requires a path"))
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, (String, &'static str)> {
    let mut args = args.into_iter();
    let Some(subcommand) = args.next() else {
        return Err(("expected a subcommand".into(), GENERAL));
    };
    let usage = match subcommand.to_str() {
        Some("snapshot") => SNAPSHOT,
        Some("verify") => VERIFY,
        Some("diff") => DIFF,
        Some("restore") => RESTORE,
        Some("list-sources") => LIST,
        Some("list") => LIST_SNAPSHOTS,
        Some("prune") => PRUNE,
        Some("--help" | "-h") if args.next().is_none() => return Ok(Command::Help(GENERAL)),
        _ => return Err((format!("unexpected argument {subcommand:?}"), GENERAL)),
    };
    let mut sources = Vec::new();
    let mut dest = None;
    let mut snapshot = None;
    let mut from = None;
    let mut to = None;
    let mut target = None;
    let mut apply = false;
    let mut json = false;
    let mut force = false;
    let mut keep = None;
    let mut expect = None;
    let mut help = false;
    while let Some(arg) = args.next() {
        let mut path = |flag| path_arg(flag, &mut args).map_err(|error| (error, usage));
        match (subcommand.to_str(), arg.to_str()) {
            (_, Some("--help" | "-h")) => help = true,
            (Some("snapshot"), Some("--source")) => sources.push(path("--source")?),
            (Some("snapshot" | "list" | "prune"), Some("--dest")) if dest.is_none() => {
                dest = Some(path("--dest")?);
            }
            (Some("prune"), Some("--keep")) if keep.is_none() => {
                keep = Some(
                    path("--keep")?
                        .to_str()
                        .and_then(|value| value.parse::<usize>().ok())
                        .ok_or_else(|| ("--keep requires a whole number".to_owned(), usage))?,
                );
            }
            (Some("verify" | "restore"), Some("--snapshot")) if snapshot.is_none() => {
                snapshot = Some(path("--snapshot")?);
            }
            (Some("diff"), Some("--from")) if from.is_none() => {
                from = Some(path("--from")?);
            }
            (Some("diff"), Some("--to")) if to.is_none() => {
                to = Some(path("--to")?);
            }
            (Some("restore"), Some("--target-root")) if target.is_none() => {
                target = Some(path("--target-root")?);
            }
            (Some("verify" | "restore"), Some("--expect-manifest-sha256")) if expect.is_none() => {
                expect = Some(
                    path("--expect-manifest-sha256")?
                        .into_os_string()
                        .into_string()
                        .map_err(|_| ("digest must be hex".to_owned(), usage))?,
                );
            }
            (Some("snapshot" | "restore" | "prune"), Some("--apply")) => apply = true,
            (Some("list" | "verify"), Some("--json")) if !json => json = true,
            (Some("restore"), Some("--force")) => force = true,
            _ => return Err((format!("unexpected or repeated argument {arg:?}"), usage)),
        }
    }
    if help {
        return Ok(Command::Help(usage));
    }
    let require_snapshot = || snapshot.ok_or_else(|| ("--snapshot is required".into(), usage));
    match subcommand.to_str() {
        Some("list-sources") => Ok(Command::List),
        Some("snapshot") => {
            if sources.is_empty() {
                sources = default_sources();
            }
            Ok(Command::Snapshot {
                sources,
                dest,
                apply,
            })
        }
        Some("verify") => Ok(Command::Verify {
            snapshot: require_snapshot()?,
            json,
            expect,
        }),
        Some("diff") => Ok(Command::Diff {
            from: from.ok_or_else(|| ("--from is required".into(), usage))?,
            to: to.ok_or_else(|| ("--to is required".into(), usage))?,
        }),
        Some("list") => Ok(Command::Snapshots {
            dest: dest.ok_or_else(|| ("--dest is required".to_owned(), usage))?,
            json,
        }),
        Some("prune") => {
            let dest = dest.ok_or_else(|| ("--dest is required".to_owned(), usage))?;
            match keep {
                Some(keep) if keep >= 1 => Ok(Command::Prune { dest, keep, apply }),
                Some(_) => Err(("--keep must be at least 1".into(), usage)),
                None => Err(("--keep is required".into(), usage)),
            }
        }
        Some("restore") if apply && target.is_none() => {
            Err(("--target-root is required with --apply".into(), usage))
        }
        Some("restore") => Ok(Command::Restore {
            snapshot: require_snapshot()?,
            target: target.unwrap_or_else(|| PathBuf::from("/")),
            apply,
            force,
            expect,
        }),
        _ => Err(("expected a subcommand".into(), GENERAL)),
    }
}

fn json_escape(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn print_totals(totals: Totals) {
    println!(
        "{} files, {} directories, {} symlinks, {} bytes",
        totals.files, totals.dirs, totals.symlinks, totals.bytes
    );
}

fn run(command: Command) -> oxidation_backup::Result<ExitCode> {
    const PREVIEW: usize = 10;
    match command {
        Command::Help(usage) => println!("{usage}"),
        Command::List => {
            println!("Default sources (user files only)");
            for source in default_sources() {
                println!("  {}", source.display());
            }
            println!(
                "Default destination parent  {}",
                default_dest_parent().display()
            );
            println!("Whole-/var snapshots are root-only (root shell; no sudo/doas ships).");
        }
        Command::Snapshot {
            sources,
            dest,
            apply,
        } => {
            let dest = match dest {
                Some(dest) => dest,
                None => default_destination()?,
            };
            let plan = plan_snapshot(&sources, dest)?;
            let (totals, skipped) = if apply {
                let report = apply_snapshot(&plan)?;
                println!("Snapshot applied at {}", plan.dest().display());
                println!("Manifest SHA-256 {}", report.manifest_sha256);
                (report.totals, report.skipped)
            } else {
                println!("Snapshot dry-run for {}", plan.dest().display());
                (plan.totals(), plan.skipped())
            };
            print_totals(totals);
            println!("{skipped} entries skipped (special files or vanished paths)");
            if !apply {
                for entry in plan.entries().take(PREVIEW) {
                    println!("  {} {:?}", entry.kind, entry.path);
                }
                if plan.entries().len() > PREVIEW {
                    println!("  … {} more entries", plan.entries().len() - PREVIEW);
                }
                println!("Repeat with --apply to write the snapshot.");
            }
        }
        Command::Snapshots { dest, json } => {
            let scan = scan_snapshots(&dest)?;
            if json {
                let items: Vec<String> = scan
                    .snapshots
                    .iter()
                    .map(|snapshot| {
                        format!(
                            "{{\"name\":{},\"path\":{},\"created\":{}}}",
                            json_escape(&snapshot.name),
                            json_escape(&snapshot.path.display().to_string()),
                            snapshot.created
                        )
                    })
                    .collect();
                let skipped: Vec<String> =
                    scan.skipped.iter().map(|note| json_escape(note)).collect();
                println!(
                    "{{\"dest\":{},\"snapshots\":[{}],\"skipped\":[{}]}}",
                    json_escape(&dest.display().to_string()),
                    items.join(","),
                    skipped.join(",")
                );
                return Ok(ExitCode::SUCCESS);
            }
            for note in &scan.skipped {
                eprintln!("skipped {note}");
            }
            if scan.snapshots.is_empty() {
                println!("No snapshots found in {}", dest.display());
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_secs());
            for snapshot in &scan.snapshots {
                let age = now.saturating_sub(snapshot.created);
                println!(
                    "{}  created {}  age {}d {}h",
                    snapshot.name,
                    snapshot.created,
                    age / 86_400,
                    age % 86_400 / 3_600
                );
            }
        }
        Command::Prune { dest, keep, apply } => {
            let plan = plan_prune(&dest, keep)?;
            for note in &plan.skipped {
                println!("skipped {note}");
            }
            if plan.remove.is_empty() {
                println!(
                    "Nothing to do: {} snapshot(s) found, keeping {keep}",
                    plan.keep.len()
                );
                return Ok(ExitCode::SUCCESS);
            }
            println!(
                "Prune {} for {}",
                if apply { "apply" } else { "dry-run" },
                dest.display()
            );
            for snapshot in &plan.remove {
                println!("  remove {}", snapshot.name);
            }
            for snapshot in &plan.keep {
                println!("  keep   {}", snapshot.name);
            }
            if !apply {
                println!("Repeat with --apply to delete the snapshots marked remove.");
                return Ok(ExitCode::SUCCESS);
            }
            let mut failed = 0;
            for (name, result) in apply_prune(&plan) {
                match result {
                    Ok(()) => println!("removed {name}"),
                    Err(error) => {
                        failed += 1;
                        eprintln!("failed to remove {name}: {error}");
                    }
                }
            }
            if failed > 0 {
                return Err(Error::Invalid(format!(
                    "{failed} snapshot(s) could not be removed"
                )));
            }
        }
        Command::Verify {
            snapshot,
            json,
            expect,
        } => {
            let report = verify_snapshot_pinned(&snapshot, expect.as_deref())?;
            if json {
                let mismatches: Vec<String> =
                    report.mismatches.iter().map(|m| json_escape(m)).collect();
                println!(
                    "{{\"snapshot\":{},\"ok\":{},\"files\":{},\"directories\":{},\"symlinks\":{},\"bytes\":{},\"mismatches\":[{}]}}",
                    json_escape(&snapshot.display().to_string()),
                    report.is_valid(),
                    report.totals.files,
                    report.totals.dirs,
                    report.totals.symlinks,
                    report.totals.bytes,
                    mismatches.join(",")
                );
                return Ok(if report.is_valid() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                });
            }
            print_totals(report.totals);
            if !report.is_valid() {
                return Err(Error::VerificationFailed(report.mismatches));
            }
            println!("Verified {}", snapshot.display());
        }
        Command::Diff { from, to } => {
            if diff_snapshots(&from, &to, std::io::stdout().lock())? {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Restore {
            snapshot,
            target,
            apply,
            force,
            expect,
        } => {
            let plan = plan_restore_pinned(snapshot, target, expect.as_deref())?;
            if apply {
                let report = apply_restore(&plan, force)?;
                println!("Restore applied under {}", plan.target_root().display());
                println!(
                    "{} created, {} updated, {} identical entries skipped",
                    report.created, report.overwritten, report.identical
                );
                if report.setid_dropped > 0 {
                    println!(
                        "{} files restored without setuid/setgid: owner or group not restored",
                        report.setid_dropped
                    );
                }
            } else {
                println!("Restore dry-run under {}", plan.target_root().display());
                let mut counts = [0; 3];
                let mut force_count = 0;
                for (index, item) in plan.entries().iter().enumerate() {
                    counts[match item.action {
                        RestoreAction::Create => 0,
                        RestoreAction::OverwriteIdentical => 1,
                        RestoreAction::OverwriteDiffers => 2,
                    }] += 1;
                    force_count += usize::from(item.requires_force);
                    if index < PREVIEW {
                        println!("  {} {:?}", item.action, item.entry.path);
                    }
                }
                if plan.entries().len() > PREVIEW {
                    println!("  … {} more entries", plan.entries().len() - PREVIEW);
                }
                println!(
                    "{} to create, {} identical, {} differing, {force_count} require --force",
                    counts[0], counts[1], counts[2]
                );
                println!("Repeat with --apply and an explicit --target-root to restore.");
            }
            print_totals(plan.totals());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(command) => match run(command) {
            Ok(status) => status,
            Err(error) => {
                eprintln!("oxidation-backup: {error}");
                ExitCode::FAILURE
            }
        },
        Err((error, usage)) => {
            eprintln!("oxidation-backup: {error}\n{usage}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn diff_accepts_both_paths_in_either_order_and_has_help() {
        for args in [
            ["diff", "--from", "old", "--to", "new"],
            ["diff", "--to", "new", "--from", "old"],
        ] {
            assert!(matches!(
                parse(args.map(OsString::from)),
                Ok(Command::Diff { from, to })
                    if from == Path::new("old") && to == Path::new("new")
            ));
        }
        assert!(matches!(
            parse(["diff", "--help"].map(OsString::from)),
            Ok(Command::Help(DIFF))
        ));
    }

    #[test]
    fn diff_rejects_missing_repeated_and_unexpected_arguments() {
        for args in [
            ["diff"].as_slice(),
            &["diff", "--from", "old"],
            &["diff", "--to", "new"],
            &["diff", "--from", "--to", "new"],
            &["diff", "--from", "old", "--to"],
            &["diff", "--from", "old", "--to", ""],
            &["diff", "--from", "old", "--to", "new", "--from", "other"],
            &["diff", "--from", "old", "--to", "new", "--to", "other"],
            &["diff", "--from", "old", "--to", "new", "--apply"],
        ] {
            assert!(matches!(
                parse(args.iter().map(OsString::from)),
                Err((_, DIFF))
            ));
        }
    }

    #[test]
    fn snapshot_defaults_to_user_files() {
        assert!(matches!(
            parse(["snapshot"].map(OsString::from)),
            Ok(Command::Snapshot { sources, dest: None, apply: false })
                if sources == default_sources()
                    && !sources.iter().any(|source| source == Path::new("/etc")
                        || source == Path::new("/var")
                        || source == Path::new("/var/lib"))
        ));
        assert!(matches!(
            parse(["snapshot", "--source", "/var/home/oxidation"].map(OsString::from)),
            Ok(Command::Snapshot { sources, .. })
                if sources == [PathBuf::from("/var/home/oxidation")]
        ));
    }

    #[test]
    fn prune_rejects_keep_zero_and_missing_keep() {
        let zero = ["prune", "--dest", "d", "--keep", "0"].map(OsString::from);
        assert!(matches!(
            parse(zero),
            Err((message, PRUNE)) if message == "--keep must be at least 1"
        ));
        let missing = ["prune", "--dest", "d"].map(OsString::from);
        assert!(matches!(parse(missing), Err((_, PRUNE))));
    }

    #[test]
    fn prune_defaults_to_dry_run() {
        let args = ["prune", "--dest", "d", "--keep", "2"].map(OsString::from);
        assert!(matches!(
            parse(args),
            Ok(Command::Prune {
                keep: 2,
                apply: false,
                ..
            })
        ));
    }

    #[test]
    fn restore_apply_requires_explicit_target_root() {
        let args = ["restore", "--snapshot", "snapshot", "--apply"].map(OsString::from);
        assert!(matches!(
            parse(args),
            Err((message, RESTORE)) if message == "--target-root is required with --apply"
        ));
    }

    #[test]
    fn restore_apply_accepts_explicit_slash_target() {
        let args = [
            "restore",
            "--snapshot",
            "snapshot",
            "--apply",
            "--target-root",
            "/",
        ]
        .map(OsString::from);
        assert!(matches!(
            parse(args),
            Ok(Command::Restore { target, apply: true, .. }) if target == Path::new("/")
        ));
    }

    #[test]
    fn restore_dry_run_defaults_to_slash_target() {
        let args = ["restore", "--snapshot", "snapshot"].map(OsString::from);
        assert!(matches!(
            parse(args),
            Ok(Command::Restore { target, apply: false, .. }) if target == Path::new("/")
        ));
    }

    #[test]
    fn json_flag_only_for_list_and_verify() {
        let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(matches!(
            parse(args(&["list", "--dest", "/tmp/x", "--json"])),
            Ok(Command::Snapshots { json: true, .. })
        ));
        assert!(matches!(
            parse(args(&["verify", "--snapshot", "/tmp/x", "--json"])),
            Ok(Command::Verify { json: true, .. })
        ));
        assert!(parse(args(&[
            "prune", "--dest", "/tmp/x", "--keep", "1", "--json"
        ]))
        .is_err());
        assert_eq!(json_escape("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }

    #[test]
    fn expect_manifest_digest_only_for_verify_and_restore() {
        let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        let hex = "a".repeat(64);
        assert!(matches!(
            parse(args(&["verify", "--snapshot", "s", "--expect-manifest-sha256", &hex])),
            Ok(Command::Verify { expect: Some(e), .. }) if e == hex
        ));
        assert!(matches!(
            parse(args(&[
                "restore",
                "--snapshot",
                "s",
                "--expect-manifest-sha256",
                &hex
            ])),
            Ok(Command::Restore {
                expect: Some(_),
                apply: false,
                ..
            })
        ));
        assert!(parse(args(&[
            "diff",
            "--from",
            "a",
            "--to",
            "b",
            "--expect-manifest-sha256",
            &hex
        ]))
        .is_err());
        assert!(parse(args(&[
            "verify",
            "--snapshot",
            "s",
            "--expect-manifest-sha256",
            &hex,
            "--expect-manifest-sha256",
            &hex
        ]))
        .is_err());
        assert!(parse(args(&[
            "verify",
            "--snapshot",
            "s",
            "--expect-manifest-sha256"
        ]))
        .is_err());
    }
}
