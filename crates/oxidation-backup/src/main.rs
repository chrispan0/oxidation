use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use oxidation_backup::{
    apply_restore, apply_snapshot, default_destination, plan_restore, plan_snapshot,
    verify_snapshot, Error, RestoreAction, Totals, DEFAULT_DEST_PARENT, DEFAULT_SOURCES,
};

const GENERAL: &str = "Usage: oxidation-backup <snapshot|verify|restore|list-sources> [options]";
const SNAPSHOT: &str = "Usage: oxidation-backup snapshot [--source PATH]... [--dest DIR] [--apply]\nDefaults to a dry-run of /etc and /var/lib.";
const VERIFY: &str = "Usage: oxidation-backup verify --snapshot DIR";
const RESTORE: &str = "Usage: oxidation-backup restore --snapshot DIR [--target-root DIR] [--force]\n       oxidation-backup restore --snapshot DIR --target-root DIR --apply [--force]\nDefaults to a dry-run under /.";
const LIST: &str = "Usage: oxidation-backup list-sources";

enum Command {
    Help(&'static str),
    List,
    Snapshot {
        sources: Vec<PathBuf>,
        dest: Option<PathBuf>,
        apply: bool,
    },
    Verify(PathBuf),
    Restore {
        snapshot: PathBuf,
        target: PathBuf,
        apply: bool,
        force: bool,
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
        Some("restore") => RESTORE,
        Some("list-sources") => LIST,
        Some("--help" | "-h") if args.next().is_none() => return Ok(Command::Help(GENERAL)),
        _ => return Err((format!("unexpected argument {subcommand:?}"), GENERAL)),
    };
    let mut sources = Vec::new();
    let mut dest = None;
    let mut snapshot = None;
    let mut target = None;
    let mut apply = false;
    let mut force = false;
    let mut help = false;
    while let Some(arg) = args.next() {
        let mut path = |flag| path_arg(flag, &mut args).map_err(|error| (error, usage));
        match (subcommand.to_str(), arg.to_str()) {
            (_, Some("--help" | "-h")) => help = true,
            (Some("snapshot"), Some("--source")) => sources.push(path("--source")?),
            (Some("snapshot"), Some("--dest")) if dest.is_none() => dest = Some(path("--dest")?),
            (Some("verify" | "restore"), Some("--snapshot")) if snapshot.is_none() => {
                snapshot = Some(path("--snapshot")?);
            }
            (Some("restore"), Some("--target-root")) if target.is_none() => {
                target = Some(path("--target-root")?);
            }
            (Some("snapshot" | "restore"), Some("--apply")) => apply = true,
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
                sources.extend(DEFAULT_SOURCES.iter().map(PathBuf::from));
            }
            Ok(Command::Snapshot {
                sources,
                dest,
                apply,
            })
        }
        Some("verify") => Ok(Command::Verify(require_snapshot()?)),
        Some("restore") if apply && target.is_none() => {
            Err(("--target-root is required with --apply".into(), usage))
        }
        Some("restore") => Ok(Command::Restore {
            snapshot: require_snapshot()?,
            target: target.unwrap_or_else(|| PathBuf::from("/")),
            apply,
            force,
        }),
        _ => Err(("expected a subcommand".into(), GENERAL)),
    }
}

fn print_totals(totals: Totals) {
    println!(
        "{} files, {} directories, {} symlinks, {} bytes",
        totals.files, totals.dirs, totals.symlinks, totals.bytes
    );
}

fn run(command: Command) -> oxidation_backup::Result<()> {
    const PREVIEW: usize = 10;
    match command {
        Command::Help(usage) => println!("{usage}"),
        Command::List => {
            println!("Default sources");
            for source in DEFAULT_SOURCES {
                println!("  {source}");
            }
            println!("Default destination parent  {DEFAULT_DEST_PARENT}");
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
        Command::Verify(snapshot) => {
            let report = verify_snapshot(&snapshot)?;
            print_totals(report.totals);
            if !report.is_valid() {
                return Err(Error::VerificationFailed(report.mismatches));
            }
            println!("Verified {}", snapshot.display());
        }
        Command::Restore {
            snapshot,
            target,
            apply,
            force,
        } => {
            let plan = plan_restore(snapshot, target)?;
            if apply {
                let report = apply_restore(&plan, force)?;
                println!("Restore applied under {}", plan.target_root().display());
                println!(
                    "{} created, {} updated, {} identical entries skipped",
                    report.created, report.overwritten, report.identical
                );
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
    Ok(())
}

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(command) => match run(command) {
            Ok(()) => ExitCode::SUCCESS,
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
}
