//! `oxpkg reboot-window`: evaluate the staged-reboot policy
//! (oxidation-update crate) and, only with `--apply` as root, act on it.
//!
//! Preview is the default and `auto_reboot` defaults to false in
//! /etc/oxidation/update.conf, so this command cannot reboot a host
//! that has not opted in twice over. Intended caller for `--apply` is
//! oxidation-reboot-window.timer (shipped disabled) or an operator.

use crate::deployment::{acquire_lock, find_binary, is_root};
use crate::state::{self, RebootLedger, Txn};
use oxidation_update::{
    act, evaluate_deferral, BootcProbe, Clock, Config, Decision, Rebooter, StagedProbe,
    SystemClock, SystemctlRebooter, SystemdHealth, DEFAULT_CONFIG_PATH,
};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: oxpkg reboot-window [--config PATH] [--dry-run|--apply]\n\
     Evaluates the staged-reboot window policy. Preview by default;\n\
     --apply (root) reboots only if auto_reboot=true, a deployment is\n\
     staged, now is inside the configured window, no operator deferral\n\
     is active, and the health gate passes.";

struct Options {
    config: PathBuf,
    apply: bool,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut options = Options {
        config: PathBuf::from(DEFAULT_CONFIG_PATH),
        apply: false,
    };
    let mut dry_run = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--apply" => options.apply = true,
            "--dry-run" => dry_run = true,
            "--config" => {
                let path = iter.next().ok_or("--config needs a path")?;
                options.config = PathBuf::from(path);
            }
            _ => {
                if let Some(path) = arg.strip_prefix("--config=") {
                    if path.is_empty() {
                        return Err("--config needs a path".into());
                    }
                    options.config = PathBuf::from(path);
                } else {
                    return Err(format!("unknown argument {arg:?}"));
                }
            }
        }
    }
    if dry_run && options.apply {
        return Err("--dry-run conflicts with --apply".into());
    }
    Ok(options)
}

/// Stand-in when bootc cannot be resolved: never fall back to a bare
/// `bootc` that a root process would look up on an unvetted PATH.
struct MissingBootc;

impl StagedProbe for MissingBootc {
    fn staged(&self) -> Result<Option<String>, String> {
        Err("bootc not found".into())
    }
}

/// Records the reboot request durably, then issues it. If the record
/// cannot be written the reboot is not requested.
struct LedgerRebooter<'a> {
    inner: SystemctlRebooter,
    ledger: &'a RebootLedger,
}

impl Rebooter for LedgerRebooter<'_> {
    fn reboot(&self) -> Result<(), String> {
        let now = state::now_unix()?;
        self.ledger
            .record(now)
            .map_err(|err| format!("reboot withheld, cannot record the request durably: {err}"))?;
        self.inner.reboot()
    }
}

/// The config can switch on unattended reboots, so as an actuating input
/// it must not be group/world writable, and as root must be root-owned.
fn check_config_trust(path: &Path, root: bool) -> Result<(), String> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.mode() & 0o022 != 0 => Err(format!(
            "{} is group/world writable (mode {:o})",
            path.display(),
            meta.mode() & 0o7777
        )),
        Ok(meta) if root && meta.uid() != 0 => {
            Err(format!("{} is not owned by root", path.display()))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot stat {}: {err}", path.display())),
    }
}

pub(crate) struct Ctx<'a> {
    pub bootc: Option<PathBuf>,
    pub systemctl: Option<PathBuf>,
    pub is_root: bool,
    pub lock_path: &'a Path,
    pub state_dir: &'a Path,
    pub clock: &'a dyn Clock,
}

fn refused(reason: &str) -> (String, u8) {
    (format!("oxpkg reboot-window: refused: {reason}"), 1)
}

/// State that must be clean before an unattended reboot is issued.
fn preconditions(ctx: &Ctx) -> Result<(), String> {
    state::ensure_dir(ctx.state_dir)?;
    if let Some(txn) = Txn::load(ctx.state_dir)? {
        return Err(format!(
            "{}; verify the deployment state, then remove {}",
            txn.describe(),
            Txn::path(ctx.state_dir).display()
        ));
    }
    RebootLedger::new(ctx.state_dir).guard(state::now_unix()?)
}

pub fn run(args: &[String]) -> (String, u8) {
    // Same binary-resolution rule as update/rollback: env overrides
    // are an unprivileged test hook; root resolves from a trusted PATH.
    run_with(
        args,
        &Ctx {
            bootc: find_binary("bootc", "OXPKG_BOOTC_BIN"),
            systemctl: find_binary("systemctl", "OXPKG_SYSTEMCTL_BIN"),
            is_root: is_root(),
            lock_path: Path::new("/run/oxpkg-bootc.lock"),
            state_dir: Path::new(state::DEFAULT_STATE_DIR),
            clock: &SystemClock,
        },
    )
}

pub(crate) fn run_with(args: &[String], ctx: &Ctx) -> (String, u8) {
    let options = match parse(args) {
        Ok(options) => options,
        Err(err) => return (format!("oxpkg reboot-window: {err}\n{USAGE}"), 2),
    };
    let config = match Config::load(&options.config) {
        Ok(config) => config,
        Err(err) => return (format!("oxpkg reboot-window: {err}"), 1),
    };
    if options.apply {
        if let Err(err) = check_config_trust(&options.config, ctx.is_root) {
            return refused(&err);
        }
    }
    let probe: Box<dyn StagedProbe> = match &ctx.bootc {
        Some(program) => Box::new(BootcProbe {
            program: program.clone(),
        }),
        None => Box::new(MissingBootc),
    };
    let health = SystemdHealth {
        program: ctx.systemctl.clone(),
    };
    // Fail-closed deferral: an unreadable/garbage defer file defers.
    let evaluate = || evaluate_deferral(&config, ctx.clock, &*probe, &health, config.deferral());
    let decision = evaluate();
    let report = |result: Result<String, String>| match result {
        Ok(report) => (report, 0),
        Err(err) => (format!("oxpkg reboot-window: {err}"), 1),
    };
    if !(options.apply && matches!(decision, Decision::Reboot { .. })) {
        let rebooter = SystemctlRebooter {
            program: ctx
                .systemctl
                .clone()
                .unwrap_or_else(|| PathBuf::from("systemctl")),
        };
        return report(act(&decision, false, &rebooter));
    }
    if !ctx.is_root {
        return refused("--apply reboot requires root (effective UID 0)");
    }
    let Some(systemctl) = ctx.systemctl.clone() else {
        return refused("systemctl not found");
    };
    // Same lock as update/rollback: never reboot under a running transaction.
    let _lock = match acquire_lock(ctx.lock_path) {
        Ok(lock) => lock,
        Err(err) => return refused(&err),
    };
    // Re-evaluate under the lock: an update/rollback may have finished
    // (or failed and rolled back) between the first look and now.
    let decision = evaluate();
    if matches!(decision, Decision::Reboot { .. }) {
        if let Err(err) = preconditions(ctx) {
            return refused(&err);
        }
    }
    let ledger = RebootLedger::new(ctx.state_dir);
    let rebooter = LedgerRebooter {
        inner: SystemctlRebooter { program: systemctl },
        ledger: &ledger,
    };
    report(act(&decision, true, &rebooter))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_config(text: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "oxpkg-reboot-window-test-{}-{}.conf",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn default_config_reports_disabled_and_never_reboots() {
        // Missing file = defaults = auto_reboot false, even with --apply.
        let (out, code) = run(&[
            "--config".into(),
            "/nonexistent/oxidation/update.conf".into(),
            "--apply".into(),
        ]);
        assert_eq!(code, 0);
        assert!(out.contains("disabled"), "{out}");
    }

    #[test]
    fn explicit_opt_out_and_bad_config() {
        let path = temp_config("auto_reboot=false\n");
        let (out, code) = run(&[format!("--config={}", path.display())]);
        assert_eq!(code, 0);
        assert!(out.contains("disabled"), "{out}");
        let _ = std::fs::remove_file(&path);

        let path = temp_config("auto_rebot=true\n");
        let (out, code) = run(&["--config".into(), path.display().to_string()]);
        assert_eq!(code, 1, "typo'd config fails closed: {out}");
        assert!(out.contains("unknown key"), "{out}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn argument_parsing() {
        assert_eq!(run(&["--bogus".into()]).1, 2);
        assert_eq!(run(&["--apply".into(), "--dry-run".into()]).1, 2);
        assert_eq!(run(&["--config".into()]).1, 2);
        assert_eq!(run(&["--config=".into()]).1, 2);
    }
}
