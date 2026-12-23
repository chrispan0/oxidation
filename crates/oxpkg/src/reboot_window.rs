//! `oxpkg reboot-window`: evaluate the staged-reboot policy
//! (oxidation-update crate) and, only with `--apply` as root, act on it.
//!
//! Preview is the default. Reboot is the user's choice: the shipped
//! /etc/oxidation/update.conf sets `auto_reboot=false` and the preset
//! disables oxidation-reboot-window.timer, so nothing reboots a host
//! by default. Windowed auto-reboot is opt-in (config true plus
//! enabling the timer). The crate default is also false, so a
//! missing, empty, or invalid config fails closed.

use crate::deployment::{acquire_lock, find_binary, is_root};
use crate::state::{self, RebootLedger, Txn};
use oxidation_update::{
    act, check_still_in_window, evaluate_deferral, BootcProbe, Clock, Config, Decision, Rebooter,
    StagedProbe, SystemClock, SystemctlRebooter, SystemdHealth, DEFAULT_CONFIG_PATH,
};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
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
    config: &'a Config,
    clock: &'a dyn Clock,
}

impl Rebooter for LedgerRebooter<'_> {
    fn reboot(&self) -> Result<(), String> {
        // Last-moment gate, immediately before recording: time spent
        // evaluating, locking, and checking preconditions must not
        // carry the reboot past the window end, and an operator
        // deferral written in the meantime (re-read here) is honoured.
        check_still_in_window(self.config, self.clock, self.config.deferral())
            .map_err(|err| format!("reboot withheld: {err}"))?;
        let now = state::now_unix()?;
        // Unattended path: a corrupt ledger must refuse, never be silently
        // reset by `record` (its reset warning has no operator to read it).
        self.ledger.guard(now)?;
        match self.ledger.record(now) {
            Ok(None) => {}
            Ok(Some(warning)) => return Err(format!("reboot withheld: {warning}")),
            Err(err) => {
                return Err(format!(
                    "reboot withheld, cannot record the request durably: {err}"
                ))
            }
        }
        self.inner.reboot()
    }
}

/// Effective uid of this process (owner of /proc/self), std-only.
fn current_uid() -> Option<u32> {
    std::fs::metadata("/proc/self").ok().map(|meta| meta.uid())
}

/// Why a config load failed: `refused` failures are trust violations on
/// the actuating path and are reported as refusals, the rest as errors.
#[derive(Debug)]
pub(crate) struct LoadError {
    pub(crate) message: String,
    pub(crate) refused: bool,
}

fn load_error(message: String) -> LoadError {
    LoadError {
        message,
        refused: false,
    }
}

/// Open the config once, validate the opened file, then read the bytes
/// from that same handle. Loading by path and stat-ing by path afterwards
/// is a TOCTOU (time-of-check/time-of-use) hole: an attacker who can
/// write the containing directory could delete the file between the two,
/// the stat would report NotFound (treated as "no config, defaults"),
/// and the already-loaded `auto_reboot=true` would act without ever
/// passing the ownership/permission checks. Disabled defaults are used
/// only when the initial open itself reports the file missing.
///
/// The config can switch on unattended reboots, so as an actuating input
/// (`apply`) it must be a regular file, not group/world writable, and a
/// root process requires it to be owned by that same (root) uid.
pub(crate) fn load_config(path: &Path, apply: bool, root: bool) -> Result<Config, LoadError> {
    load_config_source(path, apply, root).map(|(config, _present)| config)
}

/// Like [`load_config`], also reporting whether the file was present.
/// A missing file yields the crate defaults (everything disabled):
/// fail closed, never the shipped image's enabled values.
pub(crate) fn load_config_source(
    path: &Path,
    apply: bool,
    root: bool,
) -> Result<(Config, bool), LoadError> {
    // O_NONBLOCK so a FIFO/device path cannot wedge the open before the
    // regular-file check; it has no effect on regular files.
    const O_NONBLOCK: i32 = 0o4000;
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((Config::default(), false));
        }
        Err(err) => {
            return Err(load_error(format!("cannot read {}: {err}", path.display())));
        }
    };
    let meta = file
        .metadata()
        .map_err(|err| load_error(format!("cannot stat {}: {err}", path.display())))?;
    let trust = |message: String| LoadError {
        message,
        refused: apply,
    };
    if !meta.is_file() {
        return Err(trust(format!("{} is not a regular file", path.display())));
    }
    if apply && meta.mode() & 0o022 != 0 {
        return Err(trust(format!(
            "{} is group/world writable (mode {:o})",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    if apply && root && Some(meta.uid()) != current_uid() {
        return Err(trust(format!(
            "{} is not owned by the invoking (root) user",
            path.display()
        )));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|err| load_error(format!("cannot read {}: {err}", path.display())))?;
    Config::parse(&text)
        .map(|config| (config, true))
        .map_err(|err| load_error(format!("{}: {err}", path.display())))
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
    let config = match load_config(&options.config, options.apply, ctx.is_root) {
        Ok(config) => config,
        Err(err) if err.refused => return refused(&err.message),
        Err(err) => return (format!("oxpkg reboot-window: {}", err.message), 1),
    };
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
        config: &config,
        clock: ctx.clock,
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

    // ---- fake bootc/systemctl harness (shared with deployment tests) ----
    use crate::deployment::tests::{FakeHost, BOOTED, HEALTH, STAGED, STATUS};
    use oxidation_update::{ClockReading, FakeClock, Weekday};
    use std::os::unix::fs::PermissionsExt;

    const REBOOT: &str = "systemctl reboot";

    fn staged_host() -> FakeHost {
        FakeHost::new(&format!("{STAGED}{BOOTED}"), "")
    }

    fn clock(minute_of_day: u16) -> FakeClock {
        FakeClock(ClockReading {
            weekday: Weekday::Wed,
            minute_of_day,
            unix_secs: 1_700_000_000,
        })
    }

    /// Config opting in, written next to the fake binaries.
    fn opted_in(host: &FakeHost, extra: &str) -> String {
        host.write("update.conf", &format!("auto_reboot=true\n{extra}"));
        host.dir.join("update.conf").display().to_string()
    }

    fn go(host: &FakeHost, args: &[&str], root: bool, minute: u16) -> (String, u8) {
        let state_dir = host.state_dir();
        let clock = clock(minute);
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        run_with(
            &args,
            &Ctx {
                bootc: Some(host.dir.join("bootc")),
                systemctl: Some(host.dir.join("systemctl")),
                is_root: root,
                lock_path: &host.dir.join("lock"),
                state_dir: &state_dir,
                clock: &clock,
            },
        )
    }

    const IN_WINDOW: u16 = 3 * 60;

    fn no_reboot(host: &FakeHost) {
        let log = std::fs::read_to_string(host.dir.join("log")).unwrap_or_default();
        assert!(!log.contains(REBOOT), "reboot must not be issued: {log}");
    }

    #[test]
    fn preview_is_the_default_and_never_reboots_even_when_everything_lines_up() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        let (out, code) = go(&host, &["--config", &conf], true, IN_WINDOW);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("would reboot"), "{out}");
        host.commands(&[STATUS, HEALTH]);
        assert!(!host.state_dir().exists(), "preview must not create state");
    }

    #[test]
    fn apply_issues_exactly_one_reboot_after_a_recorded_request() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("reboot requested"), "{out}");
        // Evaluated once, re-evaluated under the lock, then one reboot.
        host.commands(&[STATUS, HEALTH, STATUS, HEALTH, REBOOT]);
        let ledger = std::fs::read_to_string(host.state_dir().join("reboot-ledger")).unwrap();
        assert_eq!(ledger.lines().count(), 1, "{ledger}");
    }

    /// Clock that stays in-window for a scripted number of readings,
    /// then reports the window closed.
    struct ClosingClock {
        readings_left: std::cell::Cell<usize>,
    }

    impl Clock for ClosingClock {
        fn now(&self) -> Result<oxidation_update::ClockReading, String> {
            let left = self.readings_left.get();
            self.readings_left.set(left.saturating_sub(1));
            Ok(oxidation_update::ClockReading {
                weekday: Weekday::Wed,
                minute_of_day: if left > 0 { IN_WINDOW } else { 4 * 60 },
                unix_secs: 1_700_000_000,
            })
        }
    }

    #[test]
    fn window_closing_before_recording_withholds_the_reboot() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        let state_dir = host.state_dir();
        // Two evaluations (before and under the lock), each reading
        // the clock before and after its probes: four in-window
        // readings. The fifth, in LedgerRebooter immediately before
        // recording, finds the window closed.
        let clock = ClosingClock {
            readings_left: std::cell::Cell::new(4),
        };
        let args: Vec<String> = ["--config", &conf, "--apply"]
            .iter()
            .map(ToString::to_string)
            .collect();
        let (out, code) = run_with(
            &args,
            &Ctx {
                bootc: Some(host.dir.join("bootc")),
                systemctl: Some(host.dir.join("systemctl")),
                is_root: true,
                lock_path: &host.dir.join("lock"),
                state_dir: &state_dir,
                clock: &clock,
            },
        );
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("outside reboot window"), "{out}");
        no_reboot(&host);
        assert!(
            !host.state_dir().join("reboot-ledger").exists(),
            "no reboot request may be recorded"
        );
    }

    #[test]
    fn apply_without_root_or_outside_the_window_never_reboots() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        let (out, code) = go(&host, &["--config", &conf, "--apply"], false, IN_WINDOW);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("requires root"), "{out}");
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true, 12 * 60);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("outside reboot window"), "{out}");
        no_reboot(&host);
    }

    #[test]
    fn unhealthy_host_withholds_the_reboot() {
        let host = staged_host();
        host.write("preflight-fails", "");
        let conf = opted_in(&host, "");
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("health gate failed"), "{out}");
        no_reboot(&host);
    }

    #[test]
    fn missing_bootc_or_systemctl_fails_closed() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        let state_dir = host.state_dir();
        let clock = clock(IN_WINDOW);
        let args: Vec<String> = ["--config", &conf, "--apply"]
            .iter()
            .map(ToString::to_string)
            .collect();
        let mut ctx = Ctx {
            bootc: None,
            systemctl: Some(host.dir.join("systemctl")),
            is_root: true,
            lock_path: &host.dir.join("lock"),
            state_dir: &state_dir,
            clock: &clock,
        };
        let (out, code) = run_with(&args, &ctx);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("bootc not found"), "{out}");
        ctx.bootc = Some(host.dir.join("bootc"));
        ctx.systemctl = None;
        let (out, code) = run_with(&args, &ctx);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("health unverifiable"), "{out}");
        assert!(!out.contains("reboot requested"), "{out}");
        no_reboot(&host);
    }

    #[test]
    fn apply_is_refused_while_an_update_holds_the_deployment_lock() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        let held = crate::deployment::acquire_lock(&host.dir.join("lock")).unwrap();
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("deployment lock"), "{out}");
        no_reboot(&host);
        drop(held);
    }

    #[test]
    fn interrupted_or_corrupt_transaction_marker_blocks_unattended_reboot() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        crate::state::ensure_dir(&host.state_dir()).unwrap();
        for body in [
            "action=update\nphase=compensating\nstarted=1\n",
            "garbage\n",
        ] {
            std::fs::write(host.state_dir().join("oxpkg-txn"), body).unwrap();
            let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
            assert_eq!(code, 1, "{out}");
            assert!(out.contains("oxpkg-txn"), "{out}");
        }
        no_reboot(&host);
    }

    #[test]
    fn reboot_loop_guard_caps_unattended_reboots() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        let now = crate::state::now_unix().unwrap();
        crate::state::ensure_dir(&host.state_dir()).unwrap();
        let recent = format!("{}\n{}\n{}\n", now - 600, now - 300, now - 60);
        std::fs::write(host.state_dir().join("reboot-ledger"), recent).unwrap();
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("reboot loop guard"), "{out}");
        no_reboot(&host);
        // A corrupt ledger fails closed too.
        std::fs::write(host.state_dir().join("reboot-ledger"), "x\n").unwrap();
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
        assert_eq!(code, 1, "{out}");
        no_reboot(&host);
    }

    #[test]
    fn corrupt_ledger_is_never_silently_reset_on_the_reboot_path() {
        let host = staged_host();
        crate::state::ensure_dir(&host.state_dir()).unwrap();
        let path = host.state_dir().join("reboot-ledger");
        std::fs::write(&path, "x\n").unwrap();
        let ledger = RebootLedger::new(&host.state_dir());
        let config = Config::parse("auto_reboot=true\n").unwrap();
        let clock = clock(IN_WINDOW);
        let rebooter = LedgerRebooter {
            inner: SystemctlRebooter {
                program: host.dir.join("systemctl"),
            },
            ledger: &ledger,
            config: &config,
            clock: &clock,
        };
        let err = rebooter.reboot().unwrap_err();
        assert!(err.contains("corrupt"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "x\n");
        no_reboot(&host);
    }

    #[test]
    fn unrecordable_request_withholds_the_reboot() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        crate::state::ensure_dir(&host.state_dir()).unwrap();
        std::fs::create_dir(host.state_dir().join("reboot-ledger")).unwrap();
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
        assert_eq!(code, 1, "{out}");
        no_reboot(&host);
    }

    #[test]
    fn garbage_or_empty_deferral_file_defers_instead_of_rebooting() {
        let host = staged_host();
        let defer = host.dir.join("defer");
        let conf = opted_in(&host, &format!("defer_until_file={}\n", defer.display()));
        for body in ["tomorrow\n", ""] {
            host.write("defer", body);
            let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
            assert_eq!(code, 0, "{out}");
            assert!(out.contains("failing closed"), "{out}");
        }
        no_reboot(&host);
        // A missing file is genuinely "no deferral".
        std::fs::remove_file(&defer).unwrap();
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("reboot requested"), "{out}");
    }

    #[test]
    fn writable_config_is_refused_for_apply_but_not_preview() {
        let host = staged_host();
        let conf = opted_in(&host, "");
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o666)).unwrap();
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true, IN_WINDOW);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("writable"), "{out}");
        no_reboot(&host);
        let (_, code) = go(&host, &["--config", &conf], true, IN_WINDOW);
        assert_eq!(code, 0);
    }

    #[test]
    fn config_is_validated_through_the_opened_handle() {
        // Missing at open time: disabled defaults, the only NotFound case.
        let missing = Path::new("/nonexistent/oxidation/update.conf");
        assert!(!load_config(missing, true, true).unwrap().auto_reboot);
        // A directory (or any non-regular file) is never a config, even
        // though opening it succeeds.
        let dir = std::env::temp_dir();
        let err = load_config(&dir, true, true).unwrap_err();
        assert!(err.refused, "apply trust failure is a refusal");
        assert!(
            err.message.contains("not a regular file"),
            "{}",
            err.message
        );
        // Writable config: refused for apply, readable for preview, both
        // decided from the opened handle's metadata.
        let path = temp_config("auto_reboot=true\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let err = load_config(&path, true, false).unwrap_err();
        assert!(
            err.refused && err.message.contains("writable"),
            "{}",
            err.message
        );
        assert!(load_config(&path, false, false).unwrap().auto_reboot);
        let _ = std::fs::remove_file(&path);
        // Symlink to a writable target: the handle follows to the target,
        // so its permissions are what get checked.
        let target = temp_config("auto_reboot=true\n");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o666)).unwrap();
        let link = target.with_extension("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(load_config(&link, true, false).is_err());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }
}
