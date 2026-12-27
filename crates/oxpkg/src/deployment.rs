use crate::state::{self, RebootLedger, Txn};
use oxidation_update::run_bounded;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{self, Path, PathBuf};
use std::time::Duration;

/// Exit code for "the compensating rollback failed or could not be
/// verified": the host may be left on a bad staged deployment and a human
/// must look. Distinct from 1 (refused / failed cleanly) so supervisors
/// can page on it.
pub(super) const EXIT_ESCALATE: u8 = 3;

/// Wall-clock caps for subprocesses. `query` covers status/systemctl/
/// reboot; `mutate` covers `bootc upgrade`/`rollback` (image pulls).
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub query: Duration,
    pub mutate: Duration,
}

impl Limits {
    pub(crate) const DEFAULT: Self = Self {
        query: Duration::from_secs(60),
        mutate: Duration::from_secs(2 * 60 * 60),
    };
}

/// Everything `execute` touches outside the process, so tests can point
/// it at a fake bootc/systemctl and a scratch state dir.
pub(crate) struct Ctx<'a> {
    pub bootc: Option<&'a Path>,
    pub systemctl: Option<&'a Path>,
    pub is_root: bool,
    pub lock_path: &'a Path,
    pub state_dir: &'a Path,
    pub limits: Limits,
}

struct Failure {
    message: String,
    code: u8,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self { message, code: 1 }
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

fn escalate(message: String) -> Failure {
    Failure {
        message,
        code: EXIT_ESCALATE,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Update,
    Rollback,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Update => "update",
            Self::Rollback => "rollback",
        }
    }

    fn bootc_verb(self) -> &'static str {
        match self {
            Self::Update => "upgrade",
            Self::Rollback => "rollback",
        }
    }
}

#[derive(Default)]
pub(crate) struct Options {
    pub(crate) apply: bool,
    pub(crate) reboot: bool,
    pub(crate) force: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut options = Self::default();
        let mut dry_run = false;
        for arg in args {
            match arg.as_str() {
                "--apply" => options.apply = true,
                "--dry-run" => dry_run = true,
                "--reboot" => options.reboot = true,
                "--force" => options.force = true,
                _ => return Err(format!("unknown argument {arg:?}")),
            }
        }
        if dry_run && options.apply {
            return Err("--dry-run conflicts with --apply".into());
        }
        Ok(options)
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct Deployments {
    pub(crate) booted: Option<String>,
    pub(crate) staged: Option<String>,
    staged_digest: Option<String>,
    rollback: Option<String>,
    /// The rollback deployment is queued as the next boot target, not
    /// merely available. Part of the state identity: queueing the
    /// existing rollback image changes what boots next even though the
    /// image name is unchanged.
    rollback_queued: bool,
}

impl Deployments {
    fn parse(text: &str) -> Self {
        let mut deployments = Self::default();
        let mut in_staged = false;
        for line in text.lines() {
            let line = line.trim().trim_start_matches(['●', '•', '*', ' ', '\t']);
            let Some((label, value)) = line.split_once(':') else {
                if !line.is_empty() {
                    in_staged = false;
                }
                continue;
            };
            let value = value.trim();
            let image = (!value.is_empty()
                && !value.eq_ignore_ascii_case("none")
                && !value.eq_ignore_ascii_case("n/a"))
            .then(|| value.to_owned());
            match label.trim().to_ascii_lowercase().as_str() {
                "booted image" | "current booted image" => deployments.booted = image,
                "staged image" => {
                    deployments.staged = image;
                    deployments.staged_digest = None;
                    in_staged = deployments.staged.is_some();
                    continue;
                }
                "rollback image" | "current rollback image" => {
                    deployments.rollback = image;
                    deployments.rollback_queued = false;
                }
                "rollback image (queued)" => {
                    deployments.rollback_queued = image.is_some();
                    deployments.rollback = image;
                }
                "digest" if in_staged => {
                    deployments.staged_digest = value.split_whitespace().next().map(str::to_owned);
                    continue;
                }
                _ => continue,
            }
            in_staged = false;
        }
        deployments
    }

    fn require_booted(&self) -> Result<(), String> {
        if self.booted.is_none() {
            return Err("bootc status did not report a booted image".into());
        }
        Ok(())
    }

    fn newly_staged_since(&self, before: &Self) -> bool {
        self.staged.is_some()
            && (self.staged != before.staged
                || matches!(
                    (&self.staged_digest, &before.staged_digest),
                    (Some(after), Some(before)) if after != before
                ))
    }

    fn summary(&self) -> String {
        format!(
            "Booted image: {}\nStaged image: {}\nRollback image: {}\nStaged pending reboot: {}",
            self.booted.as_deref().unwrap_or("none"),
            self.staged.as_deref().unwrap_or("none"),
            match (&self.rollback, self.rollback_queued) {
                (Some(image), true) => format!("{image} (queued)"),
                (Some(image), false) => image.clone(),
                (None, _) => "none".into(),
            },
            if self.staged.is_some() { "yes" } else { "no" },
        )
    }
}

/// Root only trusts binaries owned by root and not group/world writable,
/// supplied through directories that meet the same bar. Checking the
/// target alone is not enough: in a writable directory an attacker can
/// plant a symlink to the real root-owned binary, pass the target
/// check, then swap the directory entry for their own binary before
/// root execs it. Every ancestor of both the candidate path and its
/// canonical target must be a root-owned, non-group/world-writable
/// directory, so no entry on the way can be replaced.
fn trusted_for_root(path: &Path) -> bool {
    fn trusted_meta(meta: &fs::Metadata) -> bool {
        meta.uid() == 0 && meta.mode() & 0o022 == 0
    }
    fn trusted_chain(path: &Path) -> bool {
        path.ancestors()
            .skip(1)
            .all(|dir| fs::metadata(dir).is_ok_and(|meta| meta.is_dir() && trusted_meta(&meta)))
    }
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && trusted_meta(&meta))
        && trusted_chain(path)
        && fs::canonicalize(path).is_ok_and(|real| trusted_chain(&real))
}

/// PATH lookup. For root, relative PATH entries (`.`, empty) are skipped
/// and candidates must pass [`trusted_for_root`] (binary and every
/// supplying directory), so a writable or cwd-relative directory cannot
/// supply the binary root will exec.
fn resolve_in(paths: &OsStr, name: &str, root: bool) -> Option<PathBuf> {
    std::env::split_paths(paths)
        .filter(|dir| !root || dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file() && (!root || trusted_for_root(candidate)))
}

pub(super) fn find_binary(name: &str, override_var: &str) -> Option<PathBuf> {
    // Env overrides are a test hook for unprivileged preview/status only.
    // A root process must never exec an env-selected binary (sudo env_keep,
    // a privileged wrapper, or a service unit could otherwise inject one);
    // root always resolves bootc/systemctl from a trusted PATH.
    // `root_for_exec`, not `is_root`: unreadable status must fail
    // closed here (env override ignored, trusted candidates only)
    // even though it must not grant the `--apply` privilege gate.
    let root = root_for_exec();
    let path = match std::env::var_os(override_var) {
        Some(value) if !root => PathBuf::from(value),
        _ => resolve_in(&std::env::var_os("PATH")?, name, root)?,
    };
    let path = path::absolute(path).ok()?;
    path.is_file().then_some(path)
}

fn command_text(program: &Path, args: &[&str]) -> String {
    let program = program.to_string_lossy();
    let quoted = if program
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/_-.+".contains(&byte))
    {
        program.into_owned()
    } else {
        format!("'{}'", program.replace('\'', "'\\''"))
    };
    format!("{quoted} {}", args.join(" "))
}

/// argv-only, null stdin, bounded by `timeout`; nonzero exit, timeout,
/// spawn failure and over-large output are all errors carrying stderr.
fn run_command(program: &Path, args: &[&str], timeout: Duration) -> Result<String, String> {
    let output = run_bounded(program, args, timeout)?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if output.status.success() {
        return Ok(stdout.trim().into());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(format!(
        "{} failed ({}):\n{}",
        command_text(program, args),
        output.status,
        [stderr.trim(), stdout.trim()]
            .into_iter()
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    ))
}

pub(crate) fn read_status(bootc: &Path, limits: Limits) -> Result<Deployments, String> {
    // Capturing stdout makes bootc default to YAML unless the format is explicit.
    run_command(bootc, &["status", "--format=humanreadable"], limits.query)
        .map(|text| Deployments::parse(&text))
}

pub(super) fn status(bootc: &Path) -> String {
    match read_status(bootc, Limits::DEFAULT) {
        Ok(deployments) => deployments.summary(),
        Err(err) => format!("bootc deployment status unavailable: {err}"),
    }
}

/// Health gate: no failed units. An absent systemctl is *unverifiable*,
/// which is unhealthy: this gate fails closed.
fn check_units(systemctl: Option<&Path>, limits: Limits) -> Result<(), String> {
    let Some(systemctl) = systemctl else {
        return Err("systemctl not found; host health is unverifiable".into());
    };
    let failed = run_command(systemctl, &["--failed", "--no-legend"], limits.query)?;
    if !failed.is_empty() {
        return Err(format!("systemd reports failed units:\n{failed}"));
    }
    Ok(())
}

fn preview(action: Action, options: Options, ctx: &Ctx) -> String {
    let mut lines = vec![format!(
        "Dry run: would run {}",
        command_text(
            ctx.bootc.unwrap_or_else(|| Path::new("bootc")),
            &[action.bootc_verb()]
        )
    )];
    if let Some(bootc) = ctx.bootc {
        match read_status(bootc, ctx.limits) {
            Ok(deployments) => {
                if action == Action::Rollback && deployments.rollback.is_none() {
                    lines.push("No rollback deployment available.".into());
                }
                if deployments.staged.is_some() && !options.force {
                    lines.push("A staged deployment is pending reboot. Reboot first or use --force to supersede it.".into());
                }
            }
            Err(err) => lines.push(format!("bootc deployment status unavailable: {err}")),
        }
    } else {
        lines.push("bootc not found.".into());
    }
    // Read-only: a dry run never creates the state dir or any file.
    match Txn::load(ctx.state_dir) {
        Ok(None) => {}
        Ok(Some(txn)) => lines.push(format!(
            "Note: {}; --apply will refuse without --force.",
            txn.describe()
        )),
        Err(err) => lines.push(format!("Note: {err}; --apply will refuse without --force.")),
    }
    if options.reboot {
        lines.push(format!(
            "Would reboot with {} after a successful apply and health check.",
            command_text(
                ctx.systemctl.unwrap_or_else(|| Path::new("systemctl")),
                &["reboot"]
            )
        ));
    }
    lines.join("\n")
}

/// `bootc upgrade`/`rollback` itself failed (error exit, timeout, bad
/// output). bootc is transactional, but "failed" does not prove nothing
/// was staged, so re-read the state and act only on what is verified.
fn failed_mutation(
    ctx: &Ctx,
    bootc: &Path,
    action: Action,
    before: &Deployments,
    notes: &mut Vec<String>,
    err: String,
) -> Failure {
    let dir = ctx.state_dir;
    match read_status(bootc, ctx.limits) {
        Ok(after) if after.require_booted().is_ok() => {
            if after == *before {
                return match Txn::clear(dir) {
                    Ok(()) => {
                        format!("{err}\nNo deployment change was made; prior state intact.").into()
                    }
                    Err(clear) => format!("{err}\nPrior state intact, but {clear}").into(),
                };
            }
            if action == Action::Update && after.newly_staged_since(before) {
                notes.push(format!(
                    "bootc upgrade reported failure but a new deployment is staged: {err}"
                ));
                return compensate(ctx, bootc, notes, after.staged_digest.clone());
            }
            format!(
                "{err}\nDeployment state changed unexpectedly; transaction marker retained at {}. \
                 Inspect with oxpkg status.",
                Txn::path(dir).display()
            )
            .into()
        }
        _ => format!(
            "{err}\nDeployment state could not be verified afterwards; transaction marker \
             retained at {}. Inspect with oxpkg status.",
            Txn::path(dir).display()
        )
        .into(),
    }
}

/// Revert a newly staged update. The staged digest is quarantined first
/// (durably) so it is not re-applied next run; the rollback is then
/// *verified* by re-reading status. A failed or unverifiable rollback is
/// escalated (exit 3, CRITICAL) and the marker is kept, never swallowed.
fn compensate(
    ctx: &Ctx,
    bootc: &Path,
    notes: &mut Vec<String>,
    staged_digest: Option<String>,
) -> Failure {
    let dir = ctx.state_dir;
    let manual = format!(
        "Manual intervention required: run `oxpkg status`, then `bootc rollback`. \
         Transaction marker retained at {}.",
        Txn::path(dir).display()
    );
    let marker = Txn {
        action: Action::Update.name().into(),
        phase: "compensating".into(),
        started: state::now_unix().unwrap_or(0),
    };
    if let Err(err) = marker.store(dir) {
        notes.push(format!("Could not update transaction marker: {err}"));
    }
    // The marker may only be cleared once the failure is durably
    // recorded; otherwise the next update could stage the same digest
    // again with no record that it already failed.
    let quarantine_saved = match &staged_digest {
        Some(digest) => match state::quarantine_digest(dir, digest) {
            Ok(()) => true,
            Err(err) => {
                notes.push(format!("Could not quarantine failed deployment: {err}"));
                false
            }
        },
        None => {
            notes.push(
                "No verifiable digest for the staged deployment; it is not quarantined.".into(),
            );
            false
        }
    };
    let output = match run_command(bootc, &["rollback"], ctx.limits.mutate) {
        Ok(output) => output,
        Err(err) => {
            return escalate(format!(
                "CRITICAL: Compensating bootc rollback failed: {err}\n\
                 The unhealthy staged deployment was NOT reverted. {manual}"
            ))
        }
    };
    // Verified means: status parses, a booted image exists, and the failed
    // deployment is no longer staged (a rollback that exits 0 but leaves it
    // queued would let the next reboot boot straight into it). A staged
    // image whose digest is missing (or whose failed digest was never
    // known) proves nothing: absence of identity is not verification.
    let verified = read_status(bootc, ctx.limits).and_then(|after| {
        after.require_booted()?;
        match (&after.staged, &after.staged_digest, &staged_digest) {
            (None, _, _) => Ok(()),
            (Some(_), Some(now), Some(bad)) if now == bad => Err(format!(
                "failed deployment {bad} is still staged after rollback"
            )),
            (Some(_), Some(_), Some(_)) => Ok(()),
            (Some(staged), _, _) => Err(format!(
                "staged deployment {staged} has no verifiable digest after rollback; \
                 cannot confirm the failed deployment was removed"
            )),
        }
    });
    match verified {
        Ok(()) if !quarantine_saved => format!(
            "Compensating bootc rollback succeeded. {output}\n\
             The failed deployment could not be quarantined, so the transaction \
             marker is retained at {} as the recovery record; inspect with \
             oxpkg status before the next update.",
            Txn::path(dir).display()
        )
        .trim_end()
        .into(),
        Ok(()) => match Txn::clear(dir) {
            Ok(()) => format!("Compensating bootc rollback succeeded. {output}")
                .trim_end()
                .into(),
            Err(err) => escalate(format!(
                "CRITICAL: Compensating bootc rollback succeeded but the marker could not be \
                 cleared: {err}. {manual}"
            )),
        },
        Err(err) => escalate(format!(
            "CRITICAL: Compensating bootc rollback ran but could not be verified: {err}\n{manual}"
        )),
    }
}

fn apply(
    action: Action,
    options: Options,
    ctx: &Ctx,
    bootc: &Path,
    notes: &mut Vec<String>,
) -> Result<(), Failure> {
    let limits = ctx.limits;
    let dir = ctx.state_dir;
    let preflight_error = |err| format!("Preflight health check failed: {err}");
    let before = read_status(bootc, limits).map_err(preflight_error)?;
    before.require_booted().map_err(preflight_error)?;
    if before.staged.is_some() && !options.force {
        return Err(
            "A staged deployment is pending reboot. Reboot first or use --force to supersede it."
                .into(),
        );
    }
    if action == Action::Rollback && before.rollback.is_none() {
        return Err("No rollback deployment available.".into());
    }
    check_units(ctx.systemctl, limits).map_err(preflight_error)?;

    // A leftover marker means an earlier run died or could not verify its
    // own recovery: do not stack another mutation on unknown state.
    state::ensure_dir(dir)?;
    match Txn::load(dir) {
        Ok(None) => {}
        Ok(Some(txn)) if options.force => {
            notes.push(format!("--force: overriding {}.", txn.describe()));
        }
        Err(err) if options.force => notes.push(format!("--force: ignoring {err}.")),
        Ok(Some(txn)) => {
            return Err(format!(
                "Refusing: {}. Inspect with oxpkg status, then re-run with --force or remove {}.",
                txn.describe(),
                Txn::path(dir).display()
            )
            .into())
        }
        Err(err) => {
            return Err(format!(
                "Refusing: {err}. Inspect with oxpkg status, then re-run with --force or remove it."
            )
            .into())
        }
    }
    let known_bad = if action == Action::Update {
        state::failed_digests(dir)
            .map_err(|err| format!("Refusing: {err}. Remove the file once inspected."))?
    } else {
        Vec::new()
    };

    let started = state::now_unix()?;
    let mark = |phase: &str| {
        Txn {
            action: action.name().into(),
            phase: phase.into(),
            started,
        }
        .store(dir)
    };
    mark("staging")
        .map_err(|err| format!("Cannot record transaction marker; nothing was changed: {err}"))?;

    match run_command(bootc, &[action.bootc_verb()], limits.mutate) {
        Ok(output) if !output.is_empty() => notes.push(output),
        Ok(_) => {}
        Err(err) => return Err(failed_mutation(ctx, bootc, action, &before, notes, err)),
    }
    if let Err(err) = mark("verifying") {
        notes.push(format!("Could not update transaction marker: {err}"));
    }

    let after = read_status(bootc, limits);
    let health = match &after {
        Ok(deployments) => deployments
            .require_booted()
            .and_then(|()| check_units(ctx.systemctl, limits))
            .and_then(|()| match &deployments.staged_digest {
                _ if action == Action::Rollback && deployments.staged.is_some() => {
                    Err("An upgrade is still staged after rollback.".into())
                }
                Some(digest) if known_bad.contains(digest) => Err(format!(
                    "staged deployment {digest} previously failed health checks and was rolled \
                     back; not re-applying it"
                )),
                _ => Ok(()),
            }),
        Err(err) => Err(err.clone()),
    };
    if let Err(err) = health {
        notes.push(format!(
            "POST-STAGE HEALTH CHECK FAILED: {err}\nReboot was withheld."
        ));
        if action == Action::Update {
            return Err(match after {
                Ok(deployments) if deployments.newly_staged_since(&before) => {
                    compensate(ctx, bootc, notes, deployments.staged_digest)
                }
                // Verified (parseable, booted image present): nothing new
                // was staged, so state is as before.
                Ok(deployments) if deployments.require_booted().is_ok() => {
                    if let Err(clear) = Txn::clear(dir) {
                        notes.push(format!("Could not clear transaction marker: {clear}"));
                    }
                    "Compensating rollback skipped: no newly staged update could be confirmed."
                        .into()
                }
                // Unparseable status proves nothing: keep the marker.
                Ok(_) | Err(_) => "Compensating rollback skipped: no newly staged update could be \
                           confirmed. Transaction marker retained."
                    .into(),
            });
        }
        return Err(
            "Inspect the deployment with oxpkg status. Transaction marker retained.".into(),
        );
    }

    let after = after?;
    notes.push("Post-stage health check passed.".into());
    Txn::clear(dir)
        .map_err(|err| format!("Reboot withheld: could not clear transaction marker: {err}"))?;
    let reboot_useful = action == Action::Rollback || after.staged.is_some();
    if options.reboot && !reboot_useful {
        notes.push("No staged deployment to boot into; reboot not requested.".into());
    } else if options.reboot {
        let systemctl = ctx.systemctl.ok_or(
            "Cannot reboot: systemctl not found. Reboot manually to use any pending deployment.",
        )?;
        // The request is durable before it is issued: a reboot that wedges
        // or loops is visible to the unattended loop guard on the next boot.
        let now = state::now_unix().map_err(|err| format!("Reboot withheld: {err}"))?;
        match RebootLedger::new(dir).record(now) {
            Ok(Some(warning)) => notes.push(warning),
            Ok(None) => {}
            Err(err) => {
                return Err(format!(
                    "Reboot withheld: cannot record the reboot request durably: {err}"
                )
                .into())
            }
        }
        run_command(systemctl, &["reboot"], limits.query)
            .map_err(|err| format!("Could not reboot: {err}"))?;
        notes.push("Reboot requested.".into());
    } else if after.staged.is_some() || action == Action::Rollback {
        notes.push("Reboot required to boot into the queued deployment.".into());
    }
    Ok(())
}

/// Effective uid from `/proc/self/status` text (`Uid:` is real,
/// effective, saved, fs); `None` when absent or unparsable.
fn status_euid_is_root(status: &str) -> Option<bool> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1))
        .map(|euid| euid == "0")
}

/// Confirmed-root check for the `--apply` privilege gate:
/// unreadable or unparsable status is *not* root, so apply is
/// refused rather than granted on unknown credentials.
fn is_root_from(status: Option<&str>) -> bool {
    status.and_then(status_euid_is_root).unwrap_or(false)
}

/// Root-for-exec check for helper resolution: unreadable or
/// unparsable status counts as root, so the env-override guard
/// and the [`trusted_for_root`] candidate bar in [`find_binary`]
/// still apply if this process is in fact root (fail closed, as
/// in oxpkg's `euid_is_root` and oxctl's `root_for_exec`). The
/// two directions must not be conflated: unknown credentials
/// refuse privilege but keep exec restrictions.
fn root_for_exec_from(status: Option<&str>) -> bool {
    status.and_then(status_euid_is_root).unwrap_or(true)
}

pub(crate) fn is_root() -> bool {
    is_root_from(fs::read_to_string("/proc/self/status").ok().as_deref())
}

fn root_for_exec() -> bool {
    root_for_exec_from(fs::read_to_string("/proc/self/status").ok().as_deref())
}

/// Exclusive, non-blocking deployment lock (flock). The kernel drops it
/// when the holder dies, so a crashed run can never leave a stale lock.
pub(crate) fn acquire_lock(path: &Path) -> Result<File, String> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|err| format!("Cannot open oxpkg deployment lock: {err}"))?;
    lock.try_lock()
        .map_err(|err| format!("Cannot acquire oxpkg deployment lock: {err}"))?;
    Ok(lock)
}

pub(crate) fn execute(action: Action, options: Options, ctx: &Ctx) -> (String, u8) {
    if !options.apply {
        return (preview(action, options, ctx), 0);
    }
    let refused = |reason| (format!("oxpkg {}: refused: {reason}", action.name()), 1);
    if !ctx.is_root {
        return refused("--apply requires root (effective UID 0)");
    }
    let Some(bootc) = ctx.bootc else {
        return refused("bootc not found");
    };
    // Keep other oxpkg apply invocations out through verification and compensation.
    let lock = match acquire_lock(ctx.lock_path) {
        Ok(lock) => lock,
        Err(err) => return (err, 1),
    };
    let mut notes = Vec::new();
    let result = apply(action, options, ctx, bootc, &mut notes);
    // Release explicitly even if a concurrent fork briefly inherited the descriptor.
    let _ = lock.unlock();
    match result {
        Ok(()) => (notes.join("\n"), 0),
        Err(failure) => {
            notes.push(format!("oxpkg {}: {}", action.name(), failure.message));
            (notes.join("\n"), failure.code)
        }
    }
}

pub(super) fn run(action: Action, args: &[String]) -> (String, u8) {
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(err) => {
            let name = action.name();
            return (format!("oxpkg {name}: {err}\nusage: oxpkg {name} [--dry-run|--apply] [--reboot] [--force]"), 2);
        }
    };
    let bootc = find_binary("bootc", "OXPKG_BOOTC_BIN");
    let systemctl = find_binary("systemctl", "OXPKG_SYSTEMCTL_BIN");
    execute(
        action,
        options,
        &Ctx {
            bootc: bootc.as_deref(),
            systemctl: systemctl.as_deref(),
            is_root: is_root(),
            lock_path: Path::new("/run/oxpkg-bootc.lock"),
            state_dir: Path::new(state::DEFAULT_STATE_DIR),
            limits: Limits::DEFAULT,
        },
    )
}

#[cfg(test)]
pub(crate) mod tests;
