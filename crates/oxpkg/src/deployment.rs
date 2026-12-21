use std::fs::{self, OpenOptions};
use std::path::{self, Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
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
struct Options {
    apply: bool,
    reboot: bool,
    force: bool,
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

#[derive(Default)]
struct Deployments {
    booted: Option<String>,
    staged: Option<String>,
    staged_digest: Option<String>,
    rollback: Option<String>,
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
                "rollback image" | "rollback image (queued)" | "current rollback image" => {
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
            self.rollback.as_deref().unwrap_or("none"),
            if self.staged.is_some() { "yes" } else { "no" },
        )
    }
}

pub(super) fn find_binary(name: &str, override_var: &str) -> Option<PathBuf> {
    // Env overrides are a test hook for unprivileged preview/status only.
    // A root process must never exec an env-selected binary (sudo env_keep,
    // a privileged wrapper, or a service unit could otherwise inject one);
    // root always resolves bootc/systemctl from PATH.
    let path = match std::env::var_os(override_var) {
        Some(value) if !is_root() => PathBuf::from(value),
        _ => PathBuf::from(super::which(name)?),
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

fn run_command(program: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|err| format!("cannot run {}: {err}", command_text(program, args)))?;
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

fn read_status(bootc: &Path) -> Result<Deployments, String> {
    // Capturing stdout makes bootc default to YAML unless the format is explicit.
    run_command(bootc, &["status", "--format=humanreadable"]).map(|text| Deployments::parse(&text))
}

pub(super) fn status(bootc: &Path) -> String {
    match read_status(bootc) {
        Ok(deployments) => deployments.summary(),
        Err(err) => format!("bootc deployment status unavailable: {err}"),
    }
}

fn check_units(systemctl: Option<&Path>, notes: &mut Vec<String>) -> Result<(), String> {
    let Some(systemctl) = systemctl else {
        notes.push("Skipped failed-unit check: systemctl not found.".into());
        return Ok(());
    };
    let failed = run_command(systemctl, &["--failed", "--no-legend"])?;
    if !failed.is_empty() {
        return Err(format!("systemd reports failed units:\n{failed}"));
    }
    Ok(())
}

fn preview(
    action: Action,
    options: Options,
    bootc: Option<&Path>,
    systemctl: Option<&Path>,
) -> String {
    let mut lines = vec![format!(
        "Dry run: would run {}",
        command_text(
            bootc.unwrap_or_else(|| Path::new("bootc")),
            &[action.bootc_verb()]
        )
    )];
    if let Some(bootc) = bootc {
        match read_status(bootc) {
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
    if options.reboot {
        lines.push(format!(
            "Would reboot with {} after a successful apply and health check.",
            command_text(
                systemctl.unwrap_or_else(|| Path::new("systemctl")),
                &["reboot"]
            )
        ));
    }
    lines.join("\n")
}

fn apply(
    action: Action,
    options: Options,
    bootc: &Path,
    systemctl: Option<&Path>,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let preflight_error = |err| format!("Preflight health check failed: {err}");
    let before = read_status(bootc).map_err(preflight_error)?;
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
    check_units(systemctl, notes).map_err(preflight_error)?;

    let output = run_command(bootc, &[action.bootc_verb()])?;
    if !output.is_empty() {
        notes.push(output);
    }

    let after = read_status(bootc);
    let health = match &after {
        Ok(deployments) => deployments
            .require_booted()
            .and_then(|()| check_units(systemctl, notes)),
        Err(err) => Err(err.clone()),
    };
    if let Err(err) = health {
        notes.push(format!(
            "POST-STAGE HEALTH CHECK FAILED: {err}\nReboot was withheld."
        ));
        if action == Action::Update {
            if after.is_ok_and(|deployments| deployments.newly_staged_since(&before)) {
                return match run_command(bootc, &["rollback"]) {
                    Ok(output) => Err(format!("Compensating bootc rollback succeeded. {output}")
                        .trim_end()
                        .into()),
                    Err(err) => Err(format!("Compensating bootc rollback failed: {err}")),
                };
            }
            return Err(
                "Compensating rollback skipped: no newly staged update could be confirmed.".into(),
            );
        }
        return Err("Inspect the deployment with oxpkg status.".into());
    }

    let after = after?;
    notes.push("Post-stage health check passed.".into());
    if options.reboot {
        let systemctl = systemctl.ok_or(
            "Cannot reboot: systemctl not found. Reboot manually to use any pending deployment.",
        )?;
        run_command(systemctl, &["reboot"]).map_err(|err| format!("Could not reboot: {err}"))?;
        notes.push("Reboot requested.".into());
    } else if after.staged.is_some() || action == Action::Rollback {
        notes.push("Reboot required to boot into the queued deployment.".into());
    }
    Ok(())
}

pub(crate) fn is_root() -> bool {
    fs::read_to_string("/proc/self/status").is_ok_and(|text| {
        text.lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|uids| uids.split_whitespace().nth(1))
            == Some("0")
    })
}

fn execute(
    action: Action,
    options: Options,
    bootc: Option<&Path>,
    systemctl: Option<&Path>,
    is_root: bool,
    lock_path: &Path,
) -> (String, u8) {
    if !options.apply {
        return (preview(action, options, bootc, systemctl), 0);
    }
    let refused = |reason| (format!("oxpkg {}: refused: {reason}", action.name()), 1);
    if !is_root {
        return refused("--apply requires root (effective UID 0)");
    }
    let Some(bootc) = bootc else {
        return refused("bootc not found");
    };
    // Keep other oxpkg apply invocations out through verification and compensation.
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path);
    let lock = match lock {
        Ok(lock) => lock,
        Err(err) => return (format!("Cannot open oxpkg deployment lock: {err}"), 1),
    };
    if let Err(err) = lock.try_lock() {
        return (format!("Cannot acquire oxpkg deployment lock: {err}"), 1);
    }
    let mut notes = Vec::new();
    let result = apply(action, options, bootc, systemctl, &mut notes);
    // Release explicitly even if a concurrent fork briefly inherited the descriptor.
    let _ = lock.unlock();
    match result {
        Ok(()) => (notes.join("\n"), 0),
        Err(err) => {
            notes.push(format!("oxpkg {}: {err}", action.name()));
            (notes.join("\n"), 1)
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
        bootc.as_deref(),
        systemctl.as_deref(),
        is_root(),
        Path::new("/run/oxpkg-bootc.lock"),
    )
}

#[cfg(test)]
pub(crate) mod tests;
