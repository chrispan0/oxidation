//! `oxpkg reboot-window`: evaluate the staged-reboot policy
//! (oxidation-update crate) and, only with `--apply` as root, act on it.
//!
//! Preview is the default and `auto_reboot` defaults to false in
//! /etc/oxidation/update.conf, so this command cannot reboot a host
//! that has not opted in twice over. Intended caller for `--apply` is
//! oxidation-reboot-window.timer (shipped disabled) or an operator.

use crate::deployment::{find_binary, is_root};
use oxidation_update::{
    act, evaluate, BootcProbe, Config, Decision, SystemClock, SystemctlRebooter, SystemdHealth,
    DEFAULT_CONFIG_PATH,
};
use std::path::PathBuf;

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

pub fn run(args: &[String]) -> (String, u8) {
    let options = match parse(args) {
        Ok(options) => options,
        Err(err) => return (format!("oxpkg reboot-window: {err}\n{USAGE}"), 2),
    };
    let config = match Config::load(&options.config) {
        Ok(config) => config,
        Err(err) => return (format!("oxpkg reboot-window: {err}"), 1),
    };
    // Same binary-resolution rule as update/rollback: env overrides
    // are an unprivileged test hook; root resolves from PATH.
    let bootc = find_binary("bootc", "OXPKG_BOOTC_BIN").unwrap_or_else(|| PathBuf::from("bootc"));
    let systemctl = find_binary("systemctl", "OXPKG_SYSTEMCTL_BIN");
    let decision = evaluate(
        &config,
        &SystemClock,
        &BootcProbe { program: bootc },
        &SystemdHealth {
            program: systemctl.clone(),
        },
        config.defer_until(),
    );
    if options.apply && matches!(decision, Decision::Reboot { .. }) && !is_root() {
        return (
            "oxpkg reboot-window: refused: --apply reboot requires root (effective UID 0)".into(),
            1,
        );
    }
    let rebooter = SystemctlRebooter {
        program: systemctl.unwrap_or_else(|| PathBuf::from("systemctl")),
    };
    match act(&decision, options.apply, &rebooter) {
        Ok(report) => (report, 0),
        Err(err) => (format!("oxpkg reboot-window: {err}"), 1),
    }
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
