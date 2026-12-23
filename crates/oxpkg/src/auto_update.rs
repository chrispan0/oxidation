//! `oxpkg auto-update`: stage the next deployment automatically.
//!
//! Intended caller for `--apply` is `oxidation-update-stage.timer`
//! (enabled by the shipped preset). The shipped
//! `/etc/oxidation/update.conf` sets `auto_update=true`, so staging is
//! on by default; the crate default is false, so a missing, empty, or
//! invalid config fails closed and stages nothing. Opt out with
//! `auto_update=false` in that file or by disabling the timer.
//!
//! Safety gates, in order, before anything is staged:
//!   * config present and `auto_update=true` (same root-owned,
//!     non-writable trust checks as `reboot-window --apply`);
//!   * `--apply` as root (preview is the default);
//!   * the booted image follows a registry reference. A local origin
//!     (install-media path, `localhost/`, `oci:`, containers-storage,
//!     loopback registry, or an unqualified name) is a clean no-op:
//!     `bootc upgrade` has nothing remote to follow on a local-ISO
//!     install until the operator `bootc switch`es to a registry ref;
//!   * no deployment is already staged (never supersede one silently).
//!
//! Staging itself delegates to the `oxpkg update --apply` path:
//! pre/post health checks (no failed units), transaction marker,
//! quarantine of a failed digest, and a verified compensating
//! `bootc rollback` if the post-stage check fails. That is partial
//! protection only: there is no post-boot watchdog, so a deployment
//! that stages cleanly but fails to boot or breaks after boot is not
//! rolled back automatically (see docs/update.md).

use crate::deployment::{self, find_binary, is_root, Action, Limits, Options as DeployOptions};
use crate::reboot_window::load_config_source;
use crate::state;
use oxidation_update::DEFAULT_CONFIG_PATH;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: oxpkg auto-update [--config PATH] [--dry-run|--apply]\n\
     Stages the next bootc deployment if auto_update=true in the\n\
     config (shipped enabled; missing/invalid config fails closed).\n\
     Preview by default; --apply requires root. A local image origin\n\
     (e.g. a local-ISO install) or an already-staged deployment is a\n\
     no-op. Opt out: auto_update=false, or disable\n\
     oxidation-update-stage.timer.";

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

/// Does this booted-image reference follow a remote registry, so
/// `bootc upgrade` has something to fetch? Anything unrecognised is
/// treated as local (fail closed: stage nothing, report why).
///
/// Remote means a registry-qualified reference: the first path
/// component is a host containing a dot (`ghcr.io/...`,
/// `docker.io/...`) or a `host:port` pair. Local means an install
/// path, `localhost/`, a loopback host, a transport prefix
/// (`oci:`, `oci-archive:`, `containers-storage:`, `docker-archive:`,
/// `ostree-unverified-image:`), or an unqualified name
/// (`oxidation:latest`, `example/os:latest`) whose registry bootc
/// would have to guess.
pub(crate) fn follows_registry(image: &str) -> bool {
    let image = image.trim();
    if image.is_empty()
        || image.starts_with('/')
        || image.starts_with("./")
        || image.starts_with("../")
    {
        return false;
    }
    let lower = image.to_ascii_lowercase();
    for prefix in [
        "oci:",
        "oci-archive:",
        "containers-storage:",
        "docker-archive:",
        "ostree-unverified-image:",
        "localhost/",
        "localhost:",
    ] {
        if lower.starts_with(prefix) {
            return false;
        }
    }
    let Some((host, _rest)) = image.split_once('/') else {
        return false; // unqualified name: no registry to follow
    };
    let host = host.to_ascii_lowercase();
    if host == "localhost"
        || host.starts_with("localhost:")
        || host.starts_with("127.")
        || host.starts_with("[::1]")
    {
        return false;
    }
    // host:port (port must be numeric, so a tag colon cannot qualify)
    if let Some((name, port)) = host.rsplit_once(':') {
        if !name.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    host.contains('.')
}

pub(crate) struct Ctx<'a> {
    pub bootc: Option<PathBuf>,
    pub systemctl: Option<PathBuf>,
    pub is_root: bool,
    pub lock_path: &'a Path,
    pub state_dir: &'a Path,
    pub limits: Limits,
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
            limits: Limits::DEFAULT,
        },
    )
}

pub(crate) fn run_with(args: &[String], ctx: &Ctx) -> (String, u8) {
    let options = match parse(args) {
        Ok(options) => options,
        Err(err) => return (format!("oxpkg auto-update: {err}\n{USAGE}"), 2),
    };
    let (config, present) = match load_config_source(&options.config, options.apply, ctx.is_root) {
        Ok(loaded) => loaded,
        Err(err) if err.refused => {
            return (format!("oxpkg auto-update: refused: {}", err.message), 1)
        }
        Err(err) => return (format!("oxpkg auto-update: {}", err.message), 1),
    };
    if !config.auto_update {
        // Fail closed, but not a timer failure: disabled is a valid,
        // operator-chosen state (opt-out, or config deleted).
        let why = if present {
            "auto_update is false in the config (opted out)"
        } else {
            "config is missing, so auto_update defaults to false (fail closed)"
        };
        return (
            format!(
                "oxpkg auto-update: disabled: {why}; nothing staged. \
                 Set auto_update=true in {} to enable.",
                options.config.display()
            ),
            0,
        );
    }
    if options.apply && !ctx.is_root {
        return (
            "oxpkg auto-update: refused: --apply requires root (effective UID 0)".into(),
            1,
        );
    }
    let Some(bootc) = ctx.bootc.as_deref() else {
        // Enabled but unverifiable: fail closed and say so. Preview
        // reports the same state without an error exit.
        let message = "oxpkg auto-update: bootc not found; nothing staged".to_string();
        return (message, u8::from(options.apply));
    };
    let deployments = match deployment::read_status(bootc, ctx.limits) {
        Ok(deployments) => deployments,
        Err(err) => {
            return (
                format!("oxpkg auto-update: cannot read bootc status ({err}); nothing staged"),
                u8::from(options.apply),
            )
        }
    };
    let Some(booted) = deployments.booted.as_deref() else {
        return (
            "oxpkg auto-update: bootc status did not report a booted image; nothing staged".into(),
            u8::from(options.apply),
        );
    };
    if !follows_registry(booted) {
        return (
            format!(
                "oxpkg auto-update: booted image {booted} has a local origin \
                 (e.g. a local-ISO install); bootc upgrade has no registry \
                 reference to follow, so nothing was staged. Point the host \
                 at a registry image with `sudo bootc switch <registry-ref>` \
                 to enable automatic staging."
            ),
            0,
        );
    }
    if let Some(staged) = deployments.staged.as_deref() {
        return (
            format!(
                "oxpkg auto-update: a deployment is already staged ({staged}); \
                 not superseding it. It applies on the next reboot \
                 (auto-reboot window permitting)."
            ),
            0,
        );
    }
    if !options.apply {
        return (
            format!(
                "oxpkg auto-update: would stage an update for {booted} \
                 (bootc upgrade via the health-checked oxpkg update path). \
                 Preview only; re-run with --apply as root to stage."
            ),
            0,
        );
    }
    // Delegate: pre/post health checks, marker, quarantine, and
    // compensating rollback all live in the update path. No reboot
    // here: the reboot-window timer owns that decision.
    deployment::execute(
        Action::Update,
        DeployOptions {
            apply: true,
            reboot: false,
            force: false,
        },
        &deployment::Ctx {
            bootc: Some(bootc),
            systemctl: ctx.systemctl.as_deref(),
            is_root: ctx.is_root,
            lock_path: ctx.lock_path,
            state_dir: ctx.state_dir,
            limits: ctx.limits,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deployment::tests::FakeHost;

    #[test]
    fn registry_refs_follow_and_local_origins_do_not() {
        for remote in [
            "ghcr.io/chrispan0/oxidation:latest",
            "docker.io/cpan0/oxidation:v1.0",
            "registry.example.com:5000/oxidation:latest",
            "myregistry:5000/oxidation:latest",
            "ghcr.io/chrispan0/oxidation@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(follows_registry(remote), "{remote} should follow");
        }
        for local in [
            "/run/install/repo/container",
            "localhost/oxidation:dev",
            "localhost:5000/oxidation:dev",
            "127.0.0.1:5000/oxidation:next",
            "[::1]:5000/oxidation:next",
            "oci:/run/install/repo/container",
            "oci-archive:/var/tmp/oxidation.tar",
            "containers-storage:localhost/oxidation:dev",
            "docker-archive:/var/tmp/oxidation.tar",
            "ostree-unverified-image:oci:/run/install/repo/container",
            "oxidation:latest",
            "example/os:latest",
            "",
        ] {
            assert!(!follows_registry(local), "{local} must not follow");
        }
    }

    const REMOTE_BOOTED: &str = "● Booted image: ghcr.io/chrispan0/oxidation:latest\n";
    const REMOTE_STAGED: &str = "  Staged image: ghcr.io/chrispan0/oxidation:latest\n";

    fn go(host: &FakeHost, args: &[&str], root: bool) -> (String, u8) {
        let state_dir = host.state_dir();
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        run_with(
            &args,
            &Ctx {
                bootc: Some(host.dir.join("bootc")),
                systemctl: Some(host.dir.join("systemctl")),
                is_root: root,
                lock_path: &host.dir.join("lock"),
                state_dir: &state_dir,
                limits: host.limits,
            },
        )
    }

    fn config(host: &FakeHost, text: &str) -> String {
        host.write("update.conf", text);
        host.dir.join("update.conf").display().to_string()
    }

    #[test]
    fn missing_config_fails_closed_and_stages_nothing() {
        let host = FakeHost::new(REMOTE_BOOTED, REMOTE_STAGED);
        let missing = host.dir.join("nope.conf").display().to_string();
        let (out, code) = go(&host, &["--config", &missing, "--apply"], true);
        assert_eq!(code, 0, "{out}");
        assert!(
            out.contains("disabled") && out.contains("fail closed"),
            "{out}"
        );
        host.commands(&[]); // bootc never even probed
    }

    #[test]
    fn opt_out_and_empty_config_stage_nothing() {
        for text in [
            "auto_update=false\nauto_reboot=false\n",
            "",
            "# only a comment\n",
        ] {
            let host = FakeHost::new(REMOTE_BOOTED, REMOTE_STAGED);
            let conf = config(&host, text);
            let (out, code) = go(&host, &["--config", &conf, "--apply"], true);
            assert_eq!(code, 0, "{out}");
            assert!(out.contains("disabled"), "{out}");
            host.commands(&[]);
        }
    }

    #[test]
    fn invalid_config_is_an_error_and_stages_nothing() {
        let host = FakeHost::new(REMOTE_BOOTED, REMOTE_STAGED);
        let conf = config(&host, "auto_updat=true\n");
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("unknown key"), "{out}");
        host.commands(&[]);
    }

    #[test]
    fn local_iso_origin_is_a_clean_no_op() {
        let host = FakeHost::new(
            "● Booted image: /run/install/repo/container\n",
            REMOTE_STAGED,
        );
        let conf = config(&host, "auto_update=true\nauto_reboot=true\n");
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("local origin"), "{out}");
        host.commands(&["bootc status --format=humanreadable"]);
    }

    #[test]
    fn already_staged_is_not_superseded() {
        let host = FakeHost::new(&format!("{REMOTE_STAGED}{REMOTE_BOOTED}"), REMOTE_STAGED);
        let conf = config(&host, "auto_update=true\n");
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("already staged"), "{out}");
        host.commands(&["bootc status --format=humanreadable"]);
    }

    #[test]
    fn preview_never_stages_and_apply_requires_root() {
        let host = FakeHost::new(REMOTE_BOOTED, REMOTE_STAGED);
        let conf = config(&host, "auto_update=true\n");
        let (out, code) = go(&host, &["--config", &conf], false);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("would stage"), "{out}");
        let (out, code) = go(&host, &["--config", &conf, "--apply"], false);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("requires root"), "{out}");
        host.commands(&["bootc status --format=humanreadable"]);
    }

    #[test]
    fn apply_stages_via_health_checked_update_path_without_reboot() {
        let host = FakeHost::new(REMOTE_BOOTED, &format!("{REMOTE_STAGED}{REMOTE_BOOTED}"));
        let conf = config(&host, "auto_update=true\nauto_reboot=true\n");
        let (out, code) = go(&host, &["--config", &conf, "--apply"], true);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("Post-stage health check passed"), "{out}");
        assert!(out.contains("Reboot required"), "{out}");
        // Gate probe, then the update path: status, health, upgrade,
        // status, health. No systemctl reboot: the window timer owns it.
        host.commands(&[
            "bootc status --format=humanreadable",
            "bootc status --format=humanreadable",
            "systemctl --failed --no-legend",
            "bootc upgrade",
            "bootc status --format=humanreadable",
            "systemctl --failed --no-legend",
        ]);
    }

    #[test]
    fn argument_parsing() {
        assert!(parse(&["--bogus".into()])
            .err()
            .unwrap()
            .contains("unknown"));
        assert!(parse(&["--apply".into(), "--dry-run".into()]).is_err());
        assert!(parse(&["--config".into()]).is_err());
        assert!(parse(&["--config=".into()]).is_err());
    }
}
