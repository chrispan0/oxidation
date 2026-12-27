//! `oxctl getenforce` / `oxctl sestatus`: the read-only half of
//! the SELinux operator tools, in pure Rust with no libselinux.
//!
//! Pure ships no `getenforce`/`sestatus`/`setenforce`/`chcon`/
//! `runcon`/`restorecon` (the uutils multicall excludes the
//! SELinux applets because they link C libselinux), so an
//! operator on an enforcing box had only `oxctl doctor`'s
//! selinux check and `cat /sys/fs/selinux/enforce`. These two
//! verbs close the read-only gap: everything they print is read
//! from selinuxfs (`/sys/fs/selinux/*`), `/proc/{self,1}/attr/
//! current`, and the mode/policy config (`/etc/selinux/config`
//! on a conventional host, `/etc/oxidation/pure.conf` +
//! `/etc/oxidation/selinux/policy.bin` on Pure). The rootfs
//! builders also install `getenforce` and `sestatus` symlinks
//! to `oxctl`; invoked under those names (argv0 dispatch, the
//! same pattern as coreutils/oxsh) the output, flags and exit
//! codes follow the GNU/libselinux tools for the common cases:
//!
//! * `getenforce` prints `Enforcing`/`Permissive`/`Disabled`,
//!   ignores its arguments, and exits 0 (measured against GNU
//!   on an enforcing host, 2026-12-27).
//! * `sestatus` prints the ten-line GNU status block with the
//!   same labels and column layout, `-v` adds process contexts,
//!   `-b` adds policy booleans, an unknown option is a usage
//!   error on stderr with exit 255, and a disabled/absent
//!   SELinux prints only `SELinux status: disabled`, exit 0.
//!
//! Honest divergences, stated rather than faked: `sestatus -v`
//! does not print GNU's file-context list (that list comes from
//! `/etc/sestatus.conf` plus getfilecon; Pure ships neither the
//! config nor a getfilecon route in oxctl), and on Pure the
//! root directory / loaded policy name name Pure's own policy
//! (`/etc/oxidation/selinux`, `oxidation-pure`) instead of
//! `/etc/selinux` / `targeted`, because that is what is loaded.
//! The write side (`setenforce`/`chcon`/`runcon`/`restorecon`)
//! is deliberately not implemented here: `setenforce` is
//! neverallow-barred for every domain except init_t/kernel_t in
//! the Pure policy, and relabelling needs relabelfrom/relabelto
//! grants admin_t does not hold (docs/pure-selinux-gates.md).
//!
//! Policy note: the Pure policy already grants every domain
//! read on selinuxfs files and proc_t, so these verbs work from
//! the admin shell under enforcing with no policy change.

use std::path::Path;

/// Everything the two verbs report, gathered once. `None` means
/// "not readable / not present", never a guessed value.
#[derive(Debug, Default, Clone)]
pub(crate) struct State {
    /// selinuxfs is actually mounted (per /proc/mounts). The
    /// bare directory existing proves nothing: containers on an
    /// SELinux host see an empty /sys/fs/selinux with no mount
    /// and no readable enforce file, and GNU reports Disabled
    /// there (measured 2026-12-27).
    pub selinuxfs: bool,
    /// Trimmed `/sys/fs/selinux/enforce` (`"1"`/`"0"`).
    pub enforce: Option<String>,
    /// `/sys/fs/selinux/policyvers` (max kernel policy version).
    pub policyvers: Option<String>,
    /// `/sys/fs/selinux/mls` (`"1"`/`"0"`).
    pub mls: Option<String>,
    /// `/sys/fs/selinux/deny_unknown` (`"1"`/`"0"`).
    pub deny_unknown: Option<String>,
    /// `/sys/fs/selinux/checkreqprot` (`"0"`/`"1"`).
    pub checkreqprot: Option<String>,
    /// Configured mode: `SELINUX=` from `/etc/selinux/config`,
    /// else `selinux=` from `/etc/oxidation/pure.conf`
    /// (`off` normalised to `disabled`).
    pub config_mode: Option<String>,
    /// `SELINUXTYPE=` from `/etc/selinux/config`.
    pub config_type: Option<String>,
    /// `/etc/oxidation/selinux/policy.bin` is installed (Pure).
    pub pure_policy: bool,
    /// `/proc/self/attr/current`, NUL/whitespace trimmed.
    pub current_context: Option<String>,
    /// `/proc/1/attr/current`, when readable.
    pub init_context: Option<String>,
    /// Policy booleans `(name, on)` from
    /// `/sys/fs/selinux/booleans/*`, sorted by name. Pure's
    /// policy has no booleans (the build rejects them), so this
    /// is empty there and `sestatus -b` says so by listing none.
    pub booleans: Vec<(String, bool)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Enforcing,
    Permissive,
    Disabled,
}

impl State {
    pub(crate) fn collect() -> Self {
        Self::collect_from(Path::new("/"))
    }

    pub(crate) fn collect_from(root: &Path) -> Self {
        let read = |rel: &str| {
            std::fs::read_to_string(root.join(rel))
                .ok()
                .map(|s| {
                    s.trim_matches(|c| c == '\0' || char::is_whitespace(c))
                        .to_string()
                })
                .filter(|s| !s.is_empty())
        };
        let selinux_config = read("etc/selinux/config");
        let pure_config = read("etc/oxidation/pure.conf");
        let config_mode = selinux_config
            .as_deref()
            .and_then(|c| config_value(c, "SELINUX="))
            .or_else(|| {
                pure_config
                    .as_deref()
                    .and_then(|c| config_value(c, "selinux="))
                    .map(|m| {
                        if m == "off" {
                            "disabled".to_string()
                        } else {
                            m
                        }
                    })
            });
        let mut booleans = Vec::new();
        if let Ok(entries) = std::fs::read_dir(root.join("sys/fs/selinux/booleans")) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(value) = read(&format!("sys/fs/selinux/booleans/{name}")) {
                    // selinuxfs boolean files read "current pending".
                    booleans.push((name, value.starts_with('1')));
                }
            }
            booleans.sort();
        }
        let enforce = read("sys/fs/selinux/enforce");
        State {
            selinuxfs: read("proc/mounts")
                .map(|mounts| selinuxfs_mounted(&mounts))
                .unwrap_or_else(|| enforce.is_some()),
            enforce,
            policyvers: read("sys/fs/selinux/policyvers"),
            mls: read("sys/fs/selinux/mls"),
            deny_unknown: read("sys/fs/selinux/deny_unknown"),
            checkreqprot: read("sys/fs/selinux/checkreqprot"),
            config_mode,
            config_type: selinux_config
                .as_deref()
                .and_then(|c| config_value(c, "SELINUXTYPE=")),
            pure_policy: root.join("etc/oxidation/selinux/policy.bin").is_file(),
            current_context: read("proc/self/attr/current"),
            init_context: read("proc/1/attr/current"),
            booleans,
        }
    }

    /// Live mode from the enforce flag. No selinuxfs (or no
    /// readable enforce file on a system without one) is
    /// `Disabled`, matching GNU; selinuxfs present but the flag
    /// unreadable/unrecognised is an error, not a guess.
    pub(crate) fn mode(&self) -> Result<Mode, String> {
        match self.enforce.as_deref() {
            Some("1") => Ok(Mode::Enforcing),
            Some("0") => Ok(Mode::Permissive),
            Some(other) => Err(format!(
                "unrecognised /sys/fs/selinux/enforce value {other:?}"
            )),
            None if self.selinuxfs => {
                Err("selinuxfs is mounted but /sys/fs/selinux/enforce is not readable".into())
            }
            None => Ok(Mode::Disabled),
        }
    }

    /// A policy is loaded when our own context is a real
    /// `user:role:type` context rather than the pre-policy
    /// `kernel` initial context (the same test PID 1 uses).
    fn policy_loaded(&self) -> bool {
        // Gated on a live enforce flag: a container on an
        // SELinux host inherits a real context from the host
        // policy while selinuxfs is unmounted inside, and
        // reporting policy_loaded there would mislead.
        self.enforce.is_some()
            && self
                .current_context
                .as_deref()
                .is_some_and(|c| c.contains(':'))
    }

    fn root_directory(&self) -> &'static str {
        if self.pure_policy {
            "/etc/oxidation/selinux"
        } else {
            "/etc/selinux"
        }
    }

    fn policy_name(&self) -> String {
        if let Some(name) = &self.config_type {
            name.clone()
        } else if self.pure_policy {
            "oxidation-pure".into()
        } else {
            "unknown".into()
        }
    }
}

/// True when /proc/mounts carries a selinuxfs mount.
fn selinuxfs_mounted(mounts: &str) -> bool {
    mounts
        .lines()
        .any(|line| line.split_whitespace().nth(2) == Some("selinuxfs"))
}

/// First uncommented `KEY=value` line's value, trimmed.
fn config_value(config: &str, key: &str) -> Option<String> {
    config.lines().find_map(|line| {
        let line = line.trim();
        if line.starts_with('#') {
            return None;
        }
        line.strip_prefix(key)
            .map(|v| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty())
    })
}

fn flag_word(value: Option<&str>, one: &str, zero: &str) -> String {
    match value {
        Some("1") => one.into(),
        Some("0") => zero.into(),
        _ => "unknown".into(),
    }
}

/// GNU label layout: label padded to column 32, then the value.
fn line(label: &str, value: &str) -> String {
    format!("{label:<32}{value}")
}

/// `getenforce` output (no trailing newline; the caller prints).
pub(crate) fn getenforce(state: &State) -> Result<String, String> {
    Ok(match state.mode()? {
        Mode::Enforcing => "Enforcing",
        Mode::Permissive => "Permissive",
        Mode::Disabled => "Disabled",
    }
    .into())
}

/// `sestatus` output. `verbose` adds process contexts, `booleans`
/// adds the policy boolean list (GNU `-v` / `-b`).
pub(crate) fn sestatus(state: &State, verbose: bool, booleans: bool) -> Result<String, String> {
    let mode = state.mode()?;
    if mode == Mode::Disabled {
        return Ok(line("SELinux status:", "disabled"));
    }
    let mut out = [
        line("SELinux status:", "enabled"),
        line("SELinuxfs mount:", "/sys/fs/selinux"),
        line("SELinux root directory:", state.root_directory()),
        line("Loaded policy name:", &state.policy_name()),
        line(
            "Current mode:",
            match mode {
                Mode::Enforcing => "enforcing",
                Mode::Permissive => "permissive",
                Mode::Disabled => unreachable!(),
            },
        ),
        line(
            "Mode from config file:",
            state.config_mode.as_deref().unwrap_or("unknown"),
        ),
        line(
            "Policy MLS status:",
            &flag_word(state.mls.as_deref(), "enabled", "disabled"),
        ),
        // deny_unknown=1 denies unknown classes/permissions;
        // 0 allows them (GNU prints the allowance, measured).
        line(
            "Policy deny_unknown status:",
            &flag_word(state.deny_unknown.as_deref(), "denied", "allowed"),
        ),
        line(
            "Memory protection checking:",
            match state.checkreqprot.as_deref() {
                Some("0") => "actual (secure)",
                Some("1") => "requested (insecure)",
                _ => "unknown",
            },
        ),
        line(
            "Max kernel policy version:",
            state.policyvers.as_deref().unwrap_or("unknown"),
        ),
    ]
    .join("\n");
    if verbose {
        out.push_str("\n\nProcess contexts:\n");
        out.push_str(&line(
            "Current context:",
            state.current_context.as_deref().unwrap_or("unknown"),
        ));
        out.push('\n');
        out.push_str(&line(
            "Init context:",
            state.init_context.as_deref().unwrap_or("unknown"),
        ));
    }
    if booleans {
        out.push_str("\n\nPolicy booleans:\n");
        if state.booleans.is_empty() {
            out.push_str("(none)");
        } else {
            let rows: Vec<String> = state
                .booleans
                .iter()
                .map(|(name, on)| format!("{name:<44}{}", if *on { "on" } else { "off" }))
                .collect();
            out.push_str(&rows.join("\n"));
        }
    }
    Ok(out)
}

/// Machine-readable form for `oxctl getenforce|sestatus --json`
/// (an oxctl extension; the bare GNU names reject `--json`).
pub(crate) fn json(state: &State) -> Result<String, String> {
    let mode = state.mode()?;
    let opt = |v: Option<&str>| match v {
        Some(s) => format!("\"{}\"", crate::json_escape(s)),
        None => "null".into(),
    };
    let flag = |v: Option<&str>| match v {
        Some("1") => "true",
        Some("0") => "false",
        _ => "null",
    };
    Ok(format!(
        "{{\"schema_version\":1,\"mode\":\"{}\",\"enabled\":{},\"policy_loaded\":{},\"policy_name\":{},\"config_mode\":{},\"root_directory\":\"{}\",\"current_context\":{},\"init_context\":{},\"max_kernel_policy_version\":{},\"mls\":{},\"deny_unknown\":{},\"checkreqprot\":{}}}",
        match mode {
            Mode::Enforcing => "enforcing",
            Mode::Permissive => "permissive",
            Mode::Disabled => "disabled",
        },
        mode != Mode::Disabled,
        state.policy_loaded(),
        opt(Some(&state.policy_name())),
        opt(state.config_mode.as_deref()),
        state.root_directory(),
        opt(state.current_context.as_deref()),
        opt(state.init_context.as_deref()),
        state
            .policyvers
            .as_deref()
            .and_then(|v| v.parse::<u64>().ok())
            .map_or("null".into(), |n| n.to_string()),
        flag(state.mls.as_deref()),
        flag(state.deny_unknown.as_deref()),
        state
            .checkreqprot
            .as_deref()
            .and_then(|v| v.parse::<u64>().ok())
            .map_or("null".into(), |n| n.to_string()),
    ))
}

const SESTATUS_USAGE: &str = "Usage: sestatus [OPTION]\n\n  -v  Verbose check of process and file contexts.\n  -b  Display current state of booleans.\n\nWithout options, show SELinux status.";

/// Entry point shared by `oxctl getenforce|sestatus` and the
/// bare-name symlinks. `gnu` selects libselinux argument/exit
/// behaviour (bare name) over oxctl conventions (subcommand):
/// GNU `getenforce` ignores arguments, GNU `sestatus` exits
/// 255 on an unknown option and has no `--json`.
pub(crate) fn run(tool: &str, args: &[String], gnu: bool) -> (String, u8) {
    run_state(tool, args, gnu, &State::collect())
}

/// Bare-name entry: (stdout, stderr, exit code). GNU sestatus
/// prints the invalid-option line to stderr but the usage body
/// to stdout (measured); oxctl's single-channel (text, code)
/// cannot express that, so the argv0 path splits it here.
pub(crate) fn run_argv0(tool: &str, args: &[String]) -> (String, String, u8) {
    if tool == "sestatus" {
        for arg in args {
            if let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) {
                if let Some(other) = flags.chars().find(|f| !matches!(f, 'v' | 'b')) {
                    return (
                        format!("\n{SESTATUS_USAGE}"),
                        format!("sestatus: invalid option -- '{other}'"),
                        255,
                    );
                }
            }
        }
    }
    let (out, code) = run(tool, args, true);
    if code == 0 {
        (out, String::new(), code)
    } else {
        (String::new(), out, code)
    }
}

pub(crate) fn run_state(tool: &str, args: &[String], gnu: bool, state: &State) -> (String, u8) {
    let json_flag = !gnu && args.iter().any(|a| a == "--json");
    match tool {
        "getenforce" => {
            if !gnu && !crate::flags_ok(args, &["--json"]) {
                return ("usage: oxctl getenforce [--json]".into(), 2);
            }
            let result = if json_flag {
                json(state)
            } else {
                getenforce(state)
            };
            match result {
                Ok(out) => (out, 0),
                Err(e) => (format!("getenforce: {e}"), 1),
            }
        }
        "sestatus" => {
            let (mut verbose, mut booleans) = (false, false);
            for arg in args {
                if !gnu && arg == "--json" {
                    continue;
                }
                // GNU accepts combined short flags (-vb) and
                // ignores non-option arguments (measured).
                if let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) {
                    for flag in flags.chars() {
                        match flag {
                            'v' => verbose = true,
                            'b' => booleans = true,
                            other => {
                                return if gnu {
                                    (
                                        format!(
                                            "sestatus: invalid option -- '{other}'\n\n{SESTATUS_USAGE}"
                                        ),
                                        255,
                                    )
                                } else {
                                    ("usage: oxctl sestatus [-v] [-b] [--json]".into(), 2)
                                };
                            }
                        }
                    }
                } else if !gnu {
                    return ("usage: oxctl sestatus [-v] [-b] [--json]".into(), 2);
                }
            }
            let result = if json_flag {
                json(state)
            } else {
                sestatus(state, verbose, booleans)
            };
            match result {
                Ok(out) => (out, 0),
                Err(e) => (format!("sestatus: {e}"), 1),
            }
        }
        _ => (format!("oxctl: unknown SELinux tool {tool:?}"), 2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enforcing() -> State {
        State {
            selinuxfs: true,
            enforce: Some("1".into()),
            policyvers: Some("35".into()),
            mls: Some("1".into()),
            deny_unknown: Some("0".into()),
            checkreqprot: Some("0".into()),
            config_mode: Some("enforcing".into()),
            config_type: Some("targeted".into()),
            pure_policy: false,
            current_context: Some("unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023".into()),
            init_context: Some("system_u:system_r:init_t:s0".into()),
            booleans: vec![
                ("abrt_anon_write".into(), false),
                ("abrt_handle_event".into(), true),
            ],
        }
    }

    #[test]
    fn getenforce_three_modes() {
        assert_eq!(getenforce(&enforcing()).unwrap(), "Enforcing");
        let mut permissive = enforcing();
        permissive.enforce = Some("0".into());
        assert_eq!(getenforce(&permissive).unwrap(), "Permissive");
        assert_eq!(getenforce(&State::default()).unwrap(), "Disabled");
    }

    #[test]
    fn sestatus_matches_gnu_block() {
        // Byte-for-byte the GNU block measured on the enforcing
        // BITSoc host (targeted policy, MLS on).
        assert_eq!(
            sestatus(&enforcing(), false, false).unwrap(),
            "SELinux status:                 enabled\n\
             SELinuxfs mount:                /sys/fs/selinux\n\
             SELinux root directory:         /etc/selinux\n\
             Loaded policy name:             targeted\n\
             Current mode:                   enforcing\n\
             Mode from config file:          enforcing\n\
             Policy MLS status:              enabled\n\
             Policy deny_unknown status:     allowed\n\
             Memory protection checking:     actual (secure)\n\
             Max kernel policy version:      35"
        );
    }

    #[test]
    fn sestatus_disabled_is_one_line() {
        assert_eq!(
            sestatus(&State::default(), false, false).unwrap(),
            "SELinux status:                 disabled"
        );
        // -v/-b do not resurrect a disabled system (GNU exits
        // after the status line).
        assert_eq!(
            sestatus(&State::default(), true, true).unwrap(),
            "SELinux status:                 disabled"
        );
    }

    #[test]
    fn sestatus_pure_names_its_own_policy() {
        let mut pure = enforcing();
        pure.config_type = None;
        pure.pure_policy = true;
        pure.mls = Some("0".into());
        pure.current_context = Some("user_u:user_r:admin_t".into());
        let out = sestatus(&pure, true, true).unwrap();
        assert!(
            out.contains("SELinux root directory:         /etc/oxidation/selinux"),
            "{out}"
        );
        assert!(
            out.contains("Loaded policy name:             oxidation-pure"),
            "{out}"
        );
        assert!(
            out.contains("Policy MLS status:              disabled"),
            "{out}"
        );
        assert!(
            out.contains("Current context:                user_u:user_r:admin_t"),
            "{out}"
        );
        assert!(out.ends_with("Policy booleans:\nabrt_anon_write                             off\nabrt_handle_event                           on"), "{out}");
    }

    #[test]
    fn unreadable_enforce_is_an_error_not_disabled() {
        let mut broken = enforcing();
        broken.enforce = None;
        assert!(getenforce(&broken).is_err());
        broken.enforce = Some("banana".into());
        assert!(sestatus(&broken, false, false).is_err());
        let (out, code) = run_state("getenforce", &[], true, &broken);
        assert_eq!(code, 1);
        assert!(out.starts_with("getenforce: "), "{out}");
    }

    #[test]
    fn gnu_argument_behaviour() {
        let state = enforcing();
        // GNU getenforce ignores arguments, exit 0.
        let (out, code) = run_state(
            "getenforce",
            &["--help".into(), "extra".into()],
            true,
            &state,
        );
        assert_eq!((out.as_str(), code), ("Enforcing", 0));
        // GNU sestatus: unknown option exits 255, usage on the
        // error channel (run() callers print nonzero to stderr).
        let (out, code) = run_state("sestatus", &["--help".into()], true, &state);
        assert_eq!(code, 255);
        assert!(out.starts_with("sestatus: invalid option -- '-'"), "{out}");
        // Combined -vb and a stray non-option argument are fine.
        let (out, code) = run_state("sestatus", &["-vb".into(), "extra".into()], true, &state);
        assert_eq!(code, 0);
        assert!(
            out.contains("Process contexts:") && out.contains("Policy booleans:"),
            "{out}"
        );
        // oxctl subcommand conventions: usage error exit 2.
        assert_eq!(
            run_state("sestatus", &["--bogus".into()], false, &state).1,
            2
        );
        assert_eq!(
            run_state("getenforce", &["extra".into()], false, &state).1,
            2
        );
    }

    #[test]
    fn json_reports_mode_and_contexts() {
        let out = json(&enforcing()).unwrap();
        assert!(out.contains("\"mode\":\"enforcing\""), "{out}");
        assert!(out.contains("\"policy_loaded\":true"), "{out}");
        assert!(out.contains("\"max_kernel_policy_version\":35"), "{out}");
        let disabled = json(&State::default()).unwrap();
        assert!(disabled.contains("\"mode\":\"disabled\""), "{disabled}");
        assert!(disabled.contains("\"enabled\":false"), "{disabled}");
        // Container: host context present, selinuxfs absent.
        let container = State {
            current_context: Some("system_u:system_r:container_t:s0".into()),
            ..Default::default()
        };
        assert!(json(&container)
            .unwrap()
            .contains("\"policy_loaded\":false"));
        assert!(disabled.contains("\"current_context\":null"), "{disabled}");
    }

    #[test]
    fn selinuxfs_mount_detection() {
        assert!(selinuxfs_mounted(
            "sysfs /sys sysfs rw 0 0\nselinuxfs /sys/fs/selinux selinuxfs rw 0 0\n"
        ));
        // Container on an SELinux host: sysfs only, no selinuxfs.
        assert!(!selinuxfs_mounted("sysfs /sys sysfs ro 0 0\n"));
    }

    #[test]
    fn config_parsing_skips_comments() {
        let config = "# SELINUX=disabled\nSELINUX=permissive\nSELINUXTYPE=targeted\n";
        assert_eq!(
            config_value(config, "SELINUX=").as_deref(),
            Some("permissive")
        );
        assert_eq!(
            config_value(config, "SELINUXTYPE=").as_deref(),
            Some("targeted")
        );
        assert_eq!(
            config_value("selinux=off\n", "selinux=").as_deref(),
            Some("off")
        );
    }
}
