//! `Condition*=` / `Assert*=` subset, evaluated before every start attempt.
//! A failed condition skips the start (not a failure: dependents still
//! start); a failed assert fails the start. Unsupported condition kinds are
//! parse errors in `unit`, never silently ignored.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    PathExists(PathBuf),
    PathIsDirectory(PathBuf),
    /// systemd architecture name (`x86-64`, `arm64`, ...) or `native`.
    Architecture(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub check: Check,
    /// `!` prefix: the check must fail.
    pub negate: bool,
    /// `|` prefix: at least one triggering entry must pass.
    pub trigger: bool,
    /// `Assert*`: failure fails the start instead of skipping it.
    pub assert: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    ConditionFailed,
    AssertFailed,
}

/// systemd names for the architectures this table can identify; any other
/// host matches only `native`.
const ARCHITECTURES: [(&str, &str); 6] = [
    ("x86_64", "x86-64"),
    ("x86", "x86"),
    ("aarch64", "arm64"),
    ("arm", "arm"),
    ("riscv64", "riscv64"),
    ("s390x", "s390x"),
];

/// Parse a `Condition*` / `Assert*` directive. `Ok(None)` is the empty
/// assignment, which resets every earlier condition (or assert).
pub fn parse_condition(key: &str, value: &str) -> Result<Option<Condition>, String> {
    let (assert, kind) = match (key.strip_prefix("Condition"), key.strip_prefix("Assert")) {
        (Some(kind), _) => (false, kind),
        (_, Some(kind)) => (true, kind),
        _ => return Err(format!("{key} is not a condition")),
    };
    if value.is_empty() {
        return Ok(None);
    }
    let (trigger, value) = value
        .strip_prefix('|')
        .map_or((false, value), |rest| (true, rest));
    let (negate, value) = value
        .strip_prefix('!')
        .map_or((false, value), |rest| (true, rest));
    // systemd expands % specifiers here; checking them literally could
    // pass a negated check that should fail, so refuse them instead.
    let path = || {
        Some(PathBuf::from(value))
            .filter(|path| path.is_absolute() && !value.contains('%'))
            .ok_or_else(|| format!("{key}= needs an absolute path without % specifiers"))
    };
    let check = match kind {
        "PathExists" => Check::PathExists(path()?),
        "PathIsDirectory" => Check::PathIsDirectory(path()?),
        "Architecture"
            if value == "native" || ARCHITECTURES.iter().any(|(_, name)| *name == value) =>
        {
            Check::Architecture(value.to_owned())
        }
        "Architecture" => return Err(format!("unsupported {key}={value}")),
        _ => return Err(format!("unsupported condition {key}=")),
    };
    Ok(Some(Condition {
        check,
        negate,
        trigger,
        assert,
    }))
}

/// Conditions first, then asserts (systemd order). Within each group every
/// plain entry must pass, and if any triggering (`|`) entries exist at
/// least one of them must pass.
pub fn evaluate(conditions: &[Condition]) -> Verdict {
    evaluate_with(conditions, std::env::consts::ARCH, &|path| {
        (path.exists(), path.is_dir())
    })
}

fn evaluate_with(
    conditions: &[Condition],
    host_arch: &str,
    probe: &dyn Fn(&Path) -> (bool, bool),
) -> Verdict {
    let host = ARCHITECTURES
        .iter()
        .find(|(arch, _)| *arch == host_arch)
        .map(|(_, name)| *name);
    let passes = |condition: &Condition| {
        let result = match &condition.check {
            Check::PathExists(path) => probe(path).0,
            Check::PathIsDirectory(path) => probe(path).1,
            Check::Architecture(name) => name == "native" || Some(name.as_str()) == host,
        };
        result != condition.negate
    };
    let group_passes = |assert: bool| {
        let group = || conditions.iter().filter(move |c| c.assert == assert);
        group().filter(|c| !c.trigger).all(passes)
            && (group().all(|c| !c.trigger) || group().filter(|c| c.trigger).any(passes))
    };
    if !group_passes(false) {
        Verdict::ConditionFailed
    } else if !group_passes(true) {
        Verdict::AssertFailed
    } else {
        Verdict::Pass
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(entries: &[(&str, &str)]) -> Vec<Condition> {
        entries
            .iter()
            .map(|(key, value)| parse_condition(key, value).unwrap().unwrap())
            .collect()
    }

    fn verdict(entries: &[(&str, &str)]) -> Verdict {
        // Only /present (a directory) and /present/file exist.
        evaluate_with(&parsed(entries), "x86_64", &|path| {
            let path = path.to_str().unwrap();
            (path.starts_with("/present"), path == "/present")
        })
    }

    #[test]
    fn parses_prefixes_and_rejects_malformed_or_unsupported() {
        let condition = parse_condition("AssertPathExists", "|!/etc/x")
            .unwrap()
            .unwrap();
        assert!(condition.assert && condition.trigger && condition.negate);
        assert_eq!(condition.check, Check::PathExists("/etc/x".into()));
        assert_eq!(parse_condition("ConditionPathExists", "").unwrap(), None);
        for (key, value, expected) in [
            ("ConditionPathExists", "relative", "absolute path"),
            ("ConditionPathExists", "!", "absolute path"),
            ("ConditionPathIsDirectory", "|", "absolute path"),
            ("ConditionPathExists", "/run/%n.lock", "% specifiers"),
            ("AssertPathExists", "!/run/%n.lock", "% specifiers"),
            ("ConditionPathIsDirectory", "|/srv/%i", "% specifiers"),
            ("AssertPathIsDirectory", "/srv/%%", "% specifiers"),
            ("ConditionArchitecture", "vax", "unsupported"),
            ("ConditionArchitecture", "x86_64", "unsupported"),
            ("ConditionVirtualization", "vm", "unsupported condition"),
            ("AssertKernelVersion", ">=6", "unsupported condition"),
        ] {
            let error = parse_condition(key, value).unwrap_err();
            assert!(error.contains(expected), "{key}={value}: {error}");
        }
    }

    #[test]
    fn evaluates_plain_negated_trigger_and_assert_groups() {
        assert_eq!(verdict(&[]), Verdict::Pass);
        assert_eq!(
            verdict(&[("ConditionPathExists", "/present/file")]),
            Verdict::Pass
        );
        assert_eq!(
            verdict(&[("ConditionPathExists", "/absent")]),
            Verdict::ConditionFailed
        );
        assert_eq!(
            verdict(&[("ConditionPathExists", "!/absent")]),
            Verdict::Pass
        );
        assert_eq!(
            verdict(&[("ConditionPathIsDirectory", "/present/file")]),
            Verdict::ConditionFailed
        );
        // Triggers: one passing trigger suffices, but plain entries still bind.
        assert_eq!(
            verdict(&[
                ("ConditionPathExists", "|/absent"),
                ("ConditionPathExists", "|/present"),
            ]),
            Verdict::Pass
        );
        assert_eq!(
            verdict(&[
                ("ConditionPathExists", "|/absent"),
                ("ConditionPathExists", "|/absent2"),
            ]),
            Verdict::ConditionFailed
        );
        assert_eq!(
            verdict(&[
                ("ConditionPathExists", "|/present"),
                ("ConditionPathExists", "/absent"),
            ]),
            Verdict::ConditionFailed
        );
        // Asserts are separate and only checked once conditions pass.
        assert_eq!(
            verdict(&[("AssertPathExists", "/absent")]),
            Verdict::AssertFailed
        );
        assert_eq!(
            verdict(&[
                ("ConditionPathExists", "/absent"),
                ("AssertPathExists", "/absent"),
            ]),
            Verdict::ConditionFailed
        );
    }

    #[test]
    fn architecture_matches_known_hosts_only() {
        let arm = parsed(&[("ConditionArchitecture", "arm64")]);
        let native = parsed(&[("ConditionArchitecture", "native")]);
        let not_x86 = parsed(&[("ConditionArchitecture", "!x86-64")]);
        let probe = |_: &Path| (false, false);
        assert_eq!(evaluate_with(&arm, "aarch64", &probe), Verdict::Pass);
        assert_eq!(
            evaluate_with(&arm, "x86_64", &probe),
            Verdict::ConditionFailed
        );
        // An unmapped host cannot prove it is arm64, but is always native.
        assert_eq!(
            evaluate_with(&arm, "mips", &probe),
            Verdict::ConditionFailed
        );
        assert_eq!(evaluate_with(&native, "mips", &probe), Verdict::Pass);
        assert_eq!(
            evaluate_with(&not_x86, "x86_64", &probe),
            Verdict::ConditionFailed
        );
        assert_eq!(evaluate_with(&not_x86, "aarch64", &probe), Verdict::Pass);
        // The real host is native.
        assert_eq!(evaluate(&native), Verdict::Pass);
    }
}
