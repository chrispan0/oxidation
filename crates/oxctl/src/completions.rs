use std::fmt::Write;

#[derive(Clone, Copy)]
enum Argument {
    None,
    Flag(&'static str),
    Flags(&'static [&'static str]),
    Service,
    OptionalUnit,
    Shell,
}

use Argument::{Flag, Flags, OptionalUnit, Service};

const COMMANDS: &[(&str, Argument, &str)] = &[
    (
        "status",
        Flag("--json"),
        "host/OS/kernel/uptime/memory/bootc summary",
    ),
    (
        "doctor",
        Flags(&["--json", "--strict"]),
        "health checks with hints; exit 1 on FAIL (--strict: or WARN)",
    ),
    (
        "tui",
        Flag("--once"),
        "read-only dashboard (q quit, r refresh)",
    ),
    (
        "update-check",
        Argument::None,
        "check for an update (bootc hosts; Pure: A/B slot explanation)",
    ),
    (
        "update",
        Flag("--apply"),
        "check, or stage the update (root + bootc; Pure: refused, A/B bundles)",
    ),
    (
        "rollback-list",
        Argument::None,
        "booted/staged/rollback deployments (Pure: A/B slots)",
    ),
    (
        "rollback",
        Flag("--apply"),
        "list, or roll back (root + bootc; Pure: automatic A/B rollback)",
    ),
    (
        "service",
        Service,
        "list, status <name>, logs <name> (read-only; start/stop/restart refused)",
    ),
    (
        "web-token",
        Flags(&["rotate"]),
        "rotate the Pure web dashboard token via PID 1 (admin)",
    ),
    (
        "log",
        OptionalUnit,
        "last 50 log lines (Pure: init log; systemd: journalctl)",
    ),
    (
        "metrics",
        Flag("--json"),
        "metrics from /proc (text by default)",
    ),
    ("disk", Flag("--json"), "block devices and filesystem usage"),
    (
        "net",
        Flag("--json"),
        "network diagnosis: link, address, route, DNS, Wi-Fi; exit 1 if not ok",
    ),
    ("user", Flag("--json"), "human users from /etc/passwd"),
    (
        "compose",
        Flags(&["up", "down", "ps", "config"]),
        "compose subset over oxidation-contain + youki",
    ),
    (
        "getenforce",
        Flag("--json"),
        "SELinux mode: Enforcing/Permissive/Disabled (bare getenforce symlink too)",
    ),
    (
        "sestatus",
        Flags(&["-v", "-b", "--json"]),
        "SELinux status block (bare sestatus symlink too; -v contexts, -b booleans)",
    ),
    (
        "completions",
        Argument::Shell,
        "print a shell completion script",
    ),
    ("help", Argument::None, "show this help"),
];

#[derive(Clone, Copy)]
enum Shell {
    Fish,
    Bash,
    Zsh,
}

impl Shell {
    const ALL: [Self; 3] = [Self::Fish, Self::Bash, Self::Zsh];

    fn name(self) -> &'static str {
        match self {
            Self::Fish => "fish",
            Self::Bash => "bash",
            Self::Zsh => "zsh",
        }
    }

    fn names() -> [&'static str; 3] {
        Self::ALL.map(Self::name)
    }
}

fn syntax(name: &str, arg: Argument) -> String {
    match arg {
        Argument::None => name.to_string(),
        Flag(flag) => format!("{name} [{flag}]"),
        Flags(flags) => format!("{name} [{}]", flags.join("] [")),
        Service => format!("{name} [list] | {name} [status] <name> | {name} logs <name>"),
        OptionalUnit => format!("{name} [unit]"),
        Argument::Shell => format!("{name} <{}>", Shell::names().join("|")),
    }
}

/// Per-command help for `oxctl <cmd> --help` and `oxctl help <cmd>`.
/// Generated from the same COMMANDS table as the top-level help and
/// the completion scripts, so the three cannot drift apart.
pub(super) fn subcommand_help(name: &str) -> Option<String> {
    let &(_, arg, description) = COMMANDS.iter().find(|&&(n, _, _)| n == name)?;
    let mut out = format!("usage: oxctl {}\n  {description}", syntax(name, arg));
    match name {
        "doctor" => out.push_str(
            "\n  Exit 1 on any FAIL; with --strict also on any WARN.\n  UNKNOWN checks never affect the exit code. On Pure the checks\n  read PID 1 state (ready marker, services, SSH keys, guard).",
        ),
        "net" => out.push_str(
            "\n  Exit 1 unless the configuration is complete; the first\n  broken link and one next step are named. Recorded state\n  only: gateway/nameserver reachability is not probed.",
        ),
        "service" => out.push_str(
            "\n  Bare `oxctl service` lists. Exit is nonzero when anything\n  listed is not running, or the name is unknown. There is no\n  start/stop/restart: those verbs refuse and change nothing;\n  check `oxctl service logs <name>`, fix the cause, then reboot\n  (Pure) or use `sudo systemctl ...` (systemd hosts).",
        ),
        "web-token" => out.push_str(
            "\n  Pure only. PID 1 generates the replacement token and\n  restarts the web service, so the old token and dashboard\n  sessions stop working. The new token is never printed;\n  read it with `cat /var/lib/oxidation/web-token` as the admin.",
        ),
        "compose" => out.push_str(
            "\n  usage: oxctl compose [--file FILE] [--project NAME] [--state-dir DIR]\n  [--store DIR] [--youki PATH] <up|down [--volumes]|ps|config>",
        ),
        "update-check" | "update" | "rollback-list" | "rollback" => out.push_str(
            "\n  On Oxidation Pure there is no bootc: updates are signed\n  A/B slot bundles. These verbs explain that, name the current\n  slot and the next step, and change nothing (exit 1, except\n  rollback-list naming the slots).",
        ),
        "getenforce" | "sestatus" => out.push_str(
            "\n  Read-only, no libselinux: reads selinuxfs and /proc attr/current.\n  The rootfs also installs bare getenforce/sestatus symlinks to oxctl\n  with GNU output/exit codes. There is no setenforce/chcon/runcon/\n  restorecon: the Pure policy neverallows enforcement flips outside\n  PID 1 and admin_t holds no relabel grants (docs/pure-selinux-gates.md).",
        ),
        "log" => out.push_str(
            "\n  Exit 1 when no lines are returned or the log source is\n  unavailable on this host.",
        ),
        _ => {}
    }
    Some(out)
}

/// Error text for an unrecognised command (exit 2 at the call site):
/// the same full usage as before, but a near-miss typo first names the
/// likely intended command instead of leaving the operator to scan
/// the whole table. Candidates come from COMMANDS, so a new command
/// is suggestible with no second list to update. Nothing is run or
/// auto-corrected; the suggestion is advice only.
pub(super) fn unknown_command(name: &str) -> String {
    match suggest_command(name) {
        Some(candidate) => format!(
            "oxctl: unknown command {name:?}\n\ndid you mean `oxctl {candidate}`?\n\n{}",
            usage()
        ),
        None => format!("oxctl: unknown command {name:?}\n\n{}", usage()),
    }
}

/// Closest command to a typo, if one is plausibly meant: edit
/// distance at most 2, or one is a prefix of the other (a truncated
/// `stat`, an over-typed `logs` is distance 1 anyway). Ties break to
/// the smaller distance, then the shorter name, so `updat` suggests
/// `update`, not `update-check`. Short inputs need an exact prefix:
/// at distance 2 almost every 3-letter string is near `log`/`net`.
fn suggest_command(name: &str) -> Option<&'static str> {
    let mut best: Option<(usize, &'static str)> = None;
    for &(candidate, _, _) in COMMANDS {
        if candidate == name {
            continue;
        }
        let prefix = name.chars().count() >= 3
            && (candidate.starts_with(name) || name.starts_with(candidate));
        let distance = edit_distance(name, candidate);
        if !prefix && (distance > 2 || name.chars().count() < 4) {
            continue;
        }
        // A prefix match ranks by the length gap, same scale as edits.
        let score = if prefix {
            name.len().abs_diff(candidate.len())
        } else {
            distance
        };
        let better = match best {
            None => true,
            Some((best_score, best_name)) => {
                score < best_score || (score == best_score && candidate.len() < best_name.len())
            }
        };
        if better {
            best = Some((score, candidate));
        }
    }
    best.map(|(_, candidate)| candidate)
}

/// Levenshtein distance over chars (command names are ASCII, but the
/// typo need not be). Two rows, no allocation beyond them.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.chars().enumerate() {
        cur[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let substitute = prev[j] + usize::from(ca != cb);
            cur[j + 1] = substitute.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

pub(super) fn usage() -> String {
    let commands = COMMANDS
        .iter()
        .map(|&(name, _, _)| name)
        .collect::<Vec<_>>();
    let mut out = format!(
        "oxctl - Oxidation admin CLI (read-only unless --apply)\noxctl <{}>\n\nUSAGE:\n",
        commands.join("|")
    );
    for &(name, arg, description) in COMMANDS {
        writeln!(out, "  oxctl {:<28} {description}", syntax(name, arg)).unwrap();
    }
    out.push_str("See docs/oxctl.md.");
    out
}

pub(super) fn run(args: &[String]) -> (String, u8) {
    if let [name] = args {
        if let Some(shell) = Shell::ALL.into_iter().find(|shell| shell.name() == name) {
            return (script(shell), 0);
        }
    }
    (
        format!("usage: oxctl completions <{}>", Shell::names().join("|")),
        2,
    )
}

fn script(shell: Shell) -> String {
    let commands = COMMANDS
        .iter()
        .map(|&(name, _, _)| name)
        .collect::<Vec<_>>()
        .join(" ");
    let shells = Shell::names().join(" ");
    let mut out = String::new();
    match shell {
        Shell::Fish => {
            writeln!(out, "complete -c oxctl -f").unwrap();
            writeln!(
                out,
                "complete -c oxctl -n '__fish_use_subcommand' -a '{commands}'"
            )
            .unwrap();
            for &(name, arg, _) in COMMANDS {
                let option = match arg {
                    Flag(flag) => format!("-l {}", flag.trim_start_matches("--")),
                    Flags(flags) => flags
                        .iter()
                        .map(|f| match f.strip_prefix("--") {
                            Some(long) => format!("-l {long}"),
                            // Short flag (-v): fish -s, not -l.
                            None => format!("-s {}", f.trim_start_matches("-")),
                        })
                        .collect::<Vec<_>>()
                        .join(" "),
                    Argument::Shell => format!("-a '{shells}'"),
                    Service => "-a 'list status logs'".to_string(),
                    _ => continue,
                };
                // Several flags may be combined, so offer them at any position.
                let position = match arg {
                    Flags(_) => "",
                    _ => "test (count (commandline -opc)) -eq 2; and ",
                };
                writeln!(
                    out,
                    "complete -c oxctl -n '{position}__fish_seen_subcommand_from {name}' {option}"
                )
                .unwrap();
            }
            out.pop();
        }
        Shell::Bash => {
            writeln!(
                out,
                "_oxctl() {{\n    local candidates\n    COMPREPLY=()\n    case \"$COMP_CWORD\" in\n        1) candidates='{commands}' ;;\n        2)\n            case \"${{COMP_WORDS[1]}}\" in"
            ).unwrap();
            for &(name, arg, _) in COMMANDS {
                match arg {
                    Flag(flag) => writeln!(out, "                {name}) candidates='{flag}' ;;"),
                    Flags(flags) => {
                        writeln!(
                            out,
                            "                {name}) candidates='{}' ;;",
                            flags.join(" ")
                        )
                    }
                    Argument::Shell => {
                        writeln!(out, "                {name}) candidates='{shells}' ;;")
                    }
                    Service => {
                        writeln!(
                            out,
                            "                {name}) candidates='list status logs' ;;"
                        )
                    }
                    _ => continue,
                }
                .unwrap();
            }
            out.push_str("            esac\n            ;;\n        *)\n            case \"${COMP_WORDS[1]}\" in\n");
            for &(name, arg, _) in COMMANDS {
                if let Flags(flags) = arg {
                    let flags = flags.join(" ");
                    writeln!(out, "                {name}) candidates='{flags}' ;;").unwrap();
                }
            }
            out.push_str("            esac\n            ;;\n    esac\n    COMPREPLY=( $(compgen -W \"$candidates\" -- \"${COMP_WORDS[COMP_CWORD]}\") )\n}\ncomplete -F _oxctl oxctl");
        }
        Shell::Zsh => {
            writeln!(
                out,
                "_oxctl() {{\n    case $CURRENT in\n        2) compadd -- {commands} ;;\n        3)\n            case $words[2] in"
            ).unwrap();
            for &(name, arg, _) in COMMANDS {
                match arg {
                    Flag(flag) => writeln!(out, "                {name}) compadd -- {flag} ;;"),
                    Flags(flags) => {
                        writeln!(
                            out,
                            "                {name}) compadd -- {} ;;",
                            flags.join(" ")
                        )
                    }
                    Argument::Shell => {
                        writeln!(out, "                {name}) compadd -- {shells} ;;")
                    }
                    Service => {
                        writeln!(
                            out,
                            "                {name}) compadd -- list status logs ;;"
                        )
                    }
                    _ => continue,
                }
                .unwrap();
            }
            out.push_str(
                "            esac\n            ;;\n        *)\n            case $words[2] in\n",
            );
            for &(name, arg, _) in COMMANDS {
                if let Flags(flags) = arg {
                    let flags = flags.join(" ");
                    writeln!(out, "                {name}) compadd -- {flags} ;;").unwrap();
                }
            }
            out.push_str("            esac\n            ;;\n    esac\n}\ncompdef _oxctl oxctl");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn completion_shell_arguments() {
        for (name, registration) in [
            ("fish", "complete -c oxctl"),
            ("bash", "complete -F _oxctl oxctl"),
            ("zsh", "compdef _oxctl oxctl"),
        ] {
            let (out, code) = crate::run(&["completions".into(), name.into()]);
            assert_eq!(code, 0);
            assert!(out.contains(registration), "{out}");
        }

        for args in [
            vec![],
            vec!["unknown".into()],
            vec!["bash".into(), "--json".into()],
        ] {
            assert_eq!(
                run(&args),
                ("usage: oxctl completions <fish|bash|zsh>".into(), 2)
            );
        }
    }

    #[test]
    fn unknown_command_suggests_near_miss_only() {
        // Typos, transpositions and truncations name the likely verb.
        for (typo, expected) in [
            ("doctr", "doctor"),
            ("stauts", "status"),
            ("stat", "status"),
            ("logs", "log"),
            ("updat", "update"),
            ("rollback-lis", "rollback-list"),
            ("servce", "service"),
            ("metric", "metrics"),
        ] {
            assert_eq!(suggest_command(typo), Some(expected), "{typo}");
            let text = unknown_command(typo);
            assert!(
                text.starts_with(&format!(
                    "oxctl: unknown command {typo:?}\n\ndid you mean `oxctl {expected}`?\n\n"
                )),
                "{text}"
            );
            assert!(text.contains("USAGE:"), "{text}");
        }
        // Nothing plausible: no suggestion, usage unchanged in shape.
        for typo in ["xyz", "frobnicate", "restart", ""] {
            assert_eq!(suggest_command(typo), None, "{typo}");
            assert_eq!(
                unknown_command(typo),
                format!("oxctl: unknown command {typo:?}\n\n{}", usage())
            );
        }
        // A real command is never suggested back at itself.
        for &(name, _, _) in COMMANDS {
            assert_ne!(suggest_command(name), Some(name));
        }
        // Both call sites surface the suggestion with exit 2.
        for args in [vec!["doctr".into()], vec!["help".into(), "doctr".into()]] {
            let (out, code) = crate::run(&args);
            assert_eq!(code, 2, "{args:?}");
            assert!(out.contains("did you mean `oxctl doctor`?"), "{out}");
        }
    }

    #[test]
    fn doctor_flags_complete_after_the_first_flag() {
        let probe = format!(
            "{}\nCOMP_WORDS=(oxctl doctor --json '') COMP_CWORD=3; _oxctl; echo \"${{COMPREPLY[*]}}\"\n\
             COMP_WORDS=(oxctl completions bash '') COMP_CWORD=3; _oxctl; echo \"[${{COMPREPLY[*]}}]\"",
            script(Shell::Bash)
        );
        let (ok, text) =
            crate::run_probe("bash", &["-c", &probe], Duration::from_secs(10)).unwrap();
        assert!(ok, "{text}");
        assert_eq!(text, "--json --strict\n[]");
        assert!(script(Shell::Fish)
            .contains("-n '__fish_seen_subcommand_from doctor' -l json -l strict"));
        assert!(script(Shell::Zsh)
            .contains("*)\n            case $words[2] in\n                doctor) compadd -- --json --strict ;;"));
    }

    #[test]
    fn service_syntax_and_verbs_are_discoverable() {
        let help = usage();
        assert!(
            help.contains("oxctl service [list] | service [status] <name> | service logs <name>"),
            "{help}"
        );
        assert!(help.contains("start/stop/restart refused"), "{help}");
        assert!(help.contains("exit 1 if not ok"), "{help}");
        for shell in Shell::ALL {
            let out = script(shell);
            assert!(out.contains("list status logs"), "{}: {out}", shell.name());
        }
        let svc = subcommand_help("service").unwrap();
        assert!(svc.contains("Bare `oxctl service` lists"), "{svc}");
        assert!(svc.contains("refuse and change nothing"), "{svc}");
        assert!(subcommand_help("doctor").unwrap().contains("--strict"));
        assert!(subcommand_help("net").unwrap().contains("Exit 1"));
        assert!(subcommand_help("nope").is_none());
    }

    #[test]
    fn completions_cover_usage() {
        let (help, code) = crate::run(&["--help".into()]);
        assert_eq!(code, 0);
        for shell in Shell::ALL {
            let out = script(shell);
            let commands = out
                .lines()
                .find(|line| match shell {
                    Shell::Fish => line.contains("__fish_use_subcommand"),
                    Shell::Bash => line.trim_start().starts_with("1) candidates="),
                    Shell::Zsh => line.trim_start().starts_with("2) compadd --"),
                })
                .unwrap();
            let words: Vec<_> = commands
                .split(|c: char| c.is_whitespace() || c == '\'')
                .collect();
            for line in help
                .lines()
                .filter_map(|line| line.strip_prefix("  oxctl "))
            {
                let mut usage = line.split_whitespace();
                let name = usage.next().unwrap();
                assert!(words.contains(&name), "{} is missing {name}", shell.name());
                for flag in usage.filter_map(|arg| {
                    arg.strip_prefix("[--")
                        .and_then(|arg| arg.strip_suffix(']'))
                }) {
                    let (prefix, needle) = match shell {
                        Shell::Fish => (
                            format!("__fish_seen_subcommand_from {name}' "),
                            format!(" -l {flag}"),
                        ),
                        Shell::Bash => (format!("{name}) candidates='"), format!("--{flag}")),
                        Shell::Zsh => (format!("{name}) compadd -- "), format!("--{flag}")),
                    };
                    let needle = format!(" {} ", needle.trim());
                    let found = out.lines().any(|l| {
                        l.split(&prefix).nth(1).is_some_and(|rest| {
                            format!(" {} ", rest.replace('\'', " ")).contains(&needle)
                        })
                    });
                    assert!(found, "{} is missing {name} {needle}", shell.name());
                }
            }
            let entry = match shell {
                Shell::Fish => "__fish_seen_subcommand_from completions' -a 'fish bash zsh'",
                Shell::Bash => "completions) candidates='fish bash zsh'",
                Shell::Zsh => "completions) compadd -- fish bash zsh",
            };
            assert!(out.contains(entry), "{} is missing {entry}", shell.name());
        }
    }
}
