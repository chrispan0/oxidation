use std::fmt::Write;

#[derive(Clone, Copy)]
enum Argument {
    None,
    Flag(&'static str),
    Unit,
    OptionalUnit,
    Shell,
}

use Argument::{Flag, OptionalUnit, Unit};

const COMMANDS: &[(&str, Argument, &str)] = &[
    (
        "status",
        Flag("--json"),
        "host/OS/kernel/uptime/memory/bootc summary",
    ),
    (
        "doctor",
        Flag("--json"),
        "health checks; exit 1 if any FAIL",
    ),
    (
        "tui",
        Flag("--once"),
        "read-only dashboard (q quit, r refresh)",
    ),
    (
        "update-check",
        Argument::None,
        "bootc upgrade --check (image-mode hosts)",
    ),
    (
        "update",
        Flag("--apply"),
        "check, or stage the update (root + bootc)",
    ),
    (
        "rollback-list",
        Argument::None,
        "booted/staged/rollback deployments",
    ),
    (
        "rollback",
        Flag("--apply"),
        "list, or roll back (root + bootc)",
    ),
    ("service", Unit, "systemctl status"),
    ("log", OptionalUnit, "journalctl, last 50 lines"),
    (
        "metrics",
        Flag("--json"),
        "metrics from /proc (text by default)",
    ),
    ("disk", Flag("--json"), "block devices and filesystem usage"),
    ("net", Flag("--json"), "interfaces and IPv4 default route"),
    ("user", Flag("--json"), "human users from /etc/passwd"),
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
        let syntax = match arg {
            Argument::None => name.to_string(),
            Flag(flag) => format!("{name} [{flag}]"),
            Unit => format!("{name} <unit>"),
            OptionalUnit => format!("{name} [unit]"),
            Argument::Shell => format!("{name} <{}>", Shell::names().join("|")),
        };
        writeln!(out, "  oxctl {syntax:<28} {description}").unwrap();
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
                    Argument::Shell => format!("-a '{shells}'"),
                    _ => continue,
                };
                writeln!(out, "complete -c oxctl -n 'test (count (commandline -opc)) -eq 2; and __fish_seen_subcommand_from {name}' {option}").unwrap();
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
                    Argument::Shell => {
                        writeln!(out, "                {name}) candidates='{shells}' ;;")
                    }
                    _ => continue,
                }
                .unwrap();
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
                    Argument::Shell => {
                        writeln!(out, "                {name}) compadd -- {shells} ;;")
                    }
                    _ => continue,
                }
                .unwrap();
            }
            out.push_str("            esac\n            ;;\n    esac\n}\ncompdef _oxctl oxctl");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
                if let Some(flag) = usage
                    .next()
                    .and_then(|arg| arg.strip_prefix("[--"))
                    .and_then(|arg| arg.strip_suffix(']'))
                {
                    let entry = match shell {
                        Shell::Fish => format!("__fish_seen_subcommand_from {name}' -l {flag}"),
                        Shell::Bash => format!("{name}) candidates='--{flag}'"),
                        Shell::Zsh => format!("{name}) compadd -- --{flag}"),
                    };
                    assert!(out.contains(&entry), "{} is missing {entry}", shell.name());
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
