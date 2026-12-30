//! `clear`: clear the terminal screen (and, by default, the
//! scrollback), util-linux compatible surface.
//!
//! The guest ships no terminfo database, so this does not consult
//! one: terminals in the ANSI/VT family (every console and
//! terminal emulator the guest is used from) get the same
//! sequences ncurses emits for xterm/screen/linux — home, clear
//! screen, and unless `-x`, clear scrollback (`ESC [ 3 J`, the
//! terminfo `E3` capability). Unknown `TERM` values fail the way
//! util-linux clear fails instead of spraying escapes at a
//! terminal that may not understand them.

use std::io::Write as _;

const USAGE: &str = "Usage: clear [options]\n\nOptions:\n  -x, --scrollback   do not clear the scrollback buffer\n  -T, --term <type>  use this terminal type instead of $TERM\n  -h, --help         display this help\n  -V, --version      display version\n";

/// TERM prefixes whose clear/E3 sequences are the ANSI ones
/// below. Matched as a prefix so `xterm-256color`, `screen.xterm`
/// style suffixes and friends work.
const ANSI_TERMS: &[&str] = &[
    "xterm",
    "screen",
    "tmux",
    "linux",
    "vt100",
    "vt102",
    "vt220",
    "ansi",
    "rxvt",
    "alacritty",
    "foot",
    "kitty",
    "wezterm",
    "st",
    "gnome",
    "konsole",
    "putty",
    "cygwin",
    "dtterm",
    "aixterm",
];

fn is_ansi_term(term: &str) -> bool {
    ANSI_TERMS.iter().any(|prefix| term.starts_with(prefix))
}

/// The exact bytes written for a supported terminal, measured
/// against util-linux clear (Ubuntu 24.04, 2026-12-29): xterm
/// family `ESC[H ESC[2J ESC[3J`, linux console `ESC[H ESC[J
/// ESC[3J`, vt100 `ESC[H ESC[J` (no E3 in its terminfo entry).
/// `-x` drops the scrollback sequence where one exists.
fn clear_sequence(term: &str, keep_scrollback: bool) -> &'static [u8] {
    if term.starts_with("vt") {
        b"\x1b[H\x1b[J"
    } else if term.starts_with("linux") {
        if keep_scrollback {
            b"\x1b[H\x1b[J"
        } else {
            b"\x1b[H\x1b[J\x1b[3J"
        }
    } else if keep_scrollback {
        b"\x1b[H\x1b[2J"
    } else {
        b"\x1b[H\x1b[2J\x1b[3J"
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut keep_scrollback = false;
    let mut term_override: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-x" | "--scrollback" => keep_scrollback = true,
            "-T" | "--term" => match iter.next() {
                Some(value) => term_override = Some(value.clone()),
                None => {
                    eprintln!("clear: option requires an argument -- 'T'");
                    return 1;
                }
            },
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "-V" | "--version" => {
                println!("clear (Oxidation Pure) {}", env!("CARGO_PKG_VERSION"));
                return 0;
            }
            other => {
                eprintln!("clear: unrecognized option '{other}'");
                eprint!("{USAGE}");
                return 1;
            }
        }
    }

    let term = term_override.or_else(|| std::env::var("TERM").ok());
    let Some(term) = term.filter(|t| !t.is_empty()) else {
        eprintln!("TERM environment variable not set.");
        return 1;
    };
    if term == "dumb" {
        // util-linux clear: exit 1, no output on either stream.
        return 1;
    }
    if !is_ansi_term(&term) {
        eprintln!("'{term}': unknown terminal type.");
        return 1;
    }
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    if lock
        .write_all(clear_sequence(&term, keep_scrollback))
        .is_err()
        || lock.flush().is_err()
    {
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_terms_match_by_prefix() {
        for term in [
            "xterm-256color",
            "screen",
            "tmux-256color",
            "linux",
            "vt100",
        ] {
            assert!(is_ansi_term(term), "{term}");
        }
        for term in ["dumb", "unknown", ""] {
            assert!(!is_ansi_term(term), "{term}");
        }
    }

    #[test]
    fn sequence_clears_scrollback_unless_kept() {
        assert_eq!(
            clear_sequence("xterm-256color", false),
            b"\x1b[H\x1b[2J\x1b[3J"
        );
        assert_eq!(clear_sequence("xterm", true), b"\x1b[H\x1b[2J");
        assert_eq!(clear_sequence("linux", false), b"\x1b[H\x1b[J\x1b[3J");
        assert_eq!(clear_sequence("vt100", false), b"\x1b[H\x1b[J");
    }
}
