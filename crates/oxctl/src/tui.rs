//! `oxctl tui`: read-only terminal dashboard (status / services /
//! update / health panels).
//!
//! Std-only, like the rest of oxctl: no ratatui/crossterm/libc. Raw
//! mode is entered through the platform `stty` (saving `stty -g` and
//! restoring it verbatim on exit, including on unwind via a Drop
//! guard); drawing is plain ANSI (alternate screen, cursor home,
//! turquoise accent per brand: flat two-tone, no gradients). If stdin
//! or stdout is not a terminal, `TERM=dumb`, `stty` is missing, or
//! `--once` is passed, one plain frame is printed instead and no keys
//! are read, so the dashboard stays scriptable and testable.
//!
//! Keys: `q` / Esc / Ctrl-C quit, `r` refreshes the snapshot (and
//! re-reads the terminal size, so resize then `r`). Nothing here
//! mutates the system: the update panel shows deployment state only
//! and points at `oxctl update-check` / `update --apply` rather than
//! running a network check on every refresh.

use std::io::{IsTerminal, Read, Write};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use crate::{
    bootc_image_lines, collect_status, doctor_checks, doctor_pure, fmt_uptime, run_probe, which,
    Check, Level,
};
use std::path::Path;

/// One dashboard snapshot: pre-rendered lines per panel. Collection is
/// separate from rendering so `render` is a pure function of
/// (snapshot, width, height) and unit-testable without a terminal.
#[derive(Default)]
pub struct Snapshot {
    pub title: String,
    pub status: Vec<String>,
    pub services: Vec<String>,
    pub update: Vec<String>,
    pub health: Vec<String>,
}

fn probe3(prog: &str, args: &[&str]) -> Option<(bool, String)> {
    which(prog)?;
    run_probe(prog, args, Duration::from_secs(3))
}

fn failed_lines(probe: Option<&(bool, String)>) -> Vec<String> {
    let Some((true, t)) = probe else {
        return vec!["failed units: probe failed".into()];
    };
    let names: Vec<&str> = t
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    if names.is_empty() {
        return vec!["failed units: none".into()];
    }
    let mut out = vec![format!("failed units: {}", names.len())];
    for n in names.iter().take(4) {
        out.push(format!("  FAIL {n}"));
    }
    if names.len() > 4 {
        out.push(format!("  … +{} more", names.len() - 4));
    }
    out
}

fn services_lines() -> Vec<String> {
    if which("systemctl").is_none() {
        return vec![
            "systemctl not available on this host".into(),
            "(container or non-systemd dev host)".into(),
        ];
    }
    let failed = probe3("systemctl", &["--failed", "--no-legend", "--plain"]);
    let mut out = failed_lines(failed.as_ref());
    if let Some((true, t)) = probe3(
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--state=running",
            "--no-legend",
            "--plain",
        ],
    ) {
        out.push(format!(
            "running services: {}",
            t.lines().filter(|l| !l.trim().is_empty()).count()
        ));
    }
    for unit in ["sshd", "firewalld", "NetworkManager", "cockpit.socket"] {
        let state = match probe3("systemctl", &["is-active", unit]) {
            Some((true, _)) => "active".to_string(),
            Some((false, t)) => t.lines().next().unwrap_or("not active").trim().to_string(),
            None => "unknown".to_string(),
        };
        out.push(format!("{unit:<16} {state}"));
    }
    out
}

fn update_lines(bootc_present: bool, ostree_booted: bool, pure: bool) -> Vec<String> {
    if pure {
        return vec![
            "Oxidation Pure: signed A/B slot bundles,".into(),
            "no bootc deployments here.".into(),
            "Slot and health: oxctl doctor".into(),
            "Slots: oxctl rollback-list".into(),
        ];
    }
    if !bootc_present {
        return vec![
            "bootc not found: no atomic deployments here".into(),
            format!(
                "ostree-booted: {}",
                if ostree_booted { "yes" } else { "no" }
            ),
            "On an Oxidation host this panel shows the".into(),
            "booted/staged/rollback images.".into(),
            "Check for updates: oxctl update-check".into(),
        ];
    }
    let mut out = Vec::new();
    match run_probe("bootc", &["status"], Duration::from_secs(5)) {
        Some((true, t)) => {
            let lines = bootc_image_lines(&t);
            if lines.is_empty() {
                out.extend(
                    t.lines()
                        .filter(|l| !l.trim().is_empty())
                        .take(5)
                        .map(str::to_string),
                );
            } else {
                out.extend(lines);
            }
        }
        Some((false, t)) => out.push(format!(
            "bootc status failed: {}",
            t.lines().next().unwrap_or("")
        )),
        None => out.push("bootc present but probe failed".into()),
    }
    out.push("check (network, not run here):".into());
    out.push("  oxctl update-check".into());
    out.push("apply: sudo oxctl update --apply".into());
    out
}

fn health_lines(checks: &[Check]) -> Vec<String> {
    let count = |l: Level| checks.iter().filter(|c| c.level == l).count();
    let mut out = vec![format!(
        "{} fail · {} warn · {} pass · {} unknown",
        count(Level::Fail),
        count(Level::Warn),
        count(Level::Pass),
        count(Level::Unknown)
    )];
    // Problems first, worst first: a truncated panel must never hide a FAIL.
    let mut problems: Vec<&Check> = checks.iter().filter(|c| c.level != Level::Pass).collect();
    problems.sort_by_key(|c| match c.level {
        Level::Fail => 0,
        Level::Warn => 1,
        _ => 2,
    });
    for c in problems {
        out.push(format!("[{}] {}: {}", c.level.tag(), c.name, c.detail));
    }
    for c in checks.iter().filter(|c| c.level == Level::Pass) {
        out.push(format!("[{}] {}", c.level.tag(), c.name));
    }
    out
}

/// Collect a fresh snapshot from the same probes `status`/`doctor` use.
pub fn collect() -> Snapshot {
    let s = collect_status();
    let gib = |kib: u64| kib as f64 / 1_048_576.0;
    Snapshot {
        title: s.hostname.clone(),
        status: vec![
            format!("host:    {}", s.hostname),
            format!("os:      {} (ID={})", s.os, s.os_id),
            format!("kernel:  {} ({})", s.kernel, s.arch),
            format!("uptime:  {}   load: {}", fmt_uptime(s.uptime_secs), s.load),
            format!(
                "memory:  {:.1} GiB available / {:.1} GiB total",
                gib(s.mem_avail_kib),
                gib(s.mem_total_kib)
            ),
            format!(
                "/usr:    {}",
                match s.usr_readonly {
                    Some(true) => "read-only (immutable)",
                    Some(false) => "read-write",
                    None => "unknown",
                }
            ),
            format!(
                "ostree:  {}",
                if s.ostree_booted {
                    "booted deployment"
                } else {
                    "not OSTree-booted"
                }
            ),
            format!(
                "bootc:   {}",
                if s.bootc_present {
                    "present"
                } else {
                    "not found"
                }
            ),
        ],
        services: services_lines(),
        update: update_lines(
            s.bootc_present,
            s.ostree_booted,
            doctor_pure::is_pure(Path::new("/")),
        ),
        health: health_lines(&doctor_checks()),
    }
}

// -------------------------------------------------------------- rendering

/// Strip control characters (incl. ESC) from probe output before it
/// reaches the terminal: a hostile unit name must not inject ANSI.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn fit(s: &str, width: usize) -> String {
    // Std has no display-width table: keep ranges known to take one column and
    // replace everything else (wide, combining, zero-width), so chars == columns.
    let clean: String = sanitize(s)
        .chars()
        .map(|c| match c {
            ' '..='~' | '\u{a0}'..='\u{ac}' | '\u{ae}'..='\u{24f}' => c,
            '…' | '─'..='╿' | '⬢' => c,
            _ => '?',
        })
        .collect();
    let mut out: String = clean.chars().take(width).collect();
    if clean.chars().count() > width && width > 0 {
        out.pop();
        out.push('…');
    }
    while out.chars().count() < width {
        out.push(' ');
    }
    out
}

/// One bordered panel, exactly `height` lines of exactly `width`
/// display columns (before optional colour codes are inserted).
fn panel(title: &str, lines: &[String], width: usize, height: usize, color: bool) -> Vec<String> {
    if height == 0 || width < 4 {
        return Vec::new();
    }
    let inner = width - 2;
    let label = format!("─ {} ", title.to_ascii_uppercase());
    let mut top = format!(
        "┌{}{}┐",
        label,
        "─".repeat(inner.saturating_sub(label.chars().count()))
    );
    if color {
        top = format!("\x1b[36m{top}\x1b[0m");
    }
    let mut out = vec![top];
    let body = height.saturating_sub(2);
    for i in 0..body {
        let text = if i + 1 == body && lines.len() > body {
            format!("… +{} more lines", lines.len() - body + 1)
        } else {
            lines.get(i).cloned().unwrap_or_default()
        };
        out.push(format!("│ {} │", fit(&text, inner.saturating_sub(2))));
    }
    if height >= 2 {
        out.push(format!("└{}┘", "─".repeat(inner)));
    }
    out.truncate(height);
    out
}

/// Render one full frame. Pure: same snapshot + size => same frame.
pub fn render(snap: &Snapshot, width: usize, height: usize, color: bool) -> String {
    let width = width.clamp(24, 240);
    let height = height.max(8);
    let title = format!("⬢ OXIDATION  oxctl tui  ·  {}", sanitize(&snap.title));
    let mut lines = vec![
        fit(&title, width),
        fit(
            "status · services · update · health    [q] quit  [r] refresh",
            width,
        ),
    ];
    if color {
        lines[0] = format!("\x1b[1;36m{}\x1b[0m", lines[0].trim_end());
    }
    let body = height - 3; // 2 header + 1 footer
    let panels: [(&str, &Vec<String>); 4] = [
        ("status", &snap.status),
        ("services", &snap.services),
        ("update", &snap.update),
        ("health", &snap.health),
    ];
    if width >= 96 {
        let left = width / 2;
        let right = width - left;
        let top_h = body.div_ceil(2);
        let bot_h = body - top_h;
        for (row, h) in [(0usize, top_h), (2usize, bot_h)] {
            let a = panel(panels[row].0, panels[row].1, left, h, color);
            let b = panel(panels[row + 1].0, panels[row + 1].1, right, h, color);
            for i in 0..h {
                lines.push(format!(
                    "{}{}",
                    a.get(i).cloned().unwrap_or_else(|| " ".repeat(left)),
                    b.get(i).cloned().unwrap_or_else(|| " ".repeat(right))
                ));
            }
        }
    } else {
        let each = body / 4;
        let extra = body % 4;
        for (i, (name, content)) in panels.iter().enumerate() {
            let h = each + usize::from(i < extra);
            lines.extend(panel(name, content, width, h, color));
        }
    }
    lines.push(fit(
        "read-only dashboard · updates are never applied here · oxctl doctor for detail",
        width,
    ));
    lines.truncate(height);
    lines.join("\n")
}

// --------------------------------------------------------------- terminal

#[derive(PartialEq, Eq, Debug)]
pub enum Action {
    Quit,
    Refresh,
    Ignore,
}

pub fn action_for_byte(b: u8) -> Action {
    match b {
        b'q' | b'Q' | 0x1b | 0x03 => Action::Quit, // q, Esc, Ctrl-C
        b'r' | b'R' => Action::Refresh,
        _ => Action::Ignore,
    }
}

/// `stty size` prints "<rows> <cols>".
pub fn parse_stty_size(text: &str) -> Option<(usize, usize)> {
    let mut it = text.split_whitespace();
    let rows: usize = it.next()?.parse().ok()?;
    let cols: usize = it.next()?.parse().ok()?;
    (rows > 0 && cols > 0).then_some((cols, rows))
}

/// Resolved `stty` path: as root `which` only returns trusted
/// system directories, never an inherited-PATH hit.
fn stty() -> Option<String> {
    which("stty")
}

fn terminal_size() -> (usize, usize) {
    if let Some(stty) = stty() {
        let mut command = Command::new(&stty);
        crate::pin_root_child_path(&mut command);
        if let Ok(out) = command
            .arg("size")
            .stdin(Stdio::inherit())
            .stderr(Stdio::null())
            .output()
        {
            if let Some(size) = parse_stty_size(&String::from_utf8_lossy(&out.stdout)) {
                return size;
            }
        }
    }
    let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse().ok());
    (env("COLUMNS").unwrap_or(80), env("LINES").unwrap_or(24))
}

/// Raw-mode guard: restores the exact saved `stty -g` settings and
/// leaves the alternate screen on drop (normal exit and unwind).
struct RawGuard {
    stty: String,
    saved: String,
}

impl RawGuard {
    fn enter() -> Option<Self> {
        let stty = stty()?;
        let mut command = Command::new(&stty);
        crate::pin_root_child_path(&mut command);
        let out = command
            .arg("-g")
            .stdin(Stdio::inherit())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let saved = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if saved.is_empty() || !saved.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
            return None;
        }
        let mut command = Command::new(&stty);
        crate::pin_root_child_path(&mut command);
        let ok = command
            .args(["raw", "-echo"])
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return None;
        }
        let mut stdout = std::io::stdout();
        let _ = write!(stdout, "\x1b[?1049h\x1b[?25l");
        let _ = stdout.flush();
        Some(Self { stty, saved })
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        let mut stdout = std::io::stdout();
        let _ = write!(stdout, "\x1b[?25h\x1b[?1049l");
        let _ = stdout.flush();
        let mut command = Command::new(&self.stty);
        crate::pin_root_child_path(&mut command);
        let _ = command
            .arg(&self.saved)
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

const TUI_USAGE: &str = "\
oxctl tui [--once]   read-only dashboard: status/services/update/health
  keys: q quit · r refresh (Esc/Ctrl-C also quit)
  --once, or a non-terminal stdout, prints one plain frame and exits";

pub fn main(args: &[String]) -> ExitCode {
    let mut once = false;
    for a in args {
        match a.as_str() {
            "--once" => once = true,
            "--help" | "-h" => {
                println!("{TUI_USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("oxctl tui: unknown argument {other:?}\n{TUI_USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let interactive = !once
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);
    if !interactive {
        let (w, h) = terminal_size();
        println!("{}", render(&collect(), w.max(80), h.max(24), false));
        return ExitCode::SUCCESS;
    }
    let Some(_guard) = RawGuard::enter() else {
        eprintln!("oxctl tui: could not enter raw mode (stty unavailable?); one frame:");
        let (w, h) = terminal_size();
        println!("{}", render(&collect(), w, h, false));
        return ExitCode::SUCCESS;
    };
    let color = std::env::var_os("NO_COLOR").is_none();
    let mut snap = collect();
    let mut stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    loop {
        let (w, h) = terminal_size();
        let frame = render(&snap, w, h, color);
        if write!(stdout, "\x1b[H{}\x1b[J", frame.replace('\n', "\r\n")).is_err()
            || stdout.flush().is_err()
        {
            break;
        }
        let mut buf = [0u8; 1];
        match stdin.read(&mut buf) {
            Ok(0) | Err(_) => break, // EOF / closed tty
            Ok(_) => match action_for_byte(buf[0]) {
                Action::Quit => break,
                Action::Refresh => snap = collect(),
                Action::Ignore => {}
            },
        }
    }
    ExitCode::SUCCESS // guard drops here: screen + stty restored
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Snapshot {
        Snapshot {
            title: "testhost".into(),
            status: vec!["host:    testhost".into(), "kernel:  6.12 (x86_64)".into()],
            services: vec![
                "failed units: none".into(),
                "sshd             active".into(),
            ],
            update: vec!["bootc not found: no atomic deployments here".into()],
            health: vec!["0 fail · 1 warn · 9 pass · 0 unknown".into()],
        }
    }

    #[test]
    fn render_has_all_panels_and_keys() {
        let frame = render(&fixture(), 120, 36, false);
        for needle in [
            "STATUS",
            "SERVICES",
            "UPDATE",
            "HEALTH",
            "[q] quit",
            "[r] refresh",
        ] {
            assert!(frame.contains(needle), "missing {needle}:\n{frame}");
        }
        assert!(frame.contains("testhost"));
    }

    #[test]
    fn render_width_and_height_invariants() {
        for (w, h) in [(120, 36), (96, 24), (80, 40), (40, 32), (24, 20)] {
            let frame = render(&fixture(), w, h, false);
            assert_eq!(frame.lines().count(), h, "{w}x{h}");
            for line in frame.lines() {
                assert_eq!(line.chars().count(), w, "{w}x{h}: {line:?}");
            }
        }
    }

    #[test]
    fn wide_and_combining_text_becomes_single_column() {
        assert_eq!(fit("os: 操作系统", 10), "os: ????  ");
        assert_eq!(fit("e\u{301}\u{200b}é·…", 6), "e??é·…");
    }

    #[test]
    fn health_lists_fail_before_warn_and_unknown() {
        let check = |name, level| Check {
            name,
            level,
            detail: String::new(),
        };
        let lines = health_lines(&[
            check("u", Level::Unknown),
            check("w", Level::Warn),
            check("p", Level::Pass),
            check("f", Level::Fail),
        ]);
        let tags: Vec<&str> = lines[1..].iter().map(|l| &l[..6]).collect();
        assert_eq!(tags, ["[FAIL]", "[WARN]", "[????]", "[PASS]"]);
    }

    #[test]
    fn failed_units_panel_ignores_unsuccessful_probe_text() {
        for text in ["", "systemctl timed out after 3s"] {
            assert_eq!(
                failed_lines(Some(&(false, text.into()))),
                ["failed units: probe failed"]
            );
        }
        assert_eq!(
            failed_lines(Some(&(true, String::new()))),
            ["failed units: none"]
        );
    }

    #[test]
    fn long_lines_truncate_with_marker() {
        let mut snap = fixture();
        snap.health = (0..30)
            .map(|i| format!("[WARN] check-{i}: detail"))
            .collect();
        let frame = render(&snap, 80, 24, false);
        assert!(frame.contains("more lines"), "{frame}");
        assert!(frame.contains("check-0"), "problems stay visible:\n{frame}");
    }

    #[test]
    fn sanitize_strips_escape_sequences() {
        assert_eq!(sanitize("a\x1b[31mb\tc"), "a [31mb c");
        let mut snap = fixture();
        snap.services = vec!["evil\x1b[2Junit".into()];
        assert!(!render(&snap, 80, 24, false).contains('\x1b'));
    }

    #[test]
    fn keys() {
        assert_eq!(action_for_byte(b'q'), Action::Quit);
        assert_eq!(action_for_byte(0x03), Action::Quit);
        assert_eq!(action_for_byte(0x1b), Action::Quit);
        assert_eq!(action_for_byte(b'r'), Action::Refresh);
        assert_eq!(action_for_byte(b'x'), Action::Ignore);
    }

    #[test]
    fn stty_size_parse() {
        assert_eq!(parse_stty_size("24 80\n"), Some((80, 24)));
        assert_eq!(parse_stty_size("0 0"), None);
        assert_eq!(parse_stty_size("garbage"), None);
    }

    #[test]
    fn empty_snapshot_renders() {
        let frame = render(&Snapshot::default(), 100, 30, false);
        assert!(frame.contains("HEALTH"));
    }
}
