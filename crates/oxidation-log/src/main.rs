use std::collections::VecDeque;
use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use oxidation_log::{
    detect_format, entry_to_json, format_entry, parse_export, parse_json_line, parse_priority,
    parse_time_arg, summarize, Entry, Filter, Format, Stats,
};

const USAGE: &str = "\
Usage: oxidation-log [OPTIONS]

  --file PATH             Read a file (- for stdin)
  --format json|export|auto
                          Set the input format for a file or stdin (default auto)
  --output text|json      Set the output format (default text)
  --unit UNIT             Match a unit or syslog identifier (repeatable)
  -p, --priority LEVEL    Keep this priority and more urgent entries
  --since TIME            Keep entries at or after TIME
  --until TIME            Keep entries at or before TIME
  --grep SUBSTRING        Match a literal (non-regex) substring in the message
  --grep-ignore-case      Make --grep case-insensitive
  -n, --lines N           Keep the last N matches (0 for all)
  --stats                 Summarize matches (incompatible with --follow)
  -f, --follow            Follow journalctl live (ignores --lines)
  --color, --no-color     Force or disable color in text output
  -h, --help              Show this help
  --version               Show the version

TIME is Unix seconds, YYYY-MM-DD, YYYY-MM-DDTHH:MM:SS[Z] (UTC), or
a relative offset such as -30m. With no input file, read piped stdin
or query the last 50 journal entries when stdin is a terminal.
";

#[derive(Default, Debug)]
struct Options {
    file: Option<OsString>,
    format: Option<Format>,
    json_output: bool,
    filter: Filter,
    lines: usize,
    /// Whether `-n`/`--lines` was supplied: explicit 0 means all entries,
    /// while an absent option defaults to the last 50 journal entries.
    lines_explicit: bool,
    stats: bool,
    follow: bool,
    color: Option<bool>,
}

#[derive(Debug)]
enum Action {
    Run(Options),
    Help,
    Version,
}

fn options() -> Result<Action, String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or_else(
        |err| -(err.duration().as_micros() as i128),
        |time| time.as_micros() as i128,
    );
    let now_us = i64::try_from(now).map_err(|_| "current time is out of range")?;
    parse_args(env::args_os().skip(1), now_us)
}

fn parse_args(mut args: impl Iterator<Item = OsString>, now_us: i64) -> Result<Action, String> {
    let mut options = Options::default();
    while let Some(arg) = args.next() {
        let name = arg
            .to_str()
            .ok_or_else(|| format!("invalid argument {arg:?}"))?;
        let mut value = || {
            args.next()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        if name == "--file" {
            options.file = Some(value()?);
            continue;
        }
        let mut string = || {
            value()?
                .into_string()
                .map_err(|_| format!("{name} requires a UTF-8 value"))
        };
        match name {
            "--format" => {
                let format = string()?;
                options.format = match format.as_str() {
                    "auto" => None,
                    "json" => Some(Format::Json),
                    "export" => Some(Format::Export),
                    _ => return Err(format!("invalid input format {format:?}")),
                };
            }
            "--output" => {
                let output = string()?;
                options.json_output = match output.as_str() {
                    "text" => false,
                    "json" => true,
                    _ => return Err(format!("invalid output format {output:?}")),
                };
            }
            "--unit" => options.filter.units.push(string()?),
            "-p" | "--priority" => options.filter.priority = Some(parse_priority(&string()?)?),
            "--since" => options.filter.since_us = Some(parse_time_arg(&string()?, now_us)?),
            "--until" => options.filter.until_us = Some(parse_time_arg(&string()?, now_us)?),
            "--grep" => {
                let pattern = string()?;
                if pattern.is_empty() {
                    return Err("--grep requires a non-empty pattern".into());
                }
                options.filter.grep = Some(pattern);
            }
            "--grep-ignore-case" => options.filter.grep_ignore_case = true,
            "-n" | "--lines" => {
                let count = string()?;
                options.lines = count
                    .parse()
                    .map_err(|_| format!("invalid line count {count:?}"))?;
                options.lines_explicit = true;
            }
            "--stats" => options.stats = true,
            "-f" | "--follow" => options.follow = true,
            "--color" => options.color = Some(true),
            "--no-color" => options.color = Some(false),
            "-h" | "--help" => return Ok(Action::Help),
            "--version" => return Ok(Action::Version),
            _ => return Err(format!("unknown argument {name:?}")),
        }
    }
    if options.follow && options.stats {
        return Err("--stats cannot be combined with --follow".into());
    }
    if options.follow && options.file.is_some() {
        return Err("--follow cannot be combined with --file".into());
    }
    if options.filter.grep_ignore_case && options.filter.grep.is_none() {
        return Err("--grep-ignore-case requires --grep".into());
    }
    Ok(Action::Run(options))
}

/// A closed reader (`| head`) is a normal way to stop, not an error.
fn finish(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}

fn main() -> ExitCode {
    let action = match options() {
        Ok(action) => action,
        Err(error) => {
            eprintln!("oxidation-log: {error}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let stdout = io::stdout();
    let result = match action {
        Action::Help => stdout.lock().write_all(USAGE.as_bytes()),
        Action::Version => writeln!(stdout.lock(), "oxidation-log {}", env!("CARGO_PKG_VERSION")),
        Action::Run(options) => run(&options, &stdout),
    };
    match finish(result) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("oxidation-log: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(options: &Options, stdout: &io::Stdout) -> io::Result<()> {
    let stdin = io::stdin();
    let color = options.color.unwrap_or_else(|| {
        stdout.is_terminal()
            && env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
            && env::var_os("TERM").is_none_or(|value| value != "dumb")
    });
    let mut stdout = stdout.lock();
    let mut tail = VecDeque::new();
    let mut stats = Stats::default();
    let mut accept = |entry| {
        if !options.filter.matches(&entry) {
            return Ok(());
        }
        if options.stats && options.lines == 0 {
            stats.record(entry);
        } else if options.follow || options.lines == 0 {
            write_entry(&mut stdout, &entry, color, options.json_output)?;
            if options.follow {
                stdout.flush()?;
            }
        } else {
            if tail.len() == options.lines {
                tail.pop_front();
            }
            tail.push_back(entry);
        }
        Ok(())
    };

    let skipped = match options.file.as_deref() {
        Some(path) if path == "-" => read_input(stdin.lock(), options.format, &mut accept)?,
        Some(path) => {
            let file = File::open(path).map_err(|error| {
                io::Error::new(error.kind(), format!("opening {path:?}: {error}"))
            })?;
            read_input(BufReader::new(file), options.format, &mut accept)?
        }
        None if options.follow || stdin.is_terminal() => read_journal(options, &mut accept)?,
        None => read_input(stdin.lock(), options.format, &mut accept)?,
    };
    if options.stats {
        if options.lines != 0 {
            stats = summarize(tail);
        }
        if options.json_output {
            writeln!(stdout, "{}", stats.to_json())?;
        } else {
            stdout.write_all(stats.to_text().as_bytes())?;
        }
    } else {
        for entry in tail {
            write_entry(&mut stdout, &entry, color, options.json_output)?;
        }
    }
    stdout.flush()?;
    if skipped != 0 {
        eprintln!("oxidation-log: skipped {skipped} malformed record(s)");
    }
    Ok(())
}

fn write_entry(out: &mut impl Write, entry: &Entry, color: bool, json: bool) -> io::Result<()> {
    let line = if json {
        entry_to_json(entry)
    } else {
        format_entry(entry, color)
    };
    writeln!(out, "{line}")
}

fn read_input(
    input: impl BufRead,
    format: Option<Format>,
    accept: &mut impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<usize> {
    if let Some(format) = format {
        return read_format(input, format, accept);
    }
    let mut input = input;
    // Leading whitespace carries no field data in either format, so
    // discard it as it is scanned: a stream of blank lines must not
    // grow a detection buffer without limit.
    let format = loop {
        let buffer = input.fill_buf()?;
        match buffer.iter().position(|byte| !byte.is_ascii_whitespace()) {
            Some(index) => {
                let format = detect_format(&buffer[index..]);
                input.consume(index);
                break format;
            }
            None if buffer.is_empty() => break detect_format(buffer),
            None => {
                let length = buffer.len();
                input.consume(length);
            }
        }
    };
    read_format(input, format, accept)
}

/// Longest JSON record accepted; longer lines are skipped without buffering them.
const MAX_RECORD_BYTES: usize = 1024 * 1024;
/// Largest export stream accepted before the input is refused.
const MAX_EXPORT_BYTES: u64 = 512 * 1024 * 1024;

/// Read one line into `line`, keeping at most `max` bytes. Returns `None` at
/// EOF, otherwise whether the line was oversized (its excess is discarded).
fn read_line_bounded(
    input: &mut impl BufRead,
    line: &mut Vec<u8>,
    max: usize,
) -> io::Result<Option<bool>> {
    let mut seen = false;
    let mut oversized = false;
    loop {
        let buffer = input.fill_buf()?;
        if buffer.is_empty() {
            return Ok(seen.then_some(oversized));
        }
        seen = true;
        let (chunk, done) = match buffer.iter().position(|&byte| byte == b'\n') {
            Some(newline) => (newline + 1, true),
            None => (buffer.len(), false),
        };
        if !oversized {
            if line.len().saturating_add(chunk) > max {
                oversized = true;
                line.clear();
            } else {
                line.extend_from_slice(&buffer[..chunk]);
            }
        }
        input.consume(chunk);
        if done {
            return Ok(Some(oversized));
        }
    }
}

fn read_format(
    mut input: impl BufRead,
    format: Format,
    accept: &mut impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<usize> {
    match format {
        Format::Json => read_json(input, accept),
        Format::Export => {
            let mut bytes = Vec::new();
            input
                .by_ref()
                .take(MAX_EXPORT_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_EXPORT_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("export input exceeds {MAX_EXPORT_BYTES} bytes"),
                ));
            }
            let (entries, skipped) = parse_export(&bytes);
            for entry in entries {
                accept(entry)?;
            }
            Ok(skipped)
        }
    }
}

fn read_json(
    mut input: impl BufRead,
    accept: &mut impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<usize> {
    let mut skipped = 0;
    let mut line = Vec::new();
    while let Some(oversized) = read_line_bounded(&mut input, &mut line, MAX_RECORD_BYTES)? {
        if oversized {
            skipped += 1;
            line.clear();
            continue;
        }
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            line.clear();
            continue;
        }
        match std::str::from_utf8(&line).ok().and_then(parse_json_line) {
            Some(entry) => accept(entry)?,
            None => skipped += 1,
        }
        line.clear();
    }
    Ok(skipped)
}

/// journalctl arguments for the journal path.
///
/// The unit filter is a disjunction (unit fields or syslog identifier,
/// bare name or `.service` form), which `-u` alone would narrow before
/// the local filter runs, so it is expressed as `+`-separated match
/// terms. That query is a superset of `Filter::matches`; the local
/// filter still makes the final decision on every entry.
fn journal_args(options: &Options) -> Vec<String> {
    let mut args: Vec<String> = ["-o", "json", "--all"].map(String::from).into();
    if options.follow {
        args.extend(["-f", "--no-pager"].map(String::from));
    } else if options.filter.grep.is_some()
        || options.filter.until_us.is_some()
        || (options.lines_explicit && options.lines == 0)
    {
        // Client-side filters (and an explicit `--lines 0`) need the
        // full stream, not a 50-entry window.
        args.extend(["--no-pager", "-n", "all"].map(String::from));
    } else {
        // Absent `--lines` defaults to the last 50; a smaller explicit
        // count still asks for 50 upstream and tails locally, so
        // upstream filtering cannot starve the requested count.
        args.extend(["--no-pager", "-n"].map(String::from));
        args.push(options.lines.max(50).to_string());
    }
    if let Some(priority) = options.filter.priority {
        args.push("-p".into());
        args.push(priority.to_string());
    }
    if let Some(since) = options.filter.since_us {
        args.push("--since".into());
        args.push(format!("@{}", since.div_euclid(1_000_000)));
    }
    let mut terms = Vec::new();
    for unit in &options.filter.units {
        for field in ["_SYSTEMD_UNIT", "UNIT", "_SYSTEMD_USER_UNIT"] {
            terms.push(format!("{field}={unit}"));
            terms.push(format!("{field}={unit}.service"));
        }
        terms.push(format!("SYSLOG_IDENTIFIER={unit}"));
    }
    for (index, term) in terms.into_iter().enumerate() {
        if index > 0 {
            args.push("+".into());
        }
        args.push(term);
    }
    args
}

/// Directories a root run may take `journalctl` from, in order —
/// the same fixed list oxidation-fw uses.
const TRUSTED_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Pin the child's `PATH` to [`TRUSTED_PATH`] for a root run so
/// journalctl's own helper lookups cannot resolve through an
/// inherited, possibly spoofed, search path. Unprivileged runs
/// inherit `PATH` unchanged.
fn pin_child_path(command: &mut Command, root: bool) {
    if root {
        command.env("PATH", TRUSTED_PATH);
    }
}

/// Effective uid is root, from `/proc/self/status`; unreadable or
/// unparsable counts as root (fail closed).
fn euid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|uids| uids.split_whitespace().nth(1))
                .is_none_or(|euid| euid == "0")
        })
        .unwrap_or(true)
}

/// The `journalctl` executable to run. Root never resolves it
/// through the inherited `PATH` — a spoofed `PATH` could redirect
/// `sudo oxidation-log` to an attacker binary — and takes the
/// first existing candidate in [`TRUSTED_DIRS`], failing closed
/// when none exists. Unprivileged runs keep the plain `PATH`
/// lookup (the integration tests' fake-journalctl route).
/// `exists` is the filesystem seam for tests.
fn journalctl_program(
    root: bool,
    exists: impl Fn(&std::path::Path) -> bool,
) -> io::Result<OsString> {
    if !root {
        return Ok(OsString::from("journalctl"));
    }
    TRUSTED_DIRS
        .iter()
        .map(|dir| std::path::PathBuf::from(dir).join("journalctl"))
        .find(|candidate| exists(candidate))
        .map(std::path::PathBuf::into_os_string)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "journalctl not found in trusted system directories ({}); \
                     refusing to resolve it from PATH as root",
                    TRUSTED_DIRS.join(", ")
                ),
            )
        })
}

fn read_journal(
    options: &Options,
    accept: &mut impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<usize> {
    let root = euid_is_root();
    let program = journalctl_program(root, |candidate| candidate.is_file())?;
    let mut command = Command::new(&program);
    pin_child_path(&mut command, root);
    command.args(journal_args(options));
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| {
            io::Error::new(error.kind(), format!("could not start journalctl: {error}"))
        })?;
    let pipe = child.stdout.take().expect("journalctl stdout is piped");
    let result = read_json(BufReader::new(pipe), accept);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    let skipped = result?;
    let status = status?;
    if !status.success() {
        return Err(io::Error::other(format!("journalctl failed ({status})")));
    }
    Ok(skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const NOW_US: i64 = 1_700_000_000_000_000;

    fn parse(args: &[&str]) -> Result<Options, String> {
        match parse_args(args.iter().map(OsString::from), NOW_US)? {
            Action::Run(options) => Ok(options),
            _ => Err("not a run action".into()),
        }
    }

    #[test]
    fn root_resolves_journalctl_from_trusted_dirs_only() {
        assert_eq!(
            journalctl_program(true, |candidate| {
                candidate == std::path::Path::new("/usr/bin/journalctl")
            })
            .unwrap(),
            OsString::from("/usr/bin/journalctl")
        );
        // No trusted candidate: fail closed, never PATH.
        let err = journalctl_program(true, |_| false).unwrap_err();
        assert!(
            err.to_string().contains("trusted system directories"),
            "{err}"
        );
        // Unprivileged: plain PATH lookup, unchanged.
        assert_eq!(
            journalctl_program(false, |_| false).unwrap(),
            OsString::from("journalctl")
        );
    }

    #[test]
    fn root_child_path_is_pinned_to_trusted_dirs() {
        assert_eq!(TRUSTED_PATH, TRUSTED_DIRS.join(":"));
        let mut root_cmd = Command::new("/usr/bin/bootc");
        pin_child_path(&mut root_cmd, true);
        assert!(root_cmd.get_envs().any(|(key, value)| {
            key == "PATH" && value.is_some_and(|value| value == TRUSTED_PATH)
        }));
        let mut user_cmd = Command::new("bootc");
        pin_child_path(&mut user_cmd, false);
        assert_eq!(user_cmd.get_envs().count(), 0, "non-root inherits PATH");
    }

    #[test]
    fn follow_and_grep_compose_with_filters() {
        let options = parse(&[
            "-f",
            "--grep",
            "Link down",
            "--grep-ignore-case",
            "--unit",
            "sshd",
            "-p",
            "warning",
            "-n",
            "5",
            "--since",
            "-30m",
        ])
        .unwrap();
        assert!(options.follow);
        assert_eq!(options.filter.grep.as_deref(), Some("Link down"));
        assert!(options.filter.grep_ignore_case);
        assert_eq!(options.filter.units, ["sshd"]);
        assert_eq!(options.filter.priority, Some(4));
        assert_eq!(options.lines, 5);
        assert_eq!(options.filter.since_us, Some(NOW_US - 30 * 60 * 1_000_000));
    }

    #[test]
    fn explicit_lines_zero_requests_all_journal_entries() {
        let absent = parse(&[]).unwrap();
        assert!(!absent.lines_explicit);
        assert!(journal_args(&absent)
            .windows(2)
            .any(|pair| pair == ["-n", "50"]));
        let zero = parse(&["--lines", "0"]).unwrap();
        assert!(zero.lines_explicit);
        assert!(journal_args(&zero)
            .windows(2)
            .any(|pair| pair == ["-n", "all"]));
        let five = parse(&["-n", "5"]).unwrap();
        assert!(journal_args(&five)
            .windows(2)
            .any(|pair| pair == ["-n", "50"]));
        let hundred = parse(&["-n", "100"]).unwrap();
        assert!(journal_args(&hundred)
            .windows(2)
            .any(|pair| pair == ["-n", "100"]));
    }

    #[test]
    fn journal_unit_query_preserves_syslog_identifier_matches() {
        let options = parse(&["--unit", "worker"]).unwrap();
        let args = journal_args(&options);
        assert!(!args.iter().any(|arg| arg == "-u"), "{args:?}");
        for term in [
            "_SYSTEMD_UNIT=worker",
            "_SYSTEMD_UNIT=worker.service",
            "UNIT=worker.service",
            "_SYSTEMD_USER_UNIT=worker",
            "SYSLOG_IDENTIFIER=worker",
            "+",
        ] {
            assert!(args.iter().any(|arg| arg == term), "{term} in {args:?}");
        }
        // The upstream window is preserved; this is not a full scan.
        assert!(args.windows(2).any(|pair| pair == ["-n", "50"]));
        // An entry matching only by identifier passes the local filter.
        let entry = Entry {
            unit: Some("container.service".into()),
            identifier: Some("worker".into()),
            ..Entry::default()
        };
        assert!(options.filter.matches(&entry));
    }

    #[test]
    fn auto_format_detection_discards_leading_whitespace() {
        let collect = |bytes: Vec<u8>| {
            let mut entries = Vec::new();
            let skipped = read_input(
                BufReader::with_capacity(64, Cursor::new(bytes)),
                None,
                &mut |entry| {
                    entries.push(entry);
                    Ok(())
                },
            )
            .unwrap();
            (entries, skipped)
        };
        let mut json = b"\n".repeat(100_000);
        json.extend_from_slice(b"  {\"MESSAGE\":\"hi\"}\n");
        let (entries, skipped) = collect(json);
        assert_eq!(skipped, 0);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].message, "hi");

        let (entries, skipped) = collect(b" \t\n\nMESSAGE=exported\n\n".to_vec());
        assert_eq!(skipped, 0);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].message, "exported");

        let (entries, skipped) = collect(b" \n\t\n".repeat(10_000));
        assert_eq!((entries.len(), skipped), (0, 0));
    }

    #[test]
    fn grep_rejects_empty_and_orphan_ignore_case() {
        assert!(parse(&["--grep", ""]).is_err());
        assert!(parse(&["--grep"]).is_err());
        assert!(parse(&["--grep-ignore-case"]).is_err());
        assert!(parse(&["--follow", "--file", "x"]).is_err());
    }

    #[test]
    fn time_bounds_are_validated() {
        for good in ["2024-02-29", "2024-02-29T01:02:03Z", "-1h", "1700000000"] {
            assert!(parse(&["--since", good]).is_ok(), "{good}");
            assert!(parse(&["--until", good]).is_ok(), "{good}");
        }
        for bad in [
            "",
            " ",
            "\n",
            "-30m\n",
            "2024-02-29\0",
            "x\x1b[0m",
            "$(reboot)",
            "yesterday; ls",
        ] {
            assert!(parse(&["--since", bad]).is_err(), "{bad:?}");
            assert!(parse(&["--until", bad]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn broken_pipe_is_a_clean_exit() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let result = write_entry(&mut Closed, &Entry::default(), false, false);
        assert!(result.is_err());
        assert!(finish(result).is_ok());
        assert!(finish(Err(io::ErrorKind::PermissionDenied.into())).is_err());
    }

    fn read_all(bytes: &[u8]) -> (Vec<Entry>, usize) {
        let mut entries = Vec::new();
        let skipped = read_json(Cursor::new(bytes), &mut |entry| {
            entries.push(entry);
            Ok(())
        })
        .unwrap();
        (entries, skipped)
    }

    #[test]
    fn oversized_json_record_is_skipped_and_neighbours_survive() {
        let mut input = b"{\"MESSAGE\":\"before\"}\n".to_vec();
        input.extend_from_slice(b"{\"MESSAGE\":\"");
        input.extend(std::iter::repeat_n(b'x', MAX_RECORD_BYTES + 10));
        input.extend_from_slice(b"\"}\n{\"MESSAGE\":\"after\"}\n");
        let (entries, skipped) = read_all(&input);
        assert_eq!(skipped, 1);
        let messages: Vec<_> = entries.iter().map(|e| e.message.as_str()).collect();
        assert_eq!(messages, ["before", "after"]);
    }

    #[test]
    fn oversized_unterminated_final_record_is_skipped() {
        let input = vec![b'{'; MAX_RECORD_BYTES + 1];
        assert_eq!(read_all(&input), (Vec::new(), 1));
    }

    #[test]
    fn bounded_reader_handles_exact_limit_blank_and_unterminated_lines() {
        let mut line = Vec::new();
        let mut input = Cursor::new(b"abcd\n\nxy".to_vec());
        assert_eq!(
            read_line_bounded(&mut input, &mut line, 5).unwrap(),
            Some(false)
        );
        assert_eq!(line, b"abcd\n");
        line.clear();
        assert_eq!(
            read_line_bounded(&mut input, &mut line, 5).unwrap(),
            Some(false)
        );
        assert_eq!(line, b"\n");
        line.clear();
        assert_eq!(
            read_line_bounded(&mut input, &mut line, 5).unwrap(),
            Some(false)
        );
        assert_eq!(line, b"xy");
        line.clear();
        assert_eq!(read_line_bounded(&mut input, &mut line, 5).unwrap(), None);
        // A line one byte over the limit is flagged, not buffered.
        let mut input = Cursor::new(b"abcdef\nok\n".to_vec());
        assert_eq!(
            read_line_bounded(&mut input, &mut line, 5).unwrap(),
            Some(true)
        );
        assert!(line.is_empty());
        assert_eq!(
            read_line_bounded(&mut input, &mut line, 5).unwrap(),
            Some(false)
        );
        assert_eq!(line, b"ok\n");
    }
}
