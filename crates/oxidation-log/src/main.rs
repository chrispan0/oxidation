use std::collections::VecDeque;
use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Cursor, IsTerminal, Read, Write};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use oxidation_log::{
    detect_format, entry_to_json, format_entry, parse_export, parse_json_line, parse_priority,
    parse_time_arg, Entry, Filter, Format,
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
  --grep SUBSTRING        Match a case-sensitive substring in the message
  -n, --lines N           Keep the last N matches (0 for all)
  -f, --follow            Follow journalctl live (ignores --lines)
  --color, --no-color     Force or disable color in text output
  -h, --help              Show this help
  --version               Show the version

TIME is Unix seconds, YYYY-MM-DD, YYYY-MM-DDTHH:MM:SS[Z] (UTC), or
a relative offset such as -30m. With no input file, read piped stdin
or query the last 50 journal entries when stdin is a terminal.
";

#[derive(Default)]
struct Options {
    file: Option<OsString>,
    format: Option<Format>,
    json_output: bool,
    filter: Filter,
    lines: usize,
    follow: bool,
    color: Option<bool>,
}

enum Action {
    Run(Options),
    Help,
    Version,
}

fn options() -> Result<Action, String> {
    let mut options = Options::default();
    let mut args = env::args_os().skip(1);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or_else(
        |err| -(err.duration().as_micros() as i128),
        |time| time.as_micros() as i128,
    );
    let now_us = i64::try_from(now).map_err(|_| "current time is out of range")?;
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
            "--grep" => options.filter.grep = Some(string()?),
            "-n" | "--lines" => {
                let count = string()?;
                options.lines = count
                    .parse()
                    .map_err(|_| format!("invalid line count {count:?}"))?;
            }
            "-f" | "--follow" => options.follow = true,
            "--color" => options.color = Some(true),
            "--no-color" => options.color = Some(false),
            "-h" | "--help" => return Ok(Action::Help),
            "--version" => return Ok(Action::Version),
            _ => return Err(format!("unknown argument {name:?}")),
        }
    }
    if options.follow && options.file.is_some() {
        return Err("--follow cannot be combined with --file".into());
    }
    Ok(Action::Run(options))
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
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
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
    let mut accept = |entry| {
        if !options.filter.matches(&entry) {
            return Ok(());
        }
        if options.follow || options.lines == 0 {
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
    for entry in tail {
        write_entry(&mut stdout, &entry, color, options.json_output)?;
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
    let mut prefix = Vec::new();
    let format = loop {
        let buffer = input.fill_buf()?;
        if buffer.is_empty() || buffer.iter().any(|byte| !byte.is_ascii_whitespace()) {
            break detect_format(buffer);
        }
        prefix.extend_from_slice(buffer);
        let length = buffer.len();
        input.consume(length);
    };
    read_format(Cursor::new(prefix).chain(input), format, accept)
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
            input.read_to_end(&mut bytes)?;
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
    while input.read_until(b'\n', &mut line)? != 0 {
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

fn read_journal(
    options: &Options,
    accept: &mut impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<usize> {
    let mut command = Command::new("journalctl");
    command.args(["-o", "json", "--all"]);
    if options.follow {
        command.args(["-f", "--no-pager"]);
    } else if options.filter.grep.is_some() || options.filter.until_us.is_some() {
        // Client-side filters need the full stream, not a 50-entry window.
        command.args(["--no-pager", "-n", "all"]);
    } else {
        let lines = options.lines.max(50).to_string();
        command.args(["--no-pager", "-n", &lines]);
    }
    for unit in &options.filter.units {
        command.arg("-u").arg(unit);
    }
    if let Some(priority) = options.filter.priority {
        command.arg("-p").arg(priority.to_string());
    }
    if let Some(since) = options.filter.since_us {
        command
            .arg("--since")
            .arg(format!("@{}", since.div_euclid(1_000_000)));
    }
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
