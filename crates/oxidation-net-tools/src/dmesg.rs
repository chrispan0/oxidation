//! `dmesg`: kernel ring buffer from `/dev/kmsg`, util-linux
//! shaped. Records are `prio,seq,timestamp_usec,flags;message`
//! with optional ` KEY=value` dictionary lines, which are not
//! printed (same as util-linux without `--decode` detail).
//! Default output is `[seconds.microseconds] message`; `-t`
//! drops the timestamp, `-T` prints wall-clock time (UTC: the
//! guest ships no timezone database, a named divergence from
//! util-linux local time), `-l`/`-f` filter by level/facility,
//! `-k`/`-u` select kernel/userspace records, `-x` prefixes
//! the decoded facility/level, `-r` prints records raw and
//! `-w` follows new records.
//!
//! There is deliberately no `/proc/kmsg` fallback: reading it
//! consumes records, stealing them from whatever logger owns
//! it. Clearing the buffer, setting the console level and the
//! syslog(2) source are refused by name. When the kernel
//! restricts the buffer (`kernel.dmesg_restrict=1`, the Pure
//! CIS baseline) an unprivileged admin gets a precise refusal
//! naming the restriction instead of a bare errno; this binary
//! carries no setuid bit and no file capabilities by design,
//! so making `dmesg` work for the admin is an operator policy
//! decision (root/sudo, or relaxing the sysctl), not something
//! the tool can grant itself. The Pure SELinux policy already
//! allows every domain to read `dev_t` character devices, and
//! `/dev/kmsg` carries that label, so SELinux is not the gate.

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::os::fd::AsFd;
use std::time::Duration;

use nix::fcntl::{fcntl, FcntlArg, OFlag};

const USAGE: &str = "Usage: dmesg [-t|-T] [-k|-u] [-l level,...] [-f facility,...] [-x] [-r] [-w]\n\nPrint the kernel ring buffer from /dev/kmsg.\n-t no timestamps, -T wall-clock timestamps (UTC), -k kernel\nrecords only, -u userspace records only, -l restrict to\nlevels (emerg,alert,crit,err,warning,notice,info,debug),\n-f restrict to facilities (kern,user,daemon,...), -x decode\nfacility/level prefix, -r raw records, -w follow new records.\n";

const LEVELS: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];
const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "security", "console", "cron2", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    pub facility: u32,
    pub level: u32,
    pub seq: u64,
    pub timestamp_usec: u64,
    pub message: String,
}

/// Decode the `\xNN` escapes the kernel uses for non-printable
/// bytes in a kmsg message. Anything else is copied verbatim.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'x'
            && (bytes[i + 2] as char).is_ascii_hexdigit()
            && (bytes[i + 3] as char).is_ascii_hexdigit()
        {
            let hex = &text[i + 2..i + 4];
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                out.push(value);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse one `/dev/kmsg` record. Dictionary continuation lines
/// (starting with a space) are dropped; a literal newline can
/// only separate them, because newlines inside the message are
/// `\x0a`-escaped by the kernel.
pub fn parse_record(raw: &[u8]) -> Option<Record> {
    let text = String::from_utf8_lossy(raw);
    let (header, rest) = text.split_once(';')?;
    let mut fields = header.split(',');
    let prio: u32 = fields.next()?.trim().parse().ok()?;
    let seq: u64 = fields.next()?.trim().parse().ok()?;
    let timestamp_usec: u64 = fields.next()?.trim().parse().ok()?;
    let message = rest.lines().next().unwrap_or("");
    Some(Record {
        facility: prio / 8,
        level: prio % 8,
        seq,
        timestamp_usec,
        message: unescape(message),
    })
}

/// Split one read into records. The kernel returns exactly
/// one record per `/dev/kmsg` read, but splitting anyway
/// means a coalesced read can never silently drop records:
/// a new record starts at a line whose header parses as
/// `prio,seq,timestamp,...;`, dictionary lines start with a
/// space and stay attached to their record.
pub fn split_records(raw: &[u8]) -> Vec<&[u8]> {
    let mut records = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\n' && i + 1 < raw.len() {
            let rest = &raw[i + 1..];
            let line_end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
            if parse_record(&rest[..line_end]).is_some() {
                records.push(&raw[start..=i]);
                start = i + 1;
            }
        }
        i += 1;
    }
    if start < raw.len() {
        records.push(&raw[start..]);
    }
    records
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimeMode {
    Boot,
    None,
    Wall,
}

pub struct Options {
    time: TimeMode,
    kernel_only: bool,
    user_only: bool,
    levels: Option<Vec<u32>>,
    facilities: Option<Vec<u32>>,
    decode: bool,
    raw: bool,
    follow: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            time: TimeMode::Boot,
            kernel_only: false,
            user_only: false,
            levels: None,
            facilities: None,
            decode: false,
            raw: false,
            follow: false,
        }
    }
}

impl Options {
    fn accepts(&self, record: &Record) -> bool {
        if self.kernel_only && record.facility == 1 {
            return false;
        }
        if self.user_only && record.facility != 1 {
            return false;
        }
        if let Some(levels) = &self.levels {
            if !levels.contains(&record.level) {
                return false;
            }
        }
        if let Some(facilities) = &self.facilities {
            if !facilities.contains(&record.facility) {
                return false;
            }
        }
        true
    }
}

/// Civil date/time from Unix epoch seconds (UTC), Howard
/// Hinnant's days-from-civil inverse. No timezone database is
/// shipped in the guest, so `-T` is UTC by design.
fn civil_utc(epoch_secs: i64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let days = epoch_secs.div_euclid(86_400);
    let secs = epoch_secs.rem_euclid(86_400);
    // 1970-01-01 was a Thursday; index 0 = Sunday.
    let weekday = (days + 4).rem_euclid(7) as usize;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (
        year,
        month,
        day,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
        weekday,
    )
}

fn render(record: &Record, options: &Options, boot_epoch: i64) -> String {
    let mut out = String::new();
    if options.decode {
        let facility = FACILITIES
            .get(record.facility as usize)
            .copied()
            .unwrap_or("unknown");
        let level = LEVELS
            .get(record.level as usize)
            .copied()
            .unwrap_or("unknown");
        out.push_str(&format!("{facility:<6}:{level:<6}: "));
    }
    match options.time {
        TimeMode::Boot => {
            let secs = record.timestamp_usec as f64 / 1_000_000.0;
            out.push_str(&format!("[{secs:12.6}] "));
        }
        TimeMode::None => {}
        TimeMode::Wall => {
            let epoch = boot_epoch + (record.timestamp_usec / 1_000_000) as i64;
            let (year, month, day, hour, minute, second, weekday) = civil_utc(epoch);
            const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
            const MONTHS: [&str; 12] = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            out.push_str(&format!(
                "[{} {} {:2} {:02}:{:02}:{:02} {}] ",
                DAYS[weekday],
                MONTHS[(month - 1) as usize],
                day,
                hour,
                minute,
                second,
                year
            ));
        }
    }
    out.push_str(&record.message);
    out.push('\n');
    out
}

fn parse_name_list(
    value: &str,
    names: &[&str],
    aliases: &[(&str, u32)],
    kind: &str,
) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    for item in value.split(',') {
        let item = item.trim();
        if let Some(index) = names.iter().position(|name| *name == item) {
            out.push(index as u32);
        } else if let Some((_, number)) = aliases.iter().find(|(alias, _)| *alias == item) {
            out.push(*number);
        } else if let Ok(number) = item.parse::<u32>() {
            if (number as usize) < names.len() {
                out.push(number);
            } else {
                return Err(format!(
                    "dmesg: {kind} number {number} is out of range (0-{})",
                    names.len() - 1
                ));
            }
        } else {
            return Err(format!(
                "dmesg: unknown {kind} '{item}'; expected one of {} or a number",
                names.join(",")
            ));
        }
    }
    if out.is_empty() {
        return Err(format!("dmesg: empty {kind} list"));
    }
    Ok(out)
}

fn refuse(message: &str) -> i32 {
    eprintln!("{message}");
    2
}

fn parse_args(args: &[String]) -> Result<Options, i32> {
    let mut options = Options::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        // Long options with =value, and short options with the
        // value attached (-lerr) or in the next argument.
        let (name, attached): (&str, Option<String>) = if let Some((n, v)) = arg.split_once('=') {
            (n, Some(v.to_string()))
        } else if arg.len() > 2
            && arg.starts_with('-')
            && !arg.starts_with("--")
            && matches!(&arg[1..2], "l" | "f")
        {
            (&arg[..2], Some(arg[2..].to_string()))
        } else {
            (arg.as_str(), None)
        };
        let mut take_value = |options_name: &str| -> Result<String, i32> {
            if let Some(value) = &attached {
                return Ok(value.clone());
            }
            i += 1;
            args.get(i).cloned().ok_or_else(|| {
                eprintln!("dmesg: {options_name} needs a value");
                2
            })
        };
        match name {
            "-t" | "--notime" => options.time = TimeMode::None,
            "-T" | "--ctime" => options.time = TimeMode::Wall,
            "-k" | "--kernel" => options.kernel_only = true,
            "-u" | "--userspace" => options.user_only = true,
            "-x" | "--decode" => options.decode = true,
            "-r" | "--raw" => options.raw = true,
            "-w" | "--follow" => options.follow = true,
            "-l" | "--level" => {
                let value = take_value("-l")?;
                options.levels = Some(
                    parse_name_list(
                        &value,
                        &LEVELS,
                        &[("warn", 4), ("error", 3), ("panic", 0)],
                        "level",
                    )
                    .map_err(|message| refuse(&message))?,
                );
            }
            "-f" | "--facility" => {
                let value = take_value("-f")?;
                options.facilities = Some(
                    parse_name_list(&value, &FACILITIES, &[], "facility")
                        .map_err(|message| refuse(&message))?,
                );
            }
            "--help" => {
                print!("{USAGE}");
                return Err(0);
            }
            "-C" | "--clear" | "-c" | "--read-clear" => {
                return Err(refuse(
                    "dmesg: clearing the kernel ring buffer is not supported; \
                     the buffer is evidence, and this tool only reads it",
                ));
            }
            "-n" | "--console-level" => {
                return Err(refuse(
                    "dmesg: setting the console log level is not supported; \
                     it changes what every console shows and needs privilege",
                ));
            }
            "-D" | "--console-off" | "-E" | "--console-on" => {
                return Err(refuse(
                    "dmesg: toggling console logging is not supported; \
                     it changes what every console shows and needs privilege",
                ));
            }
            "-S" | "--syslog" => {
                return Err(refuse(
                    "dmesg: the syslog(2) source is not supported; \
                     /dev/kmsg is the only source this tool reads",
                ));
            }
            "-F" | "--file" => {
                return Err(refuse(
                    "dmesg: reading a syslog file (-F) is not supported; \
                     this tool reads the live kernel buffer only",
                ));
            }
            "-s" | "--buffer-size" => {
                return Err(refuse(
                    "dmesg: -s (buffer size) is not supported; records are \
                     streamed from /dev/kmsg, so there is no buffer to size",
                ));
            }
            "-d" | "--show-delta" | "-e" | "--reltime" | "-H" | "--human" => {
                return Err(refuse(&format!(
                    "dmesg: {name} (relative/human timestamps) is not supported; \
                     use -t, the default boot timestamps, or -T"
                )));
            }
            "--since" | "--until" | "--time-format" => {
                return Err(refuse(&format!(
                    "dmesg: {name} is not supported; filter the output with grep instead"
                )));
            }
            "-L" | "--color" | "--colour" => {
                return Err(refuse(
                    "dmesg: colour output is not supported; this tool never colours",
                ));
            }
            other if other.starts_with('-') && other.len() > 2 && !other.starts_with("--") => {
                // Combined short flags, e.g. -Tx or -kw. A flag
                // taking a value (-l/-f) ends the combination.
                let flags: Vec<char> = other[1..].chars().collect();
                let mut j = 0;
                while j < flags.len() {
                    match flags[j] {
                        't' => options.time = TimeMode::None,
                        'T' => options.time = TimeMode::Wall,
                        'k' => options.kernel_only = true,
                        'u' => options.user_only = true,
                        'x' => options.decode = true,
                        'r' => options.raw = true,
                        'w' => options.follow = true,
                        'l' | 'f' => {
                            let rest: String = flags[j + 1..].iter().collect();
                            let value = if rest.is_empty() {
                                i += 1;
                                match args.get(i) {
                                    Some(value) => value.clone(),
                                    None => {
                                        eprintln!("dmesg: -{} needs a value", flags[j]);
                                        return Err(2);
                                    }
                                }
                            } else {
                                rest
                            };
                            if flags[j] == 'l' {
                                options.levels = Some(
                                    parse_name_list(
                                        &value,
                                        &LEVELS,
                                        &[("warn", 4), ("error", 3), ("panic", 0)],
                                        "level",
                                    )
                                    .map_err(|message| refuse(&message))?,
                                );
                            } else {
                                options.facilities = Some(
                                    parse_name_list(&value, &FACILITIES, &[], "facility")
                                        .map_err(|message| refuse(&message))?,
                                );
                            }
                            j = flags.len();
                            continue;
                        }
                        flag => {
                            eprintln!("dmesg: unsupported option '-{flag}'");
                            eprint!("{USAGE}");
                            return Err(2);
                        }
                    }
                    j += 1;
                }
            }
            other => {
                eprintln!("dmesg: unsupported option '{other}'");
                eprint!("{USAGE}");
                return Err(2);
            }
        }
        i += 1;
    }
    Ok(options)
}

fn boot_epoch() -> i64 {
    // /proc/stat "btime <epoch>" is when the kernel booted;
    // kmsg timestamps are microseconds since boot.
    if let Ok(text) = std::fs::read_to_string("/proc/stat") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("btime ") {
                if let Ok(value) = rest.trim().parse::<i64>() {
                    return value;
                }
            }
        }
    }
    0
}

fn open_kmsg() -> Result<File, i32> {
    match File::open("/dev/kmsg") {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let restrict = std::fs::read_to_string("/proc/sys/kernel/dmesg_restrict")
                .map(|text| text.trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            eprintln!(
                "dmesg: cannot read the kernel ring buffer: {error}. \
                 /dev/kmsg is restricted to users with CAP_SYSLOG \
                 (kernel.dmesg_restrict={restrict}); this tool carries no \
                 setuid bit or file capabilities by design, so run it as \
                 root or through sudo if available, or have the operator \
                 relax the restriction."
            );
            Err(1)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            eprintln!(
                "dmesg: /dev/kmsg does not exist on this system, so the \
                 kernel log cannot be shown. There is no safe fallback: \
                 reading /proc/kmsg would consume records belonging to \
                 the system logger."
            );
            Err(1)
        }
        Err(error) => {
            eprintln!("dmesg: cannot open /dev/kmsg: {error}");
            Err(1)
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let options = match parse_args(args) {
        Ok(options) => options,
        Err(code) => return code,
    };
    let mut file = match open_kmsg() {
        Ok(file) => file,
        Err(code) => return code,
    };
    // Non-blocking drain: read until EAGAIN, then stop (or, with
    // -w, wait and keep reading). A blocking read would hang
    // forever once caught up, which is how a plain `cat
    // /dev/kmsg` behaves and not what dmesg does.
    let flags = match fcntl(file.as_fd(), FcntlArg::F_GETFL) {
        Ok(flags) => OFlag::from_bits_truncate(flags),
        Err(error) => {
            eprintln!("dmesg: cannot read /dev/kmsg flags: {error}");
            return 1;
        }
    };
    if let Err(error) = fcntl(file.as_fd(), FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)) {
        eprintln!("dmesg: cannot set /dev/kmsg non-blocking: {error}");
        return 1;
    }
    let boot = if options.time == TimeMode::Wall {
        boot_epoch()
    } else {
        0
    };
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut buffer = [0u8; 16_384];
    let mut lost_reported = false;
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                let raw = &buffer[..count];
                if options.raw {
                    if out.write_all(raw).is_err() {
                        return 0; // downstream closed (head, grep -q)
                    }
                    if !raw.ends_with(b"\n") && out.write_all(b"\n").is_err() {
                        return 0;
                    }
                    continue;
                }
                for chunk in split_records(raw) {
                    if let Some(record) = parse_record(chunk) {
                        if options.accepts(&record)
                            && out
                                .write_all(render(&record, &options, boot).as_bytes())
                                .is_err()
                        {
                            return 0;
                        }
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if options.follow {
                    if out.flush().is_err() {
                        return 0;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                } else {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.raw_os_error() == Some(32) => {
                // EPIPE from the kernel: records were overwritten
                // in the ring before we read them. Say so once,
                // then keep going from the oldest surviving record.
                if !lost_reported {
                    eprintln!(
                        "dmesg: some kernel records were overwritten in the \
                         ring buffer before they could be read"
                    );
                    lost_reported = true;
                }
                continue;
            }
            Err(error) => {
                eprintln!("dmesg: cannot read /dev/kmsg: {error}");
                return 1;
            }
        }
    }
    if out.flush().is_err() {
        return 0;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic records in the exact /dev/kmsg wire format,
    // including a dictionary continuation line and an escaped
    // byte, because the BITSoc reference buffer is restricted
    // (kernel.dmesg_restrict=1) and cannot be read unprivileged
    // for a live differential.
    const BOOT: &[u8] = b"6,0,0,-;Linux version 6.12.0 (builder@oxidation) #1 SMP\n";
    const WARN: &[u8] = b"4,41,12345678,-;EXT4-fs (vda2): warning: mounting unchecked fs\n";
    const USER: &[u8] = b"14,42,13000000,-;systemd[1]: Started user session\n";
    const DICT: &[u8] = b"6,43,14000000,-;pci 0000:00:02.0: [8086:1234] type 00 class 0x030000\n SUBSYSTEM=pci\n DEVICE=+pci:0000:00:02.0\n";
    const ESCAPED: &[u8] = b"3,44,15000000,-;bad\\x07bell and \\x1b[31mred\\x1b[0m\n";

    #[test]
    fn parses_header_and_message() {
        let record = parse_record(BOOT).unwrap();
        assert_eq!(record.facility, 0);
        assert_eq!(record.level, 6);
        assert_eq!(record.seq, 0);
        assert_eq!(record.timestamp_usec, 0);
        assert!(record.message.starts_with("Linux version"));
        let user = parse_record(USER).unwrap();
        assert_eq!((user.facility, user.level), (1, 6));
    }

    #[test]
    fn drops_dictionary_lines_and_unescapes() {
        let record = parse_record(DICT).unwrap();
        assert_eq!(
            record.message,
            "pci 0000:00:02.0: [8086:1234] type 00 class 0x030000"
        );
        let record = parse_record(ESCAPED).unwrap();
        assert_eq!(record.message, "bad\u{7}bell and \u{1b}[31mred\u{1b}[0m");
    }

    #[test]
    fn renders_boot_notime_and_decode() {
        let options = Options::default();
        let record = parse_record(WARN).unwrap();
        assert_eq!(
            render(&record, &options, 0),
            "[   12.345678] EXT4-fs (vda2): warning: mounting unchecked fs\n"
        );
        let mut options = Options {
            time: TimeMode::None,
            decode: true,
            ..Options::default()
        };
        assert_eq!(
            render(&record, &options, 0),
            "kern  :warning: EXT4-fs (vda2): warning: mounting unchecked fs\n"
        );
        options.decode = false;
        assert!(render(&record, &options, 0).starts_with("EXT4-fs"));
    }

    #[test]
    fn renders_wall_clock_utc() {
        // Boot epoch 2026-12-29 19:55:29 UTC is 1798574129;
        // a record 12.345678s after boot lands in the same
        // minute. Weekday checked against the calendar:
        // 2026-12-29 is a Tuesday.
        let options = Options {
            time: TimeMode::Wall,
            ..Options::default()
        };
        let record = parse_record(WARN).unwrap();
        assert_eq!(
            render(&record, &options, 1_798_574_129),
            "[Tue Dec 29 19:55:41 2026] EXT4-fs (vda2): warning: mounting unchecked fs\n"
        );
    }

    #[test]
    fn level_and_facility_filters() {
        let warn = parse_record(WARN).unwrap();
        let user = parse_record(USER).unwrap();
        let mut options = Options {
            levels: Some(vec![3, 4]),
            ..Options::default()
        };
        assert!(options.accepts(&warn));
        assert!(!options.accepts(&user));
        options = Options {
            kernel_only: true,
            ..Options::default()
        };
        assert!(options.accepts(&warn));
        assert!(!options.accepts(&user));
        options = Options {
            user_only: true,
            ..Options::default()
        };
        assert!(!options.accepts(&warn));
        assert!(options.accepts(&user));
    }

    #[test]
    fn splits_coalesced_records_keeping_dictionary_lines() {
        let mut raw = Vec::new();
        raw.extend_from_slice(BOOT);
        raw.extend_from_slice(DICT);
        raw.extend_from_slice(USER);
        let records = split_records(&raw);
        assert_eq!(records.len(), 3);
        assert_eq!(parse_record(records[1]).unwrap().seq, 43);
        assert_eq!(split_records(BOOT).len(), 1);
    }

    #[test]
    fn name_lists_accept_names_aliases_and_numbers() {
        assert_eq!(
            parse_name_list("err,warn,6", &LEVELS, &[("warn", 4)], "level").unwrap(),
            vec![3, 4, 6]
        );
        assert!(parse_name_list("bogus", &LEVELS, &[], "level").is_err());
        assert!(parse_name_list("9", &LEVELS, &[], "level").is_err());
        assert_eq!(
            parse_name_list("kern,daemon", &FACILITIES, &[], "facility").unwrap(),
            vec![0, 3]
        );
    }
}
