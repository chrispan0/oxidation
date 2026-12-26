//! oxidation-update: staged-reboot window policy (std-only).
//!
//! A staged bootc deployment only becomes the running system after a
//! reboot. This crate decides *whether now is an acceptable moment* for
//! that reboot, shared by `oxidation-agent` (which evaluates and reports)
//! and `oxpkg reboot-window` (which, as root with `--apply`, actuates).
//!
//! Safety defaults, in order:
//!   * `auto_update` and `auto_reboot` default to **false** in this
//!     crate. The shipped image stages in the background
//!     (`auto_update=true`) but reboot is the user's choice
//!     (`auto_reboot=false`, timer disabled); a missing, empty, or
//!     invalid config therefore fails closed and nothing stages or
//!     reboots. Even then, rebooting needs an explicit apply flag to
//!     [`act`] from the caller.
//!   * Every probe failure (clock, bootc, health) fails closed: the
//!     decision is to defer, never to reboot.
//!   * The reboot must fall inside the configured local-time window
//!     (which may wrap midnight) on an allowed weekday, must not be
//!     covered by an operator deferral, and must pass the health gate.
//!
//! Clock, bootc probe, health gate, and rebooter are traits so unit
//! tests drive the whole policy with fakes; no test touches a real
//! clock, bootc, systemctl, or reboot.

mod exec;

pub use exec::run_bounded;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Wall-clock cap for every probe/gate/reboot subprocess. These are
/// quick local queries; a child that outlives this is treated as failed
/// (and every failure here fails closed).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default config location on an Oxidation host. A missing file is not
/// an error: it means the crate defaults, i.e. auto-update and
/// auto-reboot disabled (fail closed). The shipped image provides the
/// file with both enabled; deleting it is an opt-out, not a default-on.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/oxidation/update.conf";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    /// `date +%u` numbering: Monday = 1 .. Sunday = 7.
    pub fn from_u32(n: u32) -> Option<Self> {
        Some(match n {
            1 => Self::Mon,
            2 => Self::Tue,
            3 => Self::Wed,
            4 => Self::Thu,
            5 => Self::Fri,
            6 => Self::Sat,
            7 => Self::Sun,
            _ => return None,
        })
    }

    fn index(self) -> usize {
        match self {
            Self::Mon => 0,
            Self::Tue => 1,
            Self::Wed => 2,
            Self::Thu => 3,
            Self::Fri => 4,
            Self::Sat => 5,
            Self::Sun => 6,
        }
    }

    fn next(self) -> Self {
        Self::from_u32((self.index() + 1) as u32 % 7 + 1).unwrap_or(Self::Mon)
    }

    fn prev(self) -> Self {
        Self::from_u32((self.index() + 6) as u32 % 7 + 1).unwrap_or(Self::Mon)
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text.trim().to_ascii_lowercase().as_str() {
            "mon" | "monday" => Self::Mon,
            "tue" | "tues" | "tuesday" => Self::Tue,
            "wed" | "wednesday" => Self::Wed,
            "thu" | "thur" | "thurs" | "thursday" => Self::Thu,
            "fri" | "friday" => Self::Fri,
            "sat" | "saturday" => Self::Sat,
            "sun" | "sunday" => Self::Sun,
            _ => return None,
        })
    }
}

/// One clock reading: local weekday + minute of day for the window
/// check, unix seconds for deferral expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockReading {
    pub weekday: Weekday,
    pub minute_of_day: u16,
    pub unix_secs: i64,
}

pub trait Clock {
    fn now(&self) -> Result<ClockReading, String>;
}

/// Real clock. std has no local-time API and unsafe libc calls are
/// denied workspace-wide, so shell out to `date` (coreutils, always on
/// an EL10 host); that also gets timezone/DST right via /etc/localtime.
/// Absolute path: a PATH-resolved `date` must not decide when a root
/// process reboots. Any failure is an error, and errors fail closed in
/// [`evaluate`].
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Result<ClockReading, String> {
        let output = run_bounded(Path::new("/usr/bin/date"), &["+%u %H %M %s"], PROBE_TIMEOUT)?;
        if !output.status.success() {
            return Err(format!("date failed ({})", output.status));
        }
        parse_date_output(&String::from_utf8_lossy(&output.stdout))
    }
}

fn parse_date_output(text: &str) -> Result<ClockReading, String> {
    let fields: Vec<&str> = text.split_whitespace().collect();
    let [weekday, hour, minute, unix] = fields[..] else {
        return Err(format!("unexpected date output: {text:?}"));
    };
    let weekday = weekday
        .parse::<u32>()
        .ok()
        .and_then(Weekday::from_u32)
        .ok_or_else(|| format!("bad weekday in date output: {text:?}"))?;
    let hour: u16 = hour
        .parse()
        .map_err(|_| format!("bad hour in date output: {text:?}"))?;
    let minute: u16 = minute
        .parse()
        .map_err(|_| format!("bad minute in date output: {text:?}"))?;
    if hour > 23 || minute > 59 {
        return Err(format!("time out of range in date output: {text:?}"));
    }
    let unix_secs: i64 = unix
        .parse()
        .map_err(|_| format!("bad epoch in date output: {text:?}"))?;
    Ok(ClockReading {
        weekday,
        minute_of_day: hour * 60 + minute,
        unix_secs,
    })
}

/// Fixed clock for tests and previews.
pub struct FakeClock(pub ClockReading);

impl Clock for FakeClock {
    fn now(&self) -> Result<ClockReading, String> {
        Ok(self.0)
    }
}

/// A local-time window in which an automatic reboot may happen.
/// `days` are the weekdays the window *starts* on, which matters when
/// the window wraps midnight: 23:00-01:00 on `fri` covers Friday 23:30
/// and Saturday 00:30, but not Saturday 23:30.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebootWindow {
    pub start_minute: u16,
    pub end_minute: u16,
    pub days: [bool; 7],
}

impl RebootWindow {
    pub fn contains(&self, reading: &ClockReading) -> bool {
        let minute = reading.minute_of_day;
        if self.start_minute < self.end_minute {
            self.days[reading.weekday.index()]
                && minute >= self.start_minute
                && minute < self.end_minute
        } else {
            // Wrapping window: the after-midnight part belongs to the
            // previous weekday's window.
            (minute >= self.start_minute && self.days[reading.weekday.index()])
                || (minute < self.end_minute && self.days[reading.weekday.prev().index()])
        }
    }

    /// Minutes until the window next opens (0 if currently inside).
    /// Bounded scan over the coming week; a window with at least one
    /// allowed day always opens within 7 days.
    pub fn minutes_until_open(&self, reading: &ClockReading) -> u32 {
        if self.contains(reading) {
            return 0;
        }
        let mut weekday = reading.weekday;
        for day_offset in 0..8u32 {
            if self.days[weekday.index()] {
                let start = day_offset * 1440 + u32::from(self.start_minute);
                let now = u32::from(reading.minute_of_day);
                if start > now {
                    return start - now;
                }
            }
            weekday = weekday.next();
        }
        // Unreachable with >=1 allowed day (config validation enforces
        // it); fail closed with a week rather than 0.
        7 * 1440
    }

    pub fn describe(&self) -> String {
        let days: Vec<&str> = [
            (Weekday::Mon, "mon"),
            (Weekday::Tue, "tue"),
            (Weekday::Wed, "wed"),
            (Weekday::Thu, "thu"),
            (Weekday::Fri, "fri"),
            (Weekday::Sat, "sat"),
            (Weekday::Sun, "sun"),
        ]
        .into_iter()
        .filter(|(day, _)| self.days[day.index()])
        .map(|(_, name)| name)
        .collect();
        format!(
            "{:02}:{:02}-{:02}:{:02} on {}",
            self.start_minute / 60,
            self.start_minute % 60,
            self.end_minute / 60,
            self.end_minute % 60,
            if days.len() == 7 {
                "every day".to_string()
            } else {
                days.join(",")
            }
        )
    }
}

impl Default for RebootWindow {
    /// 02:00-04:00 every day. Inert while `auto_reboot` is false.
    fn default() -> Self {
        Self {
            start_minute: 2 * 60,
            end_minute: 4 * 60,
            days: [true; 7],
        }
    }
}

/// Largest `max_defer_hours` update.conf may set: 30 days. The
/// default is 168 (7 days); a month covers a change freeze or a
/// long absence, and a staged update deferred longer than that
/// is effectively not applied. Beyond it the value is treated
/// as a typo (e.g. an extra zero on 168) and parsing fails
/// closed instead of silently disabling the sanity cap.
pub const MAX_DEFER_HOURS: u64 = 24 * 30;

/// Parsed `/etc/oxidation/update.conf` (key=value, `#` comments).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Stage updates automatically (`oxpkg auto-update`, driven by
    /// `oxidation-update-stage.timer`). Crate default false; the
    /// shipped config sets it true. False is the staging opt-out.
    pub auto_update: bool,
    /// Reboot into a staged deployment inside the window. Crate and
    /// shipped default false: reboot is the user's choice. True plus
    /// enabling the reboot-window timer is the auto-reboot opt-in.
    pub auto_reboot: bool,
    pub window: RebootWindow,
    /// File holding a unix-seconds "do not reboot before" timestamp,
    /// written by an operator to defer a staged reboot.
    pub defer_until_file: Option<PathBuf>,
    /// Sanity cap: a deferral further than this into the future is
    /// treated as a typo/stale file and ignored (with the reason
    /// reported), so one bad timestamp cannot defer forever.
    /// Parsing caps it at [`MAX_DEFER_HOURS`] so the cap itself
    /// cannot be typo'd into meaninglessness.
    pub max_defer_hours: u64,
    /// Require the health gate (no failed systemd units) to pass.
    pub require_healthy: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            auto_update: false,
            auto_reboot: false,
            window: RebootWindow::default(),
            defer_until_file: None,
            max_defer_hours: 24 * 7,
            require_healthy: true,
        }
    }
}

fn parse_bool(key: &str, value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Ok(true),
        "false" | "no" | "off" | "0" => Ok(false),
        _ => Err(format!("{key}: expected true/false, got {value:?}")),
    }
}

fn parse_hhmm(key: &str, value: &str) -> Result<u16, String> {
    let (hour, minute) = value
        .split_once(':')
        .ok_or_else(|| format!("{key}: expected HH:MM, got {value:?}"))?;
    // Digits only: u16::parse would also accept a leading "+".
    let digits =
        |text: &str| (1..=2).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    if !digits(hour) || !digits(minute) {
        return Err(format!("{key}: expected HH:MM, got {value:?}"));
    }
    let (hour, minute): (u16, u16) = (hour.parse().unwrap_or(99), minute.parse().unwrap_or(99));
    if hour > 23 || minute > 59 {
        return Err(format!("{key}: time out of range {value:?}"));
    }
    Ok(hour * 60 + minute)
}

impl Config {
    /// Strict parse: unknown keys and bad values are errors, so a typo
    /// (e.g. `auto_rebot=true`) fails closed instead of silently doing
    /// something other than what the operator wrote.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut config = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("line {}: expected key=value, got {raw:?}", index + 1))?;
            let (key, value) = (key.trim(), value.trim());
            // Consent must be unambiguous: a repeated key (even
            // `auto_reboot` twice) is an error, never "last one wins".
            if seen.contains(&key) {
                return Err(format!("line {}: duplicate key {key:?}", index + 1));
            }
            seen.push(key);
            match key {
                "auto_update" => config.auto_update = parse_bool(key, value)?,
                "auto_reboot" => config.auto_reboot = parse_bool(key, value)?,
                "window_start" => config.window.start_minute = parse_hhmm(key, value)?,
                "window_end" => config.window.end_minute = parse_hhmm(key, value)?,
                "window_days" => {
                    let mut days = [false; 7];
                    for name in value.split(',') {
                        let day = Weekday::parse(name)
                            .ok_or_else(|| format!("window_days: unknown day {name:?}"))?;
                        days[day.index()] = true;
                    }
                    config.window.days = days;
                }
                "defer_until_file" => {
                    if value.is_empty() {
                        return Err("defer_until_file: empty path".into());
                    }
                    config.defer_until_file = Some(PathBuf::from(value));
                }
                "max_defer_hours" => {
                    // 0 stays allowed: it coherently means no
                    // future deferral is honoured.
                    config.max_defer_hours = value
                        .parse::<u64>()
                        .map_err(|_| format!("max_defer_hours: bad number {value:?}"))
                        .and_then(|hours| {
                            if hours <= MAX_DEFER_HOURS {
                                Ok(hours)
                            } else {
                                Err(format!(
                                    "max_defer_hours: {hours} exceeds the \
                                     {MAX_DEFER_HOURS} hour (30 day) cap"
                                ))
                            }
                        })?;
                }
                "require_healthy" => config.require_healthy = parse_bool(key, value)?,
                _ => return Err(format!("line {}: unknown key {key:?}", index + 1)),
            }
        }
        if config.window.start_minute == config.window.end_minute {
            return Err(
                "window_start and window_end are equal; that is an empty window, not 24h. \
                 Use e.g. 00:00-23:59 for near-all-day."
                    .into(),
            );
        }
        if !config.window.days.iter().any(|day| *day) {
            return Err("window_days: no days allowed".into());
        }
        Ok(config)
    }

    /// Missing file = crate defaults (auto-update and auto-reboot
    /// disabled, fail closed). Present but unreadable or invalid =
    /// error; callers must fail closed.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|err| format!("{}: {err}", path.display())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(format!("cannot read {}: {err}", path.display())),
        }
    }

    /// Operator deferral timestamp, if configured and parseable. Lenient
    /// legacy view kept for existing callers: an unusable file reads as
    /// "no deferral". Actuating callers must use [`Config::deferral`],
    /// which fails closed instead.
    pub fn defer_until(&self) -> Option<i64> {
        match self.deferral() {
            Deferral::Until(until) => Some(until),
            Deferral::None | Deferral::Invalid(_) => None,
        }
    }

    /// Fail-closed deferral read. The file is written by hand under time
    /// pressure; if it exists but is empty, unreadable, or contains
    /// anything other than one unix-seconds timestamp and surrounding
    /// whitespace, the operator *meant* to defer, so the answer is
    /// [`Deferral::Invalid`] (which defers the reboot), never "go ahead".
    /// Only a missing file (or no configured file) means no deferral.
    pub fn deferral(&self) -> Deferral {
        let Some(path) = self.defer_until_file.as_ref() else {
            return Deferral::None;
        };
        match std::fs::read_to_string(path) {
            Ok(text) if text.trim().is_empty() => {
                Deferral::Invalid(format!("{} is empty", path.display()))
            }
            Ok(text) => match text.trim().parse::<i64>() {
                Ok(until) => Deferral::Until(until),
                Err(_) => Deferral::Invalid(format!(
                    "{} must contain exactly one unix-seconds timestamp",
                    path.display()
                )),
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Deferral::None,
            Err(err) => Deferral::Invalid(format!("cannot read {}: {err}", path.display())),
        }
    }
}

/// State of the operator "do not reboot before" file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Deferral {
    None,
    Until(i64),
    /// A deferral file exists but cannot be trusted; defers the reboot.
    Invalid(String),
}

impl From<Option<i64>> for Deferral {
    fn from(value: Option<i64>) -> Self {
        value.map_or(Self::None, Self::Until)
    }
}

/// Is a deployment staged (pending reboot), and which image?
pub trait StagedProbe {
    fn staged(&self) -> Result<Option<String>, String>;
}

/// Real probe: `bootc status --format=humanreadable`, parse the
/// "Staged image:" line. (oxpkg's deployment module parses the full
/// status for update/rollback; this is the read-only subset the
/// reboot policy needs.)
pub struct BootcProbe {
    pub program: PathBuf,
}

impl StagedProbe for BootcProbe {
    fn staged(&self) -> Result<Option<String>, String> {
        let output = run_bounded(
            &self.program,
            &["status", "--format=humanreadable"],
            PROBE_TIMEOUT,
        )?;
        if !output.status.success() {
            return Err(format!(
                "{} status failed ({}): {}",
                self.program.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(parse_staged_image(&String::from_utf8_lossy(&output.stdout)))
    }
}

pub fn parse_staged_image(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim().trim_start_matches(['●', '•', '*', ' ', '\t']);
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        if label.trim().eq_ignore_ascii_case("staged image") {
            let value = value.trim();
            if value.is_empty()
                || value.eq_ignore_ascii_case("none")
                || value.eq_ignore_ascii_case("n/a")
            {
                return None;
            }
            return Some(value.to_owned());
        }
    }
    None
}

/// Pre-reboot health gate.
pub trait HealthGate {
    fn check(&self) -> Result<(), String>;
}

/// No failed systemd units. Absent systemctl fails closed: if we
/// cannot verify health (or reboot), we do not auto-reboot.
pub struct SystemdHealth {
    pub program: Option<PathBuf>,
}

impl HealthGate for SystemdHealth {
    fn check(&self) -> Result<(), String> {
        let Some(program) = &self.program else {
            return Err("systemctl not found; health unverifiable".into());
        };
        let output = run_bounded(program, &["--failed", "--no-legend"], PROBE_TIMEOUT)?;
        if !output.status.success() {
            return Err(format!(
                "{} --failed failed ({})",
                program.display(),
                output.status
            ));
        }
        let failed = String::from_utf8_lossy(&output.stdout);
        let failed = failed.trim();
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("systemd reports failed units:\n{failed}"))
        }
    }
}

pub trait Rebooter {
    fn reboot(&self) -> Result<(), String>;
}

pub struct SystemctlRebooter {
    pub program: PathBuf,
}

impl Rebooter for SystemctlRebooter {
    fn reboot(&self) -> Result<(), String> {
        let output = run_bounded(&self.program, &["reboot"], PROBE_TIMEOUT)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{} reboot failed ({}): {}",
                self.program.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Opted in, staged, in window, not deferred, healthy.
    Reboot { staged: String },
    /// Staged (or unknown), but not now. Reason is operator-facing.
    Defer { reason: String },
    /// `auto_reboot` is false (the default). Nothing was probed.
    Disabled,
    /// Opted in, but no staged deployment is pending.
    NoStagedDeployment,
    /// In window with a staged deployment, but the health gate failed.
    Unhealthy { reason: String },
}

impl Decision {
    pub fn describe(&self) -> String {
        match self {
            Self::Reboot { staged } => {
                format!("reboot: staged deployment {staged} may boot now")
            }
            Self::Defer { reason } => format!("defer: {reason}"),
            Self::Disabled => "disabled: auto_reboot is false (default); reboot is manual".into(),
            Self::NoStagedDeployment => "no staged deployment pending reboot".into(),
            Self::Unhealthy { reason } => format!("unhealthy: {reason}"),
        }
    }

    /// Short stable token for metrics/log-change detection.
    pub fn token(&self) -> &'static str {
        match self {
            Self::Reboot { .. } => "reboot",
            Self::Defer { .. } => "defer",
            Self::Disabled => "disabled",
            Self::NoStagedDeployment => "no-staged",
            Self::Unhealthy { .. } => "unhealthy",
        }
    }
}

/// The policy with the lenient legacy deferral input; prefer
/// [`evaluate_deferral`] with [`Config::deferral`] when actuating.
pub fn evaluate(
    config: &Config,
    clock: &dyn Clock,
    probe: &dyn StagedProbe,
    health: &dyn HealthGate,
    defer_until: Option<i64>,
) -> Decision {
    evaluate_deferral(config, clock, probe, health, defer_until.into())
}

/// Why the clock alone forbids rebooting right now, if it does.
enum TimeBlock {
    InvalidDeferral(String),
    OperatorDeferral { until: i64, remaining: i64 },
    OutsideWindow { opens_in: u32 },
}

impl TimeBlock {
    fn describe(&self, config: &Config, staged: Option<&str>) -> String {
        let for_staged = staged.map_or_else(String::new, |staged| format!(" for staged {staged}"));
        match self {
            Self::InvalidDeferral(reason) => {
                format!("deferral file unusable ({reason}); failing closed{for_staged}")
            }
            Self::OperatorDeferral { until, remaining } => {
                format!("operator deferral until unix {until} ({remaining}s remaining){for_staged}")
            }
            Self::OutsideWindow { opens_in } => format!(
                "outside reboot window {} (opens in {opens_in} min){}",
                config.window.describe(),
                staged.map_or_else(String::new, |staged| format!("; staged {staged} waits"))
            ),
        }
    }
}

/// Deferral and window check against one clock reading. An over-cap
/// deferral is ignored (see `Config::max_defer_hours`), so a stale file
/// cannot defer forever.
fn time_block(config: &Config, reading: &ClockReading, deferral: &Deferral) -> Option<TimeBlock> {
    match deferral {
        Deferral::Invalid(reason) => {
            return Some(TimeBlock::InvalidDeferral(reason.clone()));
        }
        Deferral::Until(until) => {
            let remaining = until.saturating_sub(reading.unix_secs);
            let cap = i64::try_from(config.max_defer_hours)
                .unwrap_or(i64::MAX)
                .saturating_mul(3600);
            if remaining > 0 && remaining <= cap {
                return Some(TimeBlock::OperatorDeferral {
                    until: *until,
                    remaining,
                });
            }
        }
        Deferral::None => {}
    }
    if !config.window.contains(reading) {
        return Some(TimeBlock::OutsideWindow {
            opens_in: config.window.minutes_until_open(reading),
        });
    }
    None
}

fn read_clock(clock: &dyn Clock) -> Result<ClockReading, Decision> {
    clock.now().map_err(|err| Decision::Defer {
        reason: format!("clock unavailable ({err}); failing closed"),
    })
}

/// The policy. Pure given its inputs; every failure defers.
///
/// The clock is read again after the staged and health probes succeed:
/// a reading taken before slow probes must not authorize a reboot
/// after the window has closed (or a deferral has begun) in between.
pub fn evaluate_deferral(
    config: &Config,
    clock: &dyn Clock,
    probe: &dyn StagedProbe,
    health: &dyn HealthGate,
    deferral: Deferral,
) -> Decision {
    if !config.auto_reboot {
        return Decision::Disabled;
    }
    let reading = match read_clock(clock) {
        Ok(reading) => reading,
        Err(decision) => return decision,
    };
    let staged = match probe.staged() {
        Ok(Some(staged)) => staged,
        Ok(None) => return Decision::NoStagedDeployment,
        Err(err) => {
            return Decision::Defer {
                reason: format!("bootc status unavailable ({err}); failing closed"),
            }
        }
    };
    if let Some(block) = time_block(config, &reading, &deferral) {
        return Decision::Defer {
            reason: block.describe(config, Some(&staged)),
        };
    }
    if config.require_healthy {
        if let Err(err) = health.check() {
            return Decision::Unhealthy { reason: err };
        }
    }
    // Final check on a fresh reading, now that the probes have run.
    let reading = match read_clock(clock) {
        Ok(reading) => reading,
        Err(decision) => return decision,
    };
    if let Some(block) = time_block(config, &reading, &deferral) {
        return Decision::Defer {
            reason: block.describe(config, Some(&staged)),
        };
    }
    Decision::Reboot { staged }
}

/// Last-moment recheck for the actuating caller, immediately before it
/// records and issues a reboot that [`evaluate_deferral`] approved:
/// re-reads the clock (and takes a freshly read `deferral`) so time
/// spent on locks and preconditions cannot carry the reboot past the
/// window end or into an operator deferral written in the meantime.
pub fn check_still_in_window(
    config: &Config,
    clock: &dyn Clock,
    deferral: Deferral,
) -> Result<(), String> {
    if !config.auto_reboot {
        return Err("auto_reboot is false; failing closed".into());
    }
    let reading = clock
        .now()
        .map_err(|err| format!("clock unavailable ({err}); failing closed"))?;
    match time_block(config, &reading, &deferral) {
        Some(block) => Err(block.describe(config, None)),
        None => Ok(()),
    }
}

/// Act on a decision. The rebooter is invoked only for
/// [`Decision::Reboot`] *and* an explicit `apply`; every other
/// combination is a report. This is the second lock behind
/// `auto_reboot=false`: preview is the default everywhere.
pub fn act(decision: &Decision, apply: bool, rebooter: &dyn Rebooter) -> Result<String, String> {
    match decision {
        Decision::Reboot { staged } if apply => {
            rebooter.reboot()?;
            Ok(format!(
                "reboot requested to boot staged deployment {staged}"
            ))
        }
        Decision::Reboot { staged } => Ok(format!(
            "would reboot now to boot staged deployment {staged} (preview; pass --apply as root)"
        )),
        Decision::Unhealthy { reason } => {
            Err(format!("reboot withheld, health gate failed: {reason}"))
        }
        other => Ok(other.describe()),
    }
}

#[cfg(test)]
mod tests;
