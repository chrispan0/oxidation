use super::*;
use std::cell::{Cell, RefCell};

fn reading(weekday: Weekday, hour: u16, minute: u16) -> ClockReading {
    ClockReading {
        weekday,
        minute_of_day: hour * 60 + minute,
        unix_secs: 1_700_000_000,
    }
}

struct FakeProbe(Result<Option<String>, String>);
impl StagedProbe for FakeProbe {
    fn staged(&self) -> Result<Option<String>, String> {
        self.0.clone()
    }
}

struct FakeHealth(Result<(), String>);
impl HealthGate for FakeHealth {
    fn check(&self) -> Result<(), String> {
        self.0.clone()
    }
}

#[derive(Default)]
struct FakeRebooter {
    calls: Cell<u32>,
}
impl Rebooter for FakeRebooter {
    fn reboot(&self) -> Result<(), String> {
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }
}

fn opted_in() -> Config {
    Config::parse("auto_reboot=true\n").unwrap()
}

fn staged() -> FakeProbe {
    FakeProbe(Ok(Some("example/os:v2".into())))
}

fn healthy() -> FakeHealth {
    FakeHealth(Ok(()))
}

#[test]
fn default_config_never_auto_reboots() {
    let config = Config::default();
    assert!(!config.auto_update, "crate default must fail closed");
    assert!(!config.auto_reboot);
    // Even staged + in-window + healthy: disabled, and nothing probed
    // (a failing probe must not change the answer).
    let decision = evaluate(
        &config,
        &FakeClock(reading(Weekday::Tue, 3, 0)),
        &FakeProbe(Err("bootc exploded".into())),
        &FakeHealth(Err("sick".into())),
        None,
    );
    assert_eq!(decision, Decision::Disabled);
    let rebooter = FakeRebooter::default();
    assert!(act(&decision, true, &rebooter).is_ok());
    assert_eq!(
        rebooter.calls.get(),
        0,
        "apply must not reboot when disabled"
    );
}

#[test]
fn missing_config_file_is_disabled_default() {
    let config = Config::load(Path::new("/nonexistent/oxidation/update.conf")).unwrap();
    assert_eq!(config, Config::default());
    assert!(!config.auto_update && !config.auto_reboot);
    // Empty / comment-only files are the same fail-closed default:
    // only the shipped file's explicit true values enable anything.
    for text in ["", "# nothing here\n"] {
        let config = Config::parse(text).unwrap();
        assert!(!config.auto_update && !config.auto_reboot, "{text:?}");
    }
    // The shipped defaults parse: staging on, reboot user-chosen.
    let shipped = Config::parse("auto_update=true\nauto_reboot=false\n").unwrap();
    assert!(shipped.auto_update && !shipped.auto_reboot);
    let no_stage = Config::parse("auto_update=false\nauto_reboot=true\n").unwrap();
    assert!(!no_stage.auto_update && no_stage.auto_reboot);
    let no_reboot = Config::parse("auto_update=true\nauto_reboot=false\n").unwrap();
    assert!(no_reboot.auto_update && !no_reboot.auto_reboot);
}

#[test]
fn config_parse_full_and_strict() {
    let config = Config::parse(
        "# comment\nauto_reboot = yes\nwindow_start=23:30\nwindow_end=01:15\n\
         window_days=fri,sat\ndefer_until_file=/run/oxidation/defer-until\n\
         max_defer_hours=48\nrequire_healthy=false\n",
    )
    .unwrap();
    assert!(config.auto_reboot);
    assert_eq!(config.window.start_minute, 23 * 60 + 30);
    assert_eq!(config.window.end_minute, 75);
    assert!(config.window.days[Weekday::Fri.index()]);
    assert!(!config.window.days[Weekday::Mon.index()]);
    assert_eq!(
        config.defer_until_file.as_deref(),
        Some(Path::new("/run/oxidation/defer-until"))
    );
    assert_eq!(config.max_defer_hours, 48);
    // At the cap, and 0 (no deferral honoured), both parse.
    assert_eq!(
        Config::parse("max_defer_hours=720\n")
            .unwrap()
            .max_defer_hours,
        MAX_DEFER_HOURS
    );
    assert_eq!(
        Config::parse("max_defer_hours=0\n")
            .unwrap()
            .max_defer_hours,
        0
    );
    assert!(!config.require_healthy);

    for bad in [
        "auto_rebot=true\n",                      // typo'd key
        "auto_reboot=maybe\n",                    // bad bool
        "window_start=25:00\n",                   // hour range
        "window_start=2am\n",                     // not HH:MM
        "window_days=funday\n",                   // bad day
        "window_start=02:00\nwindow_end=02:00\n", // empty window
        "max_defer_hours=-1\n",                   // bad number
        "max_defer_hours=721\n",                  // over the 30-day cap
        "max_defer_hours=4294967295168\n",        // typo'd into meaninglessness
        "just some words\n",                      // no =
    ] {
        assert!(Config::parse(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn window_same_day_boundaries() {
    let window = RebootWindow::default(); // 02:00-04:00 daily
    assert!(!window.contains(&reading(Weekday::Mon, 1, 59)));
    assert!(
        window.contains(&reading(Weekday::Mon, 2, 0)),
        "start inclusive"
    );
    assert!(window.contains(&reading(Weekday::Mon, 3, 59)));
    assert!(
        !window.contains(&reading(Weekday::Mon, 4, 0)),
        "end exclusive"
    );
    assert_eq!(window.minutes_until_open(&reading(Weekday::Mon, 1, 30)), 30);
    assert_eq!(window.minutes_until_open(&reading(Weekday::Mon, 3, 0)), 0);
    assert_eq!(
        window.minutes_until_open(&reading(Weekday::Mon, 4, 0)),
        22 * 60,
        "next opening is tomorrow 02:00"
    );
}

#[test]
fn window_wraps_midnight_and_days_are_start_days() {
    let config =
        Config::parse("auto_reboot=true\nwindow_start=23:00\nwindow_end=01:00\nwindow_days=fri\n")
            .unwrap();
    let window = &config.window;
    assert!(window.contains(&reading(Weekday::Fri, 23, 30)));
    assert!(
        window.contains(&reading(Weekday::Sat, 0, 30)),
        "fri window spills into sat"
    );
    assert!(
        !window.contains(&reading(Weekday::Sat, 23, 30)),
        "sat is not a start day"
    );
    assert!(
        !window.contains(&reading(Weekday::Fri, 0, 30)),
        "thu is not a start day"
    );
    assert!(
        !window.contains(&reading(Weekday::Sat, 1, 0)),
        "end exclusive"
    );
    // Sunday noon -> Friday 23:00 is 5d11h away.
    assert_eq!(
        window.minutes_until_open(&reading(Weekday::Sun, 12, 0)),
        5 * 1440 + 11 * 60
    );
}

#[test]
fn evaluate_reboots_only_when_everything_lines_up() {
    let decision = evaluate(
        &opted_in(),
        &FakeClock(reading(Weekday::Wed, 3, 0)),
        &staged(),
        &healthy(),
        None,
    );
    assert_eq!(
        decision,
        Decision::Reboot {
            staged: "example/os:v2".into()
        }
    );
    // Preview never reboots; apply does, exactly once.
    let rebooter = FakeRebooter::default();
    let preview = act(&decision, false, &rebooter).unwrap();
    assert!(preview.contains("would reboot"), "{preview}");
    assert_eq!(rebooter.calls.get(), 0);
    act(&decision, true, &rebooter).unwrap();
    assert_eq!(rebooter.calls.get(), 1);
}

#[test]
fn evaluate_defers_outside_window_with_next_opening() {
    let decision = evaluate(
        &opted_in(),
        &FakeClock(reading(Weekday::Wed, 12, 0)),
        &staged(),
        &healthy(),
        None,
    );
    match decision {
        Decision::Defer { reason } => {
            assert!(reason.contains("outside reboot window"), "{reason}");
            assert!(reason.contains("opens in 840 min"), "{reason}");
        }
        other => panic!("expected defer, got {other:?}"),
    }
}

#[test]
fn evaluate_no_staged_and_probe_failure() {
    let clock = FakeClock(reading(Weekday::Wed, 3, 0));
    assert_eq!(
        evaluate(&opted_in(), &clock, &FakeProbe(Ok(None)), &healthy(), None),
        Decision::NoStagedDeployment
    );
    // bootc failure fails closed: defer, never reboot.
    match evaluate(
        &opted_in(),
        &clock,
        &FakeProbe(Err("bootc status failed".into())),
        &healthy(),
        None,
    ) {
        Decision::Defer { reason } => assert!(reason.contains("failing closed"), "{reason}"),
        other => panic!("expected defer, got {other:?}"),
    }
}

struct BrokenClock;
impl Clock for BrokenClock {
    fn now(&self) -> Result<ClockReading, String> {
        Err("date missing".into())
    }
}

#[test]
fn evaluate_clock_failure_fails_closed() {
    match evaluate(&opted_in(), &BrokenClock, &staged(), &healthy(), None) {
        Decision::Defer { reason } => assert!(reason.contains("clock unavailable"), "{reason}"),
        other => panic!("expected defer, got {other:?}"),
    }
}

#[test]
fn health_gate_withholds_reboot() {
    let decision = evaluate(
        &opted_in(),
        &FakeClock(reading(Weekday::Wed, 3, 0)),
        &staged(),
        &FakeHealth(Err("systemd reports failed units:\nexample.service".into())),
        None,
    );
    assert!(matches!(decision, Decision::Unhealthy { .. }));
    let rebooter = FakeRebooter::default();
    assert!(act(&decision, true, &rebooter).is_err());
    assert_eq!(rebooter.calls.get(), 0);

    // Operator may explicitly waive the gate in config.
    let config = Config::parse("auto_reboot=true\nrequire_healthy=false\n").unwrap();
    let decision = evaluate(
        &config,
        &FakeClock(reading(Weekday::Wed, 3, 0)),
        &staged(),
        &FakeHealth(Err("sick".into())),
        None,
    );
    assert!(matches!(decision, Decision::Reboot { .. }));
}

#[test]
fn operator_deferral_and_cap() {
    let clock = FakeClock(reading(Weekday::Wed, 3, 0));
    let now = clock.0.unix_secs;
    // In-window but deferred for an hour: defer.
    match evaluate(&opted_in(), &clock, &staged(), &healthy(), Some(now + 3600)) {
        Decision::Defer { reason } => assert!(reason.contains("operator deferral"), "{reason}"),
        other => panic!("expected defer, got {other:?}"),
    }
    // Expired deferral: reboot.
    assert!(matches!(
        evaluate(&opted_in(), &clock, &staged(), &healthy(), Some(now - 1)),
        Decision::Reboot { .. }
    ));
    // Absurd far-future deferral (past the 7-day cap): ignored, so a
    // typo cannot defer forever.
    assert!(matches!(
        evaluate(
            &opted_in(),
            &clock,
            &staged(),
            &healthy(),
            Some(now + 365 * 24 * 3600)
        ),
        Decision::Reboot { .. }
    ));
}

/// Clock returning a scripted sequence of readings, one per `now()`.
/// Panics if read more often than scripted, so tests also pin down
/// where the policy does and does not re-read the clock.
struct SequenceClock(RefCell<std::collections::VecDeque<Result<ClockReading, String>>>);

impl SequenceClock {
    fn new(readings: Vec<Result<ClockReading, String>>) -> Self {
        Self(RefCell::new(readings.into()))
    }
}

impl Clock for SequenceClock {
    fn now(&self) -> Result<ClockReading, String> {
        self.0
            .borrow_mut()
            .pop_front()
            .expect("clock read more often than scripted")
    }
}

#[test]
fn window_closing_during_probes_defers_instead_of_rebooting() {
    // 03:59 passes the first check; the probes finish at 04:00, when
    // the default 02:00-04:00 window has closed.
    let clock = SequenceClock::new(vec![
        Ok(reading(Weekday::Wed, 3, 59)),
        Ok(reading(Weekday::Wed, 4, 0)),
    ]);
    match evaluate(&opted_in(), &clock, &staged(), &healthy(), None) {
        Decision::Defer { reason } => {
            assert!(reason.contains("outside reboot window"), "{reason}")
        }
        other => panic!("expected defer, got {other:?}"),
    }
    // Still inside on the refreshed reading: reboot.
    let clock = SequenceClock::new(vec![
        Ok(reading(Weekday::Wed, 3, 0)),
        Ok(reading(Weekday::Wed, 3, 59)),
    ]);
    assert!(matches!(
        evaluate(&opted_in(), &clock, &staged(), &healthy(), None),
        Decision::Reboot { .. }
    ));
    // A clock that fails on the refresh fails closed.
    let clock = SequenceClock::new(vec![
        Ok(reading(Weekday::Wed, 3, 0)),
        Err("date missing".into()),
    ]);
    match evaluate(&opted_in(), &clock, &staged(), &healthy(), None) {
        Decision::Defer { reason } => {
            assert!(reason.contains("clock unavailable"), "{reason}")
        }
        other => panic!("expected defer, got {other:?}"),
    }
}

#[test]
fn deferral_rechecked_on_refreshed_clock() {
    // Over the 7-day cap at the first reading (ignored), within the
    // cap by the refreshed reading: the final check defers.
    let start = reading(Weekday::Wed, 3, 0);
    let later = ClockReading {
        unix_secs: start.unix_secs + 2 * 24 * 3600,
        ..start
    };
    let clock = SequenceClock::new(vec![Ok(start), Ok(later)]);
    match evaluate(
        &opted_in(),
        &clock,
        &staged(),
        &healthy(),
        Some(start.unix_secs + 8 * 24 * 3600),
    ) {
        Decision::Defer { reason } => {
            assert!(reason.contains("operator deferral"), "{reason}")
        }
        other => panic!("expected defer, got {other:?}"),
    }
}

#[test]
fn check_still_in_window_is_the_last_moment_gate() {
    let clock = FakeClock(reading(Weekday::Wed, 3, 0));
    let now = clock.0.unix_secs;
    assert!(check_still_in_window(&opted_in(), &clock, Deferral::None).is_ok());
    // A deferral written after evaluation is honoured.
    let err = check_still_in_window(&opted_in(), &clock, Deferral::Until(now + 3600)).unwrap_err();
    assert!(err.contains("operator deferral"), "{err}");
    let err = check_still_in_window(&opted_in(), &clock, Deferral::Invalid("garbage".into()))
        .unwrap_err();
    assert!(err.contains("failing closed"), "{err}");
    // Window closed by the time of the recheck.
    let clock = FakeClock(reading(Weekday::Wed, 4, 0));
    let err = check_still_in_window(&opted_in(), &clock, Deferral::None).unwrap_err();
    assert!(err.contains("outside reboot window"), "{err}");
    // Opt-in withdrawn, or clock broken: fail closed.
    assert!(check_still_in_window(&Config::default(), &clock, Deferral::None).is_err());
    assert!(check_still_in_window(&opted_in(), &BrokenClock, Deferral::None).is_err());
}

#[test]
fn staged_image_parsing() {
    assert_eq!(
        parse_staged_image("● Booted image: example/os:v1\n  Staged image: example/os:v2\n"),
        Some("example/os:v2".into())
    );
    assert_eq!(parse_staged_image("  Staged image: none\n"), None);
    assert_eq!(parse_staged_image("  Booted image: example/os:v1\n"), None);
    assert_eq!(parse_staged_image(""), None);
}

#[test]
fn date_output_parsing() {
    let parsed = parse_date_output("3 02 05 1700000000\n").unwrap();
    assert_eq!(parsed.weekday, Weekday::Wed);
    assert_eq!(parsed.minute_of_day, 125);
    assert_eq!(parsed.unix_secs, 1_700_000_000);
    for bad in ["", "8 02 05 1", "3 24 05 1", "3 02 60 1", "x y z w"] {
        assert!(parse_date_output(bad).is_err(), "should reject {bad:?}");
    }
}

fn defer_config(path: &Path) -> Config {
    Config::parse(&format!(
        "auto_reboot=true\ndefer_until_file={}\n",
        path.display()
    ))
    .unwrap()
}

fn defer_file(name: &str, body: Option<&str>) -> PathBuf {
    let path = std::env::temp_dir().join(format!("oxupd-lib-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    if let Some(body) = body {
        std::fs::write(&path, body).unwrap();
    }
    path
}

#[test]
fn deferral_file_fails_closed_unless_missing() {
    let missing = defer_file("missing", None);
    assert_eq!(defer_config(&missing).deferral(), Deferral::None);
    assert_eq!(Config::default().deferral(), Deferral::None);

    let good = defer_file("good", Some(" \t1700003600\n"));
    assert_eq!(
        defer_config(&good).deferral(),
        Deferral::Until(1_700_003_600)
    );

    for (name, body) in [("garbage", "tomorrow\n"), ("empty", ""), ("blank", " \n")] {
        let path = defer_file(name, Some(body));
        assert!(
            matches!(defer_config(&path).deferral(), Deferral::Invalid(_)),
            "{name}"
        );
        // Legacy lenient view is unchanged for existing callers.
        assert_eq!(defer_config(&path).defer_until(), None, "{name}");
        let _ = std::fs::remove_file(&path);
    }
    let _ = std::fs::remove_file(&good);
}

#[test]
fn malformed_deferral_with_expired_timestamp_blocks_reboot() {
    let clock = FakeClock(reading(Weekday::Wed, 3, 0));
    let rebooter = FakeRebooter::default();
    for (name, body) in [
        ("trailing-text", "1699999999 tomorrow\n"),
        ("two-timestamps", "1699999999\n1700003600\n"),
    ] {
        let path = defer_file(name, Some(body));
        let config = defer_config(&path);
        let decision = evaluate_deferral(&config, &clock, &staged(), &healthy(), config.deferral());
        std::fs::remove_file(path).unwrap();
        act(&decision, true, &rebooter).unwrap();
        assert!(
            matches!(&decision, Decision::Defer { reason } if reason.contains("failing closed")),
            "{name}: {decision:?}"
        );
        assert_eq!(rebooter.calls.get(), 0);
    }
}

#[test]
fn invalid_deferral_defers_the_reboot_and_never_reboots() {
    let clock = FakeClock(reading(Weekday::Wed, 3, 0));
    let decision = evaluate_deferral(
        &opted_in(),
        &clock,
        &staged(),
        &healthy(),
        Deferral::Invalid("x is empty".into()),
    );
    match &decision {
        Decision::Defer { reason } => assert!(reason.contains("failing closed"), "{reason}"),
        other => panic!("expected defer, got {other:?}"),
    }
    let rebooter = FakeRebooter::default();
    act(&decision, true, &rebooter).unwrap();
    assert_eq!(rebooter.calls.get(), 0);
    // Disabled still wins and nothing is probed.
    assert_eq!(
        evaluate_deferral(
            &Config::default(),
            &clock,
            &FakeProbe(Err("boom".into())),
            &healthy(),
            Deferral::Invalid("x".into())
        ),
        Decision::Disabled
    );
}

#[test]
fn far_future_deferral_does_not_overflow() {
    let clock = FakeClock(reading(Weekday::Wed, 3, 0));
    assert!(matches!(
        evaluate(&opted_in(), &clock, &staged(), &healthy(), Some(i64::MAX)),
        Decision::Reboot { .. }
    ));
    assert!(matches!(
        evaluate(&opted_in(), &clock, &staged(), &healthy(), Some(i64::MIN)),
        Decision::Reboot { .. }
    ));
}

#[test]
fn probes_fail_closed_on_hung_or_failing_commands() {
    let missing = BootcProbe {
        program: PathBuf::from("/nonexistent/bootc"),
    };
    assert!(missing.staged().is_err());
    let no_systemctl = SystemdHealth { program: None };
    assert!(no_systemctl.check().is_err());
    let failing = SystemdHealth {
        program: Some(PathBuf::from("/bin/false")),
    };
    assert!(failing.check().is_err());
    let rebooter = SystemctlRebooter {
        program: PathBuf::from("/bin/false"),
    };
    assert!(rebooter.reboot().is_err());
}

#[test]
fn ambiguous_or_malformed_consent_fails_closed() {
    for bad in [
        "auto_update=true\nauto_update=false\n", // duplicate: no last-wins
        "auto_update=maybe\n",
        "auto_reboot=true\nauto_reboot=false\n",
        "auto_reboot=false\nauto_reboot=true\n",
        "window_start=01:00\nwindow_start=02:00\n",
        "auto_reboot=\n",
        "auto_reboot=truee\n",
        "window_start=\n",
        "window_start=+2:00\n",
        "window_start=02:+5\n",
        "window_start=2:5:1\n",
        "window_start=24:00\n",
        "window_start=02:60\n",
        "window_start=-1:00\n",
        "window_days=\n",
        "window_days=mon,,tue\n",
        "window_days=mon,funday\n",
    ] {
        assert!(Config::parse(bad).is_err(), "should reject {bad:?}");
    }
    // Midnight wrap parses and a wrapped window is not "empty".
    let cfg = Config::parse("window_start=23:00\nwindow_end=01:00\nwindow_days=fri\n").unwrap();
    assert!(cfg.window.contains(&reading(Weekday::Fri, 23, 30)));
    assert!(cfg.window.contains(&reading(Weekday::Sat, 0, 30)));
    assert!(!cfg.window.contains(&reading(Weekday::Sat, 23, 30)));
    assert!(!cfg.auto_reboot, "window alone is not consent");
    // Whitespace around keys/values/comments is fine.
    assert!(
        Config::parse(" auto_reboot = yes # on\n")
            .unwrap()
            .auto_reboot
    );
}
