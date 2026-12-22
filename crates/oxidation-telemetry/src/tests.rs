use super::*;
use std::cell::Cell;
use std::path::PathBuf;

#[derive(Default)]
struct CountingTransport {
    calls: Cell<u32>,
}
impl Transport for CountingTransport {
    fn post(&self, _endpoint: &str, _path: &str, _body: &str) -> Result<u16> {
        self.calls.set(self.calls.get() + 1);
        Ok(202)
    }
}

fn payload() -> Payload {
    Payload::new(
        "0123456789abcdef0123456789abcdef",
        "10.0",
        "x86_64",
        UpdateSuccess::Yes,
        "vm-medium",
    )
    .unwrap()
}

fn enabled_cfg() -> Config {
    let mut cfg = Config::default();
    cfg.opt_in("http://127.0.0.1:8797").unwrap();
    cfg
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "oxidation-telemetry-test-{}-{name}",
        std::process::id()
    ))
}

#[test]
fn disabled_by_default_and_sends_nothing() {
    let cfg = Config::default();
    assert!(!cfg.enabled);
    assert!(cfg.endpoint.is_none());
    let transport = CountingTransport::default();
    assert!(matches!(
        send_payload(&cfg, &payload(), false, &transport),
        Err(Error::Disabled)
    ));
    assert_eq!(transport.calls.get(), 0, "disabled must send nothing");
}

#[test]
fn missing_config_file_is_disabled() {
    let cfg = Config::load(&temp_path("missing.conf")).unwrap();
    assert!(!cfg.enabled && cfg.endpoint.is_none());
}

#[test]
fn dry_run_sends_nothing_even_when_enabled() {
    let transport = CountingTransport::default();
    let outcome = send_payload(&enabled_cfg(), &payload(), true, &transport).unwrap();
    assert_eq!(outcome, SendOutcome::DryRun);
    assert_eq!(transport.calls.get(), 0);
}

#[test]
fn enabled_send_uses_transport_once() {
    let transport = CountingTransport::default();
    let outcome = send_payload(&enabled_cfg(), &payload(), false, &transport).unwrap();
    assert_eq!(outcome, SendOutcome::Sent(202));
    assert_eq!(transport.calls.get(), 1);
}

#[test]
fn payload_roundtrip_and_exact_allowlist() {
    let json = payload().to_json();
    assert_eq!(Payload::from_json(&json).unwrap(), payload());
    for forbidden in [
        "hostname",
        "ip",
        "user",
        "machine_id",
        "timestamp",
        "serial",
    ] {
        assert!(
            !json.contains(forbidden),
            "payload leaked {forbidden}: {json}"
        );
    }
}

#[test]
fn server_rejects_non_allowlisted_fields() {
    let base = payload().to_json();
    for extra in [
        "\"hostname\":\"secret-host\"",
        "\"ip\":\"203.0.113.7\"",
        "\"user\":\"chris\"",
        "\"machine_id\":\"abc\"",
    ] {
        let poisoned = format!("{}, {extra}}}", base.trim_end_matches('}'));
        assert!(
            Payload::from_json(&poisoned).is_err(),
            "must reject {extra}"
        );
    }
    // Missing field, duplicate field, wrong types, nested values, oversize.
    assert!(Payload::from_json("{\"schema\":1}").is_err());
    let dup = format!("{},\"arch\":\"aarch64\"}}", base.trim_end_matches('}'));
    assert!(Payload::from_json(&dup).is_err());
    assert!(Payload::from_json(&base.replace("\"x86_64\"", "42")).is_err());
    assert!(Payload::from_json(&base.replace("\"vm-medium\"", "{\"x\":1}")).is_err());
    assert!(Payload::from_json(&"x".repeat(MAX_PAYLOAD_BYTES + 1)).is_err());
    assert!(Payload::from_json(&base.replace("\"schema\":1", "\"schema\":2")).is_err());
}

#[test]
fn payload_value_allowlists() {
    assert!(Payload::new(
        PREVIEW_INSTALL_ID,
        "10.0",
        "sparc",
        UpdateSuccess::Yes,
        "vm-small"
    )
    .is_err());
    assert!(Payload::new(
        PREVIEW_INSTALL_ID,
        "10.0",
        "x86_64",
        UpdateSuccess::Yes,
        "my-laptop"
    )
    .is_err());
    assert!(Payload::new("not-hex", "10.0", "x86_64", UpdateSuccess::Yes, "vm-small").is_err());
    assert!(Payload::new(
        PREVIEW_INSTALL_ID,
        "10.0; rm -rf",
        "x86_64",
        UpdateSuccess::Yes,
        "vm-small"
    )
    .is_err());
}

#[test]
fn config_strict_and_opt_in_opt_out() {
    assert!(
        Config::parse("enabled=true\n").is_err(),
        "enabled needs endpoint"
    );
    assert!(
        Config::parse("surprise=true\n").is_err(),
        "unknown keys fail closed"
    );
    assert!(Config::parse("enabled=yes\n").is_err());
    let mut cfg = Config::parse("policy=disabled\n").unwrap();
    assert!(matches!(
        cfg.opt_in("https://telemetry.example.org"),
        Err(Error::PolicyLocked)
    ));
    assert!(!cfg.enabled);
    let mut cfg = Config::default();
    cfg.opt_in("https://telemetry.example.org").unwrap();
    assert!(cfg.enabled);
    let roundtrip = Config::parse(&cfg.to_text()).unwrap();
    assert_eq!(roundtrip, cfg);
    cfg.opt_out();
    assert!(!cfg.enabled && cfg.endpoint.is_none());
}

#[test]
fn endpoint_rules() {
    assert!(validate_endpoint("https://telemetry.example.org").is_ok());
    assert!(validate_endpoint("http://127.0.0.1:8797").is_ok());
    assert!(validate_endpoint("http://telemetry.example.org").is_err());
    assert!(validate_endpoint("ftp://127.0.0.1").is_err());
    assert!(validate_endpoint("https://user@host.example").is_err());
}

#[test]
fn disabled_creates_no_state_preview_id_is_placeholder() {
    let path = temp_path("state-disabled");
    let _ = fs::remove_file(&path);
    assert!(ensure_state(&Config::default(), &path, 100)
        .unwrap()
        .is_none());
    assert!(!path.exists(), "disabled/preview must not create state");
    assert!(valid_install_id(PREVIEW_INSTALL_ID));
}

#[test]
fn install_id_rotation() {
    let path = temp_path("state-rotate");
    let _ = fs::remove_file(&path);
    let cfg = enabled_cfg();
    let first = ensure_state(&cfg, &path, 100).unwrap().unwrap();
    assert!(valid_install_id(&first.install_id));
    let again = ensure_state(&cfg, &path, 100 + DEFAULT_ROTATION_DAYS - 1)
        .unwrap()
        .unwrap();
    assert_eq!(again.install_id, first.install_id, "no early rotation");
    let rotated = ensure_state(&cfg, &path, 100 + DEFAULT_ROTATION_DAYS)
        .unwrap()
        .unwrap();
    assert_ne!(rotated.install_id, first.install_id, "rotates when due");
    clear_state(&path).unwrap();
    assert!(!path.exists());
}

#[test]
fn delete_schema_strict() {
    let id = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        parse_delete_json(&delete_payload_json(id).unwrap()).unwrap(),
        id
    );
    assert!(parse_delete_json(&payload().to_json()).is_err());
    assert!(delete_payload_json("nope").is_err());
}

#[test]
fn store_retention_and_delete() {
    let mut store = Store::new(90);
    store.ingest(payload(), 100);
    let mut other = payload();
    other.install_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
    store.ingest(other, 100);
    assert_eq!(store.records.len(), 2);
    assert_eq!(store.delete(&payload().install_id), 1);
    assert_eq!(store.purge(100 + 89), 0, "inside retention");
    assert_eq!(store.purge(100 + 90), 1, "expired at retention boundary");
    // File roundtrip keeps only receipt day + allowlisted payload.
    let mut store = Store::new(90);
    store.ingest(payload(), 123);
    let lines = store.to_lines();
    assert!(lines.starts_with("123 {\"schema\":1,"));
    assert_eq!(
        Store::from_lines(&lines, 90).unwrap().records,
        store.records
    );
}

#[test]
fn rate_limiter_per_id_and_global() {
    let mut limiter = RateLimiter::new(2, 3);
    assert!(limiter.allow("a", 1));
    assert!(limiter.allow("a", 1));
    assert!(!limiter.allow("a", 1), "per-id cap");
    assert!(limiter.allow("b", 1));
    assert!(!limiter.allow("c", 1), "global cap");
    assert!(limiter.allow("a", 2), "new day resets");
}

#[test]
fn hardware_class_is_coarse() {
    assert_eq!(classify_hardware(Some(true), 2, 4), "vm-small");
    assert_eq!(classify_hardware(Some(false), 32, 128), "bare-large");
    assert_eq!(classify_hardware(None, 32, 128), "unknown");
    for class in ALLOWED_HARDWARE_CLASS {
        assert!(Payload::new(
            PREVIEW_INSTALL_ID,
            "10.0",
            "aarch64",
            UpdateSuccess::Unknown,
            class
        )
        .is_ok());
    }
}

#[test]
fn tls_pins_config_roundtrips_and_https_validation_is_strict() {
    let pin_a = "a".repeat(64);
    let pin_b = "b".repeat(64);
    let cfg = Config::parse(&format!(
        "enabled=true\nendpoint=https://telemetry.example.org\ntls_pins={pin_a},{pin_b}\n"
    ))
    .unwrap();
    assert_eq!(cfg.tls_pins.len(), 2);
    let roundtrip = Config::parse(&cfg.to_text()).unwrap();
    assert_eq!(roundtrip.tls_pins, cfg.tls_pins);
    // Duplicate / malformed pins fail closed; unknown keys still rejected.
    assert!(Config::parse(&format!("tls_pins={pin_a},{pin_a}\n")).is_err());
    assert!(Config::parse("tls_pins=not-hex\n").is_err());
    // Opt-out clears endpoint-tied pins.
    let mut cfg = cfg;
    cfg.opt_out();
    assert!(cfg.tls_pins.is_empty() && cfg.endpoint.is_none() && !cfg.enabled);
    // https validation now uses the strict TLS grammar.
    assert!(validate_endpoint("https://telemetry.example.org").is_ok());
    assert!(validate_endpoint("https://bad_host.example.org").is_err());
    assert!(validate_endpoint("https://telemetry.example.org/?q=1").is_err());
    assert!(validate_endpoint("http://127.0.0.1:8797").is_ok());
}

#[test]
fn duplicate_config_keys_fail_closed() {
    // A later line must not override the lock or flip consent.
    assert!(Config::parse("policy=disabled\npolicy=opt-in\n").is_err());
    assert!(Config::parse("enabled=false\nenabled=false\n").is_err());
}

#[test]
fn http_endpoint_loopback_edges() {
    for ok in [
        "http://localhost",
        "http://localhost:8797",
        "http://127.0.0.1:1",
        "http://[::1]",
        "http://[::1]:8797",
        "http://127.0.0.1:8797/x",
    ] {
        assert!(validate_endpoint(ok).is_ok(), "{ok}");
    }
    for bad in [
        "http://0.0.0.0:8797",
        "http://[::]:8797",
        "http://localhost.:8797",
        "http://127.1",
        "http://127.0.0.1.evil.example",
        "http://localhost:",
        "http://localhost:0",
        "http://localhost:99999",
        "http://localhost:80a",
        "http://[::1]x",
        "http://localhost?x=1",
        "http://localhost/x#f",
        "http://localhost\\@evil.example",
        "http://localhost\0",
        "HTTP://localhost",
        "http://",
        "https://",
        "https://localhost./",
    ] {
        assert!(validate_endpoint(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn future_dated_state_rotates() {
    let path = temp_path("state-future");
    let _ = fs::remove_file(&path);
    let cfg = enabled_cfg();
    let first = ensure_state(&cfg, &path, 1000).unwrap().unwrap();
    // Clock rolled back: stored day is now in the future.
    let again = ensure_state(&cfg, &path, 10).unwrap().unwrap();
    assert_ne!(again.install_id, first.install_id);
    assert_eq!(again.created_day, 10);
    clear_state(&path).unwrap();
}

#[cfg(unix)]
#[test]
fn private_files_are_0600_and_planted_tmp_symlink_is_not_followed() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let path = temp_path("state-private");
    let victim = temp_path("state-victim");
    let _ = fs::remove_file(&path);
    fs::write(&victim, "untouched").unwrap();
    let _ = fs::remove_file(path.with_extension("tmp"));
    symlink(&victim, path.with_extension("tmp")).unwrap();
    State {
        install_id: PREVIEW_INSTALL_ID.into(),
        created_day: 1,
    }
    .save(&path)
    .unwrap();
    assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::remove_file(&path).unwrap();
    fs::remove_file(&victim).unwrap();
}

#[test]
fn os_version_cannot_carry_hostname_like_words() {
    for bad in ["myhost", "laptop-of-chris", "host1", "1\u{e9}", "1.0\n", ""] {
        assert!(
            Payload::new(
                PREVIEW_INSTALL_ID,
                bad,
                "x86_64",
                UpdateSuccess::No,
                "unknown"
            )
            .is_err(),
            "{bad:?}"
        );
    }
    for ok in ["unknown", "10.0", "2025.11-rc1"] {
        assert!(
            Payload::new(
                PREVIEW_INSTALL_ID,
                ok,
                "x86_64",
                UpdateSuccess::No,
                "unknown"
            )
            .is_ok(),
            "{ok}"
        );
    }
}

#[test]
fn concurrent_private_writes_never_tear_or_leave_tmp_files() {
    let dir = temp_path("concurrent-dir");
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("f");
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let p = path.clone();
            std::thread::spawn(move || {
                for _ in 0..20 {
                    write_private(&p, format!("{i}").repeat(4096).as_bytes()).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.len(), 4096);
    assert!(text.bytes().all(|b| b == text.as_bytes()[0]));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "no stray tmp files");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn salvage_policy_lock_reads_a_broken_config() {
    assert!(Config::salvage_policy_lock(
        "junk\npolicy = disabled\nenabled=maybe"
    ));
    assert!(!Config::salvage_policy_lock("policy=opt-in\nsurprise=1"));
    assert!(!Config::salvage_policy_lock("# policy=disabled"));
}

#[test]
fn rotation_bounds_and_clock_edges() {
    let s = State {
        install_id: PREVIEW_INSTALL_ID.into(),
        created_day: 100,
    };
    assert!(!s.rotation_due(129, 30));
    assert!(s.rotation_due(130, 30));
    assert!(s.rotation_due(99, 30), "clock rolled back rotates");
    for bad in ["0", "366", "-1", "", "1.5", "99999999999999999999"] {
        assert!(
            Config::parse(&format!("rotation_days={bad}")).is_err(),
            "{bad:?}"
        );
    }
    assert!(Config::parse("rotation_days=1").is_ok());
    assert!(Config::parse("rotation_days=365").is_ok());
}

#[test]
fn store_purges_future_dated_records_and_limiter_ignores_flood_after_cap() {
    let mut store = Store::new(10);
    store.records.push(Record {
        receipt_day: 500,
        payload: payload(),
    });
    store.records.push(Record {
        receipt_day: 95,
        payload: payload(),
    });
    assert_eq!(store.purge(100), 1, "future-dated record is dropped");
    assert_eq!(store.records[0].receipt_day, 95);
    assert_eq!(store.purge(105), 1, "expired at exactly retention");

    let mut rl = RateLimiter::new(2, 3);
    for i in 0..50 {
        let _ = rl.allow(&format!("{i:032x}"), 1);
    }
    assert!(rl.per_id.len() <= 3, "denied ids are not remembered");
    assert!(!rl.allow(&format!("{:032x}", 99), 1));
    assert!(rl.allow(&format!("{:032x}", 99), 2), "new day resets");
}
