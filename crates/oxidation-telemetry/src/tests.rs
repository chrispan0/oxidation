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
        "1.0.0",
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
    assert!(Payload::from_json(&base.replace("\"schema\":2", "\"schema\":3")).is_err());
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
    assert_eq!(store.delete(&payload().install_id, 100), 1);
    assert_eq!(store.purge(100 + 89), 0, "inside retention");
    // Record and its tombstone both expire at the retention boundary.
    assert_eq!(store.purge(100 + 90), 2, "expired at retention boundary");
    // File roundtrip keeps only receipt day + allowlisted payload.
    let mut store = Store::new(90);
    store.ingest(payload(), 123);
    let lines = store.to_lines();
    assert!(lines.starts_with("123 {\"schema\":2,"));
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
    // Plant the symlink at the exact temporary name the writer opens,
    // so a regression from create_new to a symlink-following open fails.
    let tmp = private_tmp_path(&path, 4242);
    let _ = fs::remove_file(&tmp);
    symlink(&victim, &tmp).unwrap();
    assert!(
        write_private_via_tmp(&path, &tmp, b"secret").is_err(),
        "existing symlink at the temp name must fail safely"
    );
    assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");
    assert!(!path.exists(), "failed write must not create the target");
    assert!(
        tmp.symlink_metadata().is_ok(),
        "planted entry is left as found"
    );
    fs::remove_file(&tmp).unwrap();
    State {
        install_id: PREVIEW_INSTALL_ID.into(),
        created_day: 1,
        previous_ids: Vec::new(),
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
        previous_ids: Vec::new(),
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

#[test]
fn zero_per_id_budget_retains_no_ids() {
    let mut limiter = RateLimiter::new(0, 100_000);
    for i in 0..100 {
        assert!(!limiter.allow(&format!("{i:032x}"), 1));
    }
    assert!(
        limiter.per_id.is_empty(),
        "rejected ids must not be retained"
    );
    assert_eq!(limiter.global, 0);
}

#[test]
fn http_endpoint_parts_default_port_and_base_path() {
    assert_eq!(
        http_endpoint_parts("http://localhost").unwrap(),
        ("localhost:80".into(), "localhost".into(), "".into())
    );
    assert_eq!(
        http_endpoint_parts("http://127.0.0.1").unwrap().0,
        "127.0.0.1:80"
    );
    assert_eq!(http_endpoint_parts("http://[::1]").unwrap().0, "[::1]:80");
    assert_eq!(
        http_endpoint_parts("http://127.0.0.1:8797/ingest").unwrap(),
        (
            "127.0.0.1:8797".into(),
            "127.0.0.1:8797".into(),
            "/ingest".into()
        )
    );
    assert_eq!(
        http_endpoint_parts("http://[::1]:8797/ingest/").unwrap().2,
        "/ingest"
    );
    assert!(http_endpoint_parts("http://example.org").is_err());
    // Unknown API paths are refused before any connect attempt.
    assert!(HttpTransport
        .post(
            "http://127.0.0.1:8797",
            "/v1/telemetry HTTP/1.1
Injected: 1",
            "{}"
        )
        .is_err());
    assert!(http_endpoint_parts("https://127.0.0.1").is_err());
}

#[test]
fn http_status_must_be_2xx() {
    assert_eq!(
        parse_http_status(b"HTTP/1.1 202 Accepted\r\n\r\n").unwrap(),
        202
    );
    for bad in [
        &b"HTTP/1.1 500 Internal Server Error\r\n\r\n"[..],
        &b"HTTP/1.1 429 Too Many Requests\r\n\r\n"[..],
        &b"HTTP/1.1 302 Found\r\n\r\n"[..],
        &b"garbage\r\n"[..],
        &b"HTTP/1.1 202 Accepted"[..],
    ] {
        assert!(parse_http_status(bad).is_err(), "{bad:?}");
    }
    assert!(
        parse_http_status(b"HTTP/1.1 500 Internal Server Error\r\n\r\n")
            .unwrap_err()
            .to_string()
            .contains("500")
    );
}

struct FixedStatusTransport(u16);
impl Transport for FixedStatusTransport {
    fn post(&self, _endpoint: &str, _path: &str, _body: &str) -> Result<u16> {
        Ok(self.0)
    }
}

#[test]
fn send_helpers_reject_non_2xx_from_any_transport() {
    let cfg = enabled_cfg();
    assert!(send_payload(&cfg, &payload(), false, &FixedStatusTransport(500)).is_err());
    assert!(send_delete(
        &cfg,
        &payload().install_id,
        false,
        &FixedStatusTransport(500)
    )
    .is_err());
    assert_eq!(
        send_delete(
            &cfg,
            &payload().install_id,
            false,
            &FixedStatusTransport(202)
        )
        .unwrap(),
        SendOutcome::Sent(202)
    );
}

#[test]
fn http_transport_preserves_base_path_and_rejects_500() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    for (response, expect_ok) in [
        ("HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n", true),
        (
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
            false,
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = socket.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            socket.write_all(response.as_bytes()).unwrap();
            String::from_utf8(req).unwrap()
        });
        let result = HttpTransport.post(&format!("http://{addr}/ingest"), "/v1/telemetry", "{}");
        let request = server.join().unwrap();
        assert!(
            request.starts_with("POST /ingest/v1/telemetry HTTP/1.1\r\n"),
            "{request}"
        );
        assert_eq!(result.is_ok(), expect_ok, "{result:?}");
    }
}

#[test]
fn deleted_id_cannot_be_recreated_by_late_send() {
    let mut store = Store::new(90);
    // Delete arrives before the in-flight send: tombstone still applies.
    assert_eq!(store.delete(&payload().install_id, 100), 0);
    assert!(!store.ingest(payload(), 100), "late send dropped");
    assert!(store.records.is_empty());
    // Other ids are unaffected.
    let mut other = payload();
    other.install_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
    assert!(store.ingest(other, 100));
    // Tombstone is hashed in the file, never the raw id, and round-trips.
    let lines = store.to_lines();
    assert!(lines.contains("deleted 100 "), "{lines}");
    assert!(!lines.contains(&payload().install_id), "{lines}");
    let loaded = Store::from_lines(&lines, 90).unwrap();
    assert!(loaded.is_tombstoned(&payload().install_id, 100));
    // After the retention window the tombstone expires with the records.
    let mut store = loaded;
    store.purge(100 + 90);
    assert!(!store.is_tombstoned(&payload().install_id, 100 + 90));
    assert!(store.ingest(payload(), 100 + 90));
    // Corrupt tombstone lines fail closed.
    assert!(Store::from_lines("deleted 100 not-a-hash\n", 90).is_err());
    assert!(Store::from_lines("deleted soon aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", 90).is_err());
}

#[test]
fn pending_delete_roundtrip_grants_no_send_permission() {
    let state_path = temp_path("state-pending");
    let _ = fs::remove_file(&state_path);
    let _ = clear_pending_delete(&state_path);
    assert!(PendingDelete::load(&state_path).unwrap().is_none());
    let pending = PendingDelete {
        install_id: payload().install_id.clone(),
        extra_ids: Vec::new(),
        endpoint: "http://127.0.0.1:8797/ingest".into(),
        tls_pins: tls::PinSet::default(),
    };
    pending.save(&state_path).unwrap();
    assert_eq!(
        PendingDelete::load(&state_path).unwrap(),
        Some(pending.clone())
    );
    // The retry config is disabled: it can delete, never send telemetry.
    let cfg = pending.delete_config();
    assert!(!cfg.enabled);
    let transport = CountingTransport::default();
    assert!(matches!(
        send_payload(&cfg, &payload(), false, &transport),
        Err(Error::Disabled)
    ));
    assert_eq!(transport.calls.get(), 0);
    assert_eq!(
        send_delete(&cfg, &pending.install_id, false, &transport).unwrap(),
        SendOutcome::Sent(202)
    );
    clear_pending_delete(&state_path).unwrap();
    assert!(PendingDelete::load(&state_path).unwrap().is_none());
}

#[test]
fn schema_v2_roundtrip_and_defaults() {
    let p = payload()
        .with_v2("azure", "beta", BootSuccess::No, "kernel-panic")
        .unwrap();
    let json = p.to_json();
    assert!(json.contains(r#""schema":2"#), "{json}");
    assert!(json.contains(r#""codename":"azure""#));
    assert!(json.contains(r#""update_channel":"beta""#));
    assert!(json.contains(r#""boot_success":false"#));
    assert!(json.contains(r#""failure_reason":"kernel-panic""#));
    assert_eq!(Payload::from_json(&json).unwrap(), p);
    // Defaults from the v1-shaped constructor.
    let d = payload();
    assert_eq!(d.codename, "azure");
    assert_eq!(d.update_channel, "beta");
    assert_eq!(d.boot_success, BootSuccess::Unknown);
    assert_eq!(d.failure_reason, "none");
}

#[test]
fn schema_v1_still_accepted_exactly() {
    let v1 = r#"{"schema":1,"install_id":"0123456789abcdef0123456789abcdef","os_version":"10.0","arch":"aarch64","update_success":"unknown","hardware_class":"sbc"}"#;
    let p = Payload::from_json(v1).unwrap();
    assert_eq!(p.arch, "aarch64");
    assert_eq!(p.codename, "azure");
    // v1 with a v2 field mixed in is rejected, not ignored.
    let mixed = format!("{},\"boot_success\":true}}", v1.trim_end_matches('}'));
    assert!(Payload::from_json(&mixed).is_err());
    // Store lines written by a v1 receiver still load.
    let store = Store::from_lines(&format!("20000 {v1}\n"), 90).unwrap();
    assert_eq!(store.records.len(), 1);
}

#[test]
fn schema_v2_rejects_free_text_and_bad_enums() {
    let base = payload()
        .with_v2("azure", "stable", BootSuccess::Yes, "none")
        .unwrap()
        .to_json();
    for poisoned in [
        base.replace(
            r#""failure_reason":"none""#,
            r#""failure_reason":"it broke at 3am""#,
        ),
        base.replace(
            r#""update_channel":"stable""#,
            r#""update_channel":"nightly""#,
        ),
        base.replace(r#""codename":"azure""#, r#""codename":"Azure; rm -rf""#),
        base.replace(r#""codename":"azure""#, r#""codename":"""#),
        base.replace(r#""boot_success":true"#, r#""boot_success":"yes""#),
        // Missing a v2 field.
        base.replace(r#","failure_reason":"none""#, ""),
        // Extra identifier fields stay rejected in v2.
        format!("{},\"ip\":\"203.0.113.7\"}}", base.trim_end_matches('}')),
        format!("{},\"hostname\":\"secret\"}}", base.trim_end_matches('}')),
    ] {
        assert!(
            Payload::from_json(&poisoned).is_err(),
            "must reject {poisoned}"
        );
    }
    assert!(payload()
        .with_v2("azure", "beta", BootSuccess::No, "free text")
        .is_err());
}

#[test]
fn delete_accepts_v1_and_v2() {
    let id = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        parse_delete_json(&delete_payload_json(id).unwrap()).unwrap(),
        id
    );
    let v1 = format!(r#"{{"schema":1,"action":"delete","install_id":"{id}"}}"#);
    assert_eq!(parse_delete_json(&v1).unwrap(), id);
}

#[test]
fn duplicate_sends_are_idempotent_per_id_per_day() {
    // Audit regression: 4 sends from one id used to file 4 records
    // (and the 5th hit the rate limit), overcounting installs.
    let mut store = Store::new(90);
    for _ in 0..4 {
        assert!(store.ingest(payload(), 100));
    }
    assert_eq!(store.records.len(), 1, "same id + day = one record");
    assert!(store.has_exact(&payload(), 100));
    assert!(!store.has_exact(&payload(), 101));
    // A changed payload same id/day replaces, latest outcome wins.
    let mut changed = payload();
    changed.boot_success = BootSuccess::No;
    changed.failure_reason = "kernel-panic".into();
    assert!(store.ingest(changed.clone(), 100));
    assert_eq!(store.records.len(), 1);
    assert_eq!(store.records[0].payload, changed);
    // Next day is a new record; another id same day is a new record.
    assert!(store.ingest(payload(), 101));
    let mut other = payload();
    other.install_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
    assert!(store.ingest(other, 101));
    assert_eq!(store.records.len(), 3);
    // Legacy store lines with duplicates collapse on load, last wins.
    let lines = format!(
        "100 {0}\n100 {0}\n100 {1}\n",
        payload().to_json(),
        changed.to_json()
    );
    let loaded = Store::from_lines(&lines, 90).unwrap();
    assert_eq!(loaded.records.len(), 1);
    assert_eq!(loaded.records[0].payload, changed);
}

#[test]
fn os_release_version_never_reports_el_platform() {
    // Shipped image: VERSION is the Oxidation version, VERSION_ID=10
    // is the EL platform version for bootc-image-builder.
    let shipped = "NAME=\"Oxidation OS\"\nVERSION=\"1.1.0\"\nID=\"oxidation\"\nVERSION_ID=\"10\"\nVARIANT=\"Azure\"\nVARIANT_ID=\"azure\"\n";
    assert_eq!(
        parse_os_release(shipped),
        ("1.1.0".to_owned(), "azure".to_owned())
    );
    // Installer branding form that used to fall back to "10".
    let branding = "VERSION=\"1.1.0 (Azure)\"\nID=oxidation\nVERSION_ID=\"1.1\"\n";
    assert_eq!(
        parse_os_release(branding),
        ("1.1.0".to_owned(), "azure".to_owned())
    );
    // Oxidation with no usable VERSION reports unknown, never "10".
    let bare = "ID=oxidation\nVERSION_ID=\"10\"\n";
    assert_eq!(parse_os_release(bare).0, "unknown");
    // Non-Oxidation dev host preview may still use VERSION_ID.
    let dev = "ID=fedora\nVERSION_ID=43\n";
    assert_eq!(parse_os_release(dev).0, "43");
    assert_eq!(parse_os_release("").0, "unknown");
}

#[test]
fn rotation_keeps_previous_ids_for_opt_out_deletion() {
    let cfg = enabled_cfg();
    let path = temp_path("state-history");
    let _ = fs::remove_file(&path);
    let first = ensure_state(&cfg, &path, 100).unwrap().unwrap();
    let rotated = ensure_state(&cfg, &path, 100 + DEFAULT_ROTATION_DAYS)
        .unwrap()
        .unwrap();
    assert_ne!(rotated.install_id, first.install_id);
    // Opt-out deletion set covers the rotated-away id too.
    assert_eq!(
        rotated.all_ids(100 + DEFAULT_ROTATION_DAYS),
        vec![rotated.install_id.clone(), first.install_id.clone()]
    );
    // History survives a save/load roundtrip (0600 state file).
    let loaded = State::load(&path).unwrap().unwrap();
    assert_eq!(loaded, rotated);
    // Explicit rotate preserves history the same way.
    let again = rotate_state(&cfg, &path, 100 + DEFAULT_ROTATION_DAYS + 1)
        .unwrap()
        .unwrap();
    assert_eq!(again.all_ids(100 + DEFAULT_ROTATION_DAYS + 1).len(), 3);
    // Past the 90-day server retention window, old ids drop out of
    // the deletion set (their records have expired server-side).
    let later = again.all_ids(100 + DEFAULT_RETENTION_DAYS + DEFAULT_ROTATION_DAYS + 2);
    assert_eq!(later, vec![again.install_id.clone()]);
    clear_state(&path).unwrap();
}

#[test]
fn rotation_at_history_cap_keeps_newest_previous_id() {
    let outgoing = format!("{:032x}", 999u32);
    let state = State {
        install_id: outgoing.clone(),
        created_day: 100,
        previous_ids: (0..16u32).map(|i| (format!("{i:032x}"), 100)).collect(),
    };
    let rotated = rotated_state(state, 101).unwrap();
    assert_eq!(rotated.previous_ids.len(), 16);
    // The just-rotated-away id is the one most likely to still have
    // live server records; the cap must evict the oldest entry, not
    // the newest, or opt-out deletion silently skips it.
    assert!(rotated.all_ids(101).contains(&outgoing));
    assert!(
        !rotated
            .previous_ids
            .iter()
            .any(|(id, _)| id == &format!("{:032x}", 0u32))
    );
}

#[test]
fn pending_delete_carries_multiple_ids_and_old_format_loads() {
    let state_path = temp_path("state-pending-multi");
    let _ = fs::remove_file(&state_path);
    let _ = clear_pending_delete(&state_path);
    let pending = PendingDelete {
        install_id: "0123456789abcdef0123456789abcdef".into(),
        extra_ids: vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()],
        endpoint: "http://127.0.0.1:8797".into(),
        tls_pins: tls::PinSet::default(),
    };
    pending.save(&state_path).unwrap();
    let loaded = PendingDelete::load(&state_path).unwrap().unwrap();
    assert_eq!(loaded, pending);
    assert_eq!(loaded.all_ids().len(), 2);
    // Records written before multi-id deletion (no extra_ids line).
    fs::write(
        pending_delete_path(&state_path),
        "install_id=0123456789abcdef0123456789abcdef\nendpoint=http://127.0.0.1:8797\ntls_pins=\n",
    )
    .unwrap();
    let loaded = PendingDelete::load(&state_path).unwrap().unwrap();
    assert_eq!(loaded.all_ids(), vec![pending.install_id.clone()]);
    clear_pending_delete(&state_path).unwrap();
}
