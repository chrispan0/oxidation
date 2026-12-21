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
