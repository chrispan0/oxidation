//! Cross-surface parity: shared inputs must be accepted or rejected
//! identically by the answer file, GUI form, TUI review, Kickstart
//! renderer and preflight. Nothing here touches a disk.

use crate::tui::{Command, Status, Step, Wizard};
use crate::{
    answers_from, gui, parse_answer_file, preflight, render_kickstart, to_answer_file, Answers,
};

const KEY: &str = crate::rules::fixtures::ED25519;
const HASH: &str = crate::rules::fixtures::HASH;

fn valid() -> Answers {
    Answers {
        hostname: "ox-01.example".into(),
        timezone: "America/Toronto".into(),
        disk: "/dev/vda".into(),
        wipe: true,
        image: "registry.example:5000/oxidation:1.0".into(),
        ssh_authorized_keys: vec![KEY.into()],
        dhcp: false,
        address: Some("192.0.2.10/24".into()),
        gateway: Some("192.0.2.1".into()),
        dns: vec!["192.0.2.53".into()],
        ..Answers::default()
    }
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn gui_status(a: &Answers) -> u16 {
    assert!(a.password_hash.is_none(), "GUI supports SSH keys only");
    let field = |k: &str, v: &str| format!("{k}={}", encode(v));
    let form = [
        field("disk", &a.disk),
        field("efi", &a.efi_size_mib.to_string()),
        field("boot", &a.boot_size_mib.to_string()),
        field("wipe", &a.wipe.to_string()),
        field("dhcp", &a.dhcp.to_string()),
        field("address", a.address.as_deref().unwrap_or("")),
        field("gateway", a.gateway.as_deref().unwrap_or("")),
        field("dns", &a.dns.join(",")),
        field("hostname", &a.hostname),
        field("timezone", &a.timezone),
        field("locale", &a.locale),
        field("username", &a.username),
        field("keys", &a.ssh_authorized_keys.join("\n")),
        field("image", &a.image),
    ]
    .join("&");
    let request = format!(
        "POST /api/validate HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        form.len()
    );
    gui::gui_response(request.as_bytes()).0
}

fn file_accepts(a: &Answers) -> bool {
    parse_answer_file(&to_answer_file(a)).is_ok_and(|map| answers_from(&map).is_ok())
}

fn tui_accepts(a: &Answers) -> bool {
    let mut wizard = Wizard::new(a.clone(), Step::Review);
    wizard.apply(Command::Confirm);
    wizard.status == Status::Confirmed
}

fn preflight_blockers(a: &Answers) -> usize {
    preflight::run(a)
        .iter()
        .filter_map(|stage| stage.blockers.as_ref())
        .map(Vec::len)
        .sum()
}

/// Surfaces that can express `a` must all agree; the GUI answers 200 only
/// for acceptance (400/413/422 are rejections).
fn verdicts(a: &Answers) -> [bool; 4] {
    [
        file_accepts(a),
        gui_status(a) == 200,
        tui_accepts(a),
        render_kickstart(a, crate::KickstartMode::Locked).is_ok(),
    ]
}

#[test]
fn valid_config_is_accepted_identically_everywhere() {
    let a = valid();
    assert_eq!(verdicts(&a), [true; 4]);
    // Only the destructive-install pins block a plain valid config.
    let report = preflight::render(&preflight::run(&a));
    assert_eq!(report.1, 2, "{}", report.0);
    assert!(report.0.contains("[ok] validate"), "{}", report.0);
    assert!(report.0.contains("[ok] kickstart renders"), "{}", report.0);
    assert!(
        report.0.contains("disk.serial is not pinned"),
        "{}",
        report.0
    );
}

#[test]
fn hash_validation_agrees_on_surfaces_that_support_it() {
    for (hash, valid_hash) in [
        (HASH, true),
        ("hunter2", false),
        ("$6$secret", false),
        ("!", false),
    ] {
        let mut a = valid();
        a.password_hash = Some(hash.into());
        assert_eq!(file_accepts(&a), valid_hash);
        assert_eq!(tui_accepts(&a), valid_hash);
        assert_eq!(
            render_kickstart(&a, crate::KickstartMode::AdminPassword).is_ok(),
            valid_hash
        );
        assert_eq!(
            render_kickstart(&a, crate::KickstartMode::Locked).is_ok(),
            valid_hash
        );
        let (report, _) = preflight::render(&preflight::run(&a));
        assert_eq!(report.contains("[ok] validate"), valid_hash);
        assert_eq!(report.contains("[BLOCKED] validate"), !valid_hash);
        if valid_hash {
            assert!(!report.contains(HASH));
        }
    }
}

#[test]
fn invalid_inputs_are_rejected_identically_everywhere() {
    let long_host = format!("{}.example", "a".repeat(64));
    let many_keys: Vec<String> = (0..17).map(|i| format!("{KEY}{i}")).collect();
    let many_dns: Vec<String> = (0..9).map(|i| format!("192.0.2.{i}")).collect();
    type Mutation = Box<dyn Fn(&mut Answers)>;
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "hostname space",
            Box::new(|a| a.hostname = "bad host".into()),
        ),
        (
            "hostname label",
            Box::new(move |a| a.hostname = long_host.clone()),
        ),
        ("username root", Box::new(|a| a.username = "root".into())),
        ("username inject", Box::new(|a| a.username = "a;b".into())),
        ("disk partition", Box::new(|a| a.disk = "/dev/vda1".into())),
        (
            "disk inject",
            Box::new(|a| a.disk = "/dev/vda --all".into()),
        ),
        (
            "disk newline",
            Box::new(|a| a.disk = "/dev/vda\n%post".into()),
        ),
        (
            "disk traversal",
            Box::new(|a| a.disk = "/dev/../etc".into()),
        ),
        ("disk empty", Box::new(|a| a.disk.clear())),
        ("timezone bare", Box::new(|a| a.timezone = "Mars".into())),
        (
            "timezone inject",
            Box::new(|a| a.timezone = "Europe/Paris;x".into()),
        ),
        ("locale loose", Box::new(|a| a.locale = "en_US".into())),
        (
            "locale inject",
            Box::new(|a| a.locale = "en_US.UTF-8\n%post".into()),
        ),
        (
            "image no tag",
            Box::new(|a| a.image = "registry.example:5000/os".into()),
        ),
        ("image inject", Box::new(|a| a.image = "img:1 --x".into())),
        (
            "key quote",
            Box::new(|a| a.ssh_authorized_keys = vec!["ssh-rsa AAAA \"x".into()]),
        ),
        (
            "key backslash",
            Box::new(|a| a.ssh_authorized_keys = vec!["ssh-rsa AAAA c\\".into()]),
        ),
        (
            "key bad kind",
            Box::new(|a| a.ssh_authorized_keys = vec!["ssh-dsa AAAA".into()]),
        ),
        (
            "key placeholder",
            Box::new(|a| a.ssh_authorized_keys = vec!["ssh-rsa AAAA...REPLACE-ME x".into()]),
        ),
        (
            "image short digest",
            Box::new(|a| a.image = "ghcr.io/x/y@sha256:ab12".into()),
        ),
        (
            "image upper digest",
            Box::new(|a| a.image = format!("ghcr.io/x/y@sha256:{}", "A".repeat(64))),
        ),
        (
            "key duplicate",
            Box::new(|a| a.ssh_authorized_keys = vec![KEY.into(), KEY.into()]),
        ),
        (
            "key too many",
            Box::new(move |a| a.ssh_authorized_keys = many_keys.clone()),
        ),
        ("no login", Box::new(|a| a.ssh_authorized_keys.clear())),
        (
            "dns duplicate",
            Box::new(|a| a.dns = vec!["192.0.2.53".into(), "192.0.2.53".into()]),
        ),
        ("dns too many", Box::new(move |a| a.dns = many_dns.clone())),
        (
            "dns inject",
            Box::new(|a| a.dns = vec!["192.0.2.53\n%post".into()]),
        ),
        ("efi too small", Box::new(|a| a.efi_size_mib = 0)),
    ];
    for (name, mutate) in cases {
        let mut a = valid();
        mutate(&mut a);
        assert_eq!(verdicts(&a), [false; 4], "{name}: {a:?}");
        assert!(preflight_blockers(&a) > 0, "{name}");
    }
}

#[test]
fn placeholder_key_is_rejected_everywhere_except_the_explicit_example() {
    let mut a = valid();
    a.ssh_authorized_keys = vec!["ssh-ed25519 AAAA...REPLACE-ME admin@example".into()];
    // answer file, GUI form, TUI review and plain Kickstart all refuse it.
    assert_eq!(verdicts(&a), [false; 4]);
    assert!(preflight_blockers(&a) > 0);
    let errors = crate::validate(&a);
    assert!(
        errors.iter().any(|e| e.contains("placeholder")),
        "{errors:?}"
    );
    let report = preflight::render(&preflight::run(&a));
    assert!(report.0.contains("[BLOCKED] validate"), "{}", report.0);
    assert!(report.0.contains("placeholder"), "{}", report.0);
    // Only the explicit example path renders, and it keeps its warning.
    let shipped = crate::example_answers().unwrap();
    assert!(render_kickstart(&shipped, crate::KickstartMode::Locked).is_err());
    assert!(render_kickstart(&shipped, crate::KickstartMode::Example).is_ok());
    let (text, code) = crate::run(&["--kickstart".to_string()]);
    assert_eq!(code, 0);
    assert!(text.starts_with("# WARNING: EXAMPLE ONLY"), "{text}");
    // The example file itself is not a valid answer file for real use.
    assert!(!file_accepts(&shipped));
    assert_eq!(
        crate::run(&["--print-example".to_string()]).0,
        crate::EXAMPLE
    );
    // wipe=false is a valid config that Kickstart refuses; preflight says so.
    let mut a = valid();
    a.wipe = false;
    assert!(file_accepts(&a) && gui_status(&a) == 200 && tui_accepts(&a));
    assert!(render_kickstart(&a, crate::KickstartMode::Locked).is_err());
    assert!(preflight_blockers(&a) > 0);
}

#[test]
fn preflight_requires_backup_location_and_substantive_rollback_plan() {
    let mut a = valid();
    a.disk_serial = Some("WD-12345678".into());
    a.disk_size_bytes = Some(64 * 1024 * crate::safety::MIB);
    a.wipe_phrase = Some("WIPE /dev/vda SERIAL WD-12345678".into());
    a.backup_verified = true;
    a.rollback_plan = Some("  restore  ".into());
    let (report, code) = preflight::render(&preflight::run(&a));
    assert_eq!(code, 2, "{report}");
    assert!(
        report.contains("safety.backup_location is missing"),
        "{report}"
    );
    assert!(
        report.contains("safety.rollback_plan is too short"),
        "{report}"
    );

    a.backup_location = Some("/media/backup/vda.img".into());
    a.rollback_plan = Some("restore the disk image from rescue media".into());
    let (report, code) = preflight::render(&preflight::run(&a));
    assert_eq!(code, 0, "{report}");
}

#[test]
fn preflight_is_deterministic_and_skips_after_invalid_config() {
    let mut a = valid();
    a.hostname = "bad host".into();
    let first = preflight::render(&preflight::run(&a));
    assert_eq!(first, preflight::render(&preflight::run(&a)));
    assert_eq!(first.1, 2);
    assert!(first.0.contains("[BLOCKED] validate"), "{}", first.0);
    assert!(
        first.0.contains("[skipped] kickstart renders"),
        "{}",
        first.0
    );
    assert!(first.0.contains("nothing executed"));
}

#[test]
fn preflight_cli_requires_answer_file_and_reports_example_blockers() {
    for args in [vec!["--preflight"], vec!["--answer-file", "--preflight"]] {
        let args: Vec<String> = args.into_iter().map(String::from).collect();
        let (message, code) = crate::run(&args);
        assert_eq!(code, 2);
        assert!(message.contains("usage:"), "{message}");
    }
    let dir = std::env::temp_dir().join(format!("ox-inst-preflight-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("answers.toml");
    // The shipped placeholder key is rejected before any stage runs.
    std::fs::write(&path, crate::EXAMPLE).unwrap();
    let args = ["--answer-file", path.to_str().unwrap(), "--preflight"].map(String::from);
    let (rejected, code) = crate::run(&args);
    assert_eq!(code, 2, "{rejected}");
    assert!(rejected.contains("placeholder"), "{rejected}");
    std::fs::write(
        &path,
        crate::EXAMPLE.replace("AAAA...REPLACE-ME", crate::rules::fixtures::ED25519_BLOB),
    )
    .unwrap();
    let (first, code) = crate::run(&args);
    assert_eq!(code, 2, "{first}");
    assert!(
        first.contains("[BLOCKED] destructive-install pins"),
        "{first}"
    );
    assert_eq!(crate::run(&args).0, first);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn digest_and_backup_hash_must_be_64_lowercase_hex() {
    let digest = |hex: &str| format!("ghcr.io/x/y@sha256:{hex}");
    let mut a = valid();
    a.image = digest(&"ab".repeat(32));
    assert!(crate::validate(&a).is_empty());
    a.backup_sha256 = Some("0f".repeat(32));
    assert!(crate::validate(&a).is_empty());
    for bad in [
        "ab12",
        &"a".repeat(63),
        &"a".repeat(65),
        &"A".repeat(64),
        &"g".repeat(64),
        "",
    ] {
        let mut a = valid();
        a.image = digest(bad);
        assert!(!crate::validate(&a).is_empty(), "image {bad:?}");
        let mut a = valid();
        a.backup_sha256 = Some(bad.to_string());
        let errors = crate::validate(&a);
        assert!(
            errors.iter().any(|e| e.contains("backup_sha256")),
            "{bad:?}"
        );
        assert_eq!(gui_status(&a), 200, "GUI form has no backup field");
    }
}

#[test]
fn interactive_output_is_not_written_when_answers_are_invalid() {
    let dir = std::env::temp_dir().join(format!("ox-inst-out-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("answers.toml");
    let path_str = path.to_str().unwrap();
    let mut bad = valid();
    bad.hostname = "bad host".into();
    let (message, code) = crate::write_answer_file(path_str, &bad).unwrap_err();
    assert_eq!(code, 2);
    assert!(
        message.contains("not writing") && message.contains("hostname"),
        "{message}"
    );
    assert!(!path.exists());
    crate::write_answer_file(path_str, &valid()).unwrap();
    assert!(file_accepts(&valid()) && path.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}
