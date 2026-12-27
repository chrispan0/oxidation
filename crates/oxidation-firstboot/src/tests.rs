use super::*;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG/l/UfpPUNlWXG2ZBicGB2kZtLaPgZQe5d1bfQy2+N9 test@example";
const RSA_KEY: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDDeZExX5c8ljHCLt6dk+heX7e15rKp86zuSzlbpZw64wcUfQieETAFY24Eyps6iBZ9V1c9Kf2Tr4UuTkMYplH67k8mCQDpQoovKKgA+8HzYc0F+EpbMRqoHl1PJF8+Tg26EkBd3kvKEp5dzILCaxToerRrYZIc5r/fmenqcJWyZCbF1+K3LSDhcZFMKC+tm5JruAKGg3DSQrhPiAKBFBR1tSQwaFnUPKYPrI3k+tSerBKJxB4SgG6CR7KH3HN7I6FXWV692/SJu7y7nusowtngW9l4k/VaxT6d/rchxtKMJJOtLyn3y4TSd/JoSFqijrw+3GkdqjVYk0PnRjcE/UKJ";
const AUTHORIZED_KEYS: &str = "home/admin/.ssh/authorized_keys";

fn options(args: &[&str]) -> Result<Options, String> {
    parse(args.iter().map(|arg| (*arg).into()))
}

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "oxidation-firstboot-test-{}-{id}",
                std::process::id()
            ));
            match fs::create_dir(&root) {
                Ok(()) => return Self(root),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create test root: {error}"),
            }
        }
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.0.join(path)).unwrap()
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn rejects_invalid_configuration() {
    for (flag, value, hint) in [
        ("--hostname", "bad..host", HOST_HINT),
        ("--user", "root", USER_HINT),
        ("--user", "../escape", USER_HINT),
        ("--ssh-key", "ssh-ed25519 bad!data", KEY_HINT),
        ("--ssh-key", "ssh-ed25519 AAAA\nssh-rsa BBBB", KEY_HINT),
        ("--ssh-key", "ssh-ed25519 AAAA", KEY_HINT),
        ("--timezone", "America/../UTC", ZONE_HINT),
        ("--firewall-service", "ssh;reboot", SERVICE_HINT),
    ] {
        assert_eq!(
            options(&[flag, value]).err().unwrap(),
            format!("{flag}: {hint}")
        );
    }
}

#[test]
fn apply_enforces_linux_hostname_length_before_staging() {
    let root = TestRoot::new();
    let too_long = format!("{}.bc", "a".repeat(62));
    let at_limit = format!("{}.b", "a".repeat(62));

    assert_eq!(
        run_args(&[
            "--apply",
            "--root",
            root_arg(&root),
            "--hostname",
            &too_long
        ]),
        Err((format!("--hostname: {HOST_HINT}"), 2))
    );
    assert!(fs::read_dir(&root.0).unwrap().next().is_none());

    assert_eq!(
        run_args(&[
            "--apply",
            "--root",
            root_arg(&root),
            "--hostname",
            &at_limit
        ]),
        Ok(0)
    );
    assert_eq!(root.read("etc/hostname"), format!("{at_limit}\n"));
    assert!(stamp_exists(&root.0).unwrap());
}

#[test]
fn locale_defaults_and_validates_cli_values() {
    assert_eq!(options(&[]).unwrap().config.locale, "en_US.UTF-8");
    for locale in ["en_US.UTF-8", "fr_CA.UTF-8", "C.UTF-8", "POSIX"] {
        assert_eq!(
            options(&["--locale", locale]).unwrap().config.locale,
            locale
        );
    }
    for locale in [
        "en.UTF-8",
        "EN_us.UTF-8",
        "eng_US.UTF-8",
        "en_US.utf8",
        "én_US.UTF-8",
        "en_US.UTF-8\nLANG=C.UTF-8",
        "en_US.UTF-8\t",
        "en_US.UTF-8;id",
        "$(id)",
    ] {
        assert_eq!(
            options(&["--locale", locale]).err().as_deref(),
            Some(format!("--locale: {LOCALE_HINT}").as_str()),
            "{locale:?}"
        );
    }
    assert!(options(&["--locale"]).is_err());
}

#[test]
fn keymap_validates_cli_values() {
    assert!(options(&[]).unwrap().config.keymap.is_none());
    for keymap in ["us", "de-latin1", "uk", "1", "a_b", &"a".repeat(32)] {
        assert_eq!(
            options(&["--keymap", keymap])
                .unwrap()
                .config
                .keymap
                .as_deref(),
            Some(keymap)
        );
    }
    for keymap in [
        "_us",
        "-us",
        "US",
        "dé",
        "us intl",
        "us/intl",
        "us\nKEYMAP=uk",
        "us;id",
        &"a".repeat(33),
    ] {
        assert_eq!(
            run_args(&["--keymap", keymap]),
            Err((format!("--keymap: {KEYMAP_HINT}"), 2)),
            "{keymap:?}"
        );
    }
    for args in [
        &["--keymap"][..],
        &["--keymap", ""],
        &["--keymap", "--dry-run"],
    ] {
        assert_eq!(run_args(args), Err(("--keymap requires a value".into(), 2)));
    }
}

#[test]
fn plan_lists_keymap_only_when_requested() {
    let config = options(&["--keymap", "de-latin1"]).unwrap().config;
    assert!(config
        .plan()
        .contains("\nWrite /etc/vconsole.conf with KEYMAP=de-latin1\n"));
    assert!(!Config::default().plan().contains("vconsole.conf"));
}

#[test]
fn rejects_invalid_flag_combinations() {
    for (args, error) in [
        (&["--unknown"][..], "unknown flag --unknown"),
        (&["--apply"][..], "--apply requires --root DIR"),
        (
            &["--apply", "--root", "/tmp", "--dry-run"][..],
            "--apply conflicts with --dry-run",
        ),
    ] {
        assert_eq!(options(args).err().as_deref(), Some(error));
    }
}

#[test]
fn plan_lists_commands_and_counts_unique_keys() {
    let config = options(&[
        "--hostname",
        "node-01",
        "--timezone",
        "America/Toronto",
        "--locale",
        "fr_CA.UTF-8",
        "--ssh-key",
        KEY,
        "--ssh-key",
        &format!("{KEY} other-comment"),
        "--ssh-key",
        RSA_KEY,
        "--firewall-service",
        "ssh",
    ])
    .unwrap()
    .config;
    let plan = config.plan();
    for line in [
        "hostnamectl set-hostname node-01",
        "timedatectl set-timezone America/Toronto",
        "Write /etc/locale.conf with LANG=fr_CA.UTF-8",
        "useradd -m -G wheel -p '!' admin",
        "firewall-cmd --permanent --add-service=ssh",
        "sshd -t && systemctl reload sshd",
        "systemctl enable --now oxidation-bootc-check.timer",
        "Install 2 SSH public key(s)",
        "PasswordAuthentication no",
    ] {
        assert!(plan.contains(line), "missing {line:?}");
    }
    assert!(!plan.contains("add-service=cockpit"));
}

#[test]
fn apply_stages_files_and_repairs_ssh_permissions() {
    let root = TestRoot::new();
    let config = options(&[
        "--hostname",
        "node-01",
        "--locale",
        "fr_CA.UTF-8",
        "--ssh-key",
        KEY,
    ])
    .unwrap()
    .config;
    let path = root.0.join(AUTHORIZED_KEYS);
    let ssh_dir = path.parent().unwrap();
    fs::create_dir_all(ssh_dir).unwrap();
    fs::write(&path, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(ssh_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let written = staging::apply(&root.0, &config).unwrap();
    assert_eq!(root.read("etc/hostname"), "node-01\n");
    assert_eq!(root.read("etc/locale.conf"), "LANG=fr_CA.UTF-8\n");
    assert!(written.iter().any(|path| path == "etc/locale.conf"));
    assert!(root
        .read("etc/oxidation/firstboot.toml")
        .contains("locale = \"fr_CA.UTF-8\"\n"));
    assert_eq!(root.read(AUTHORIZED_KEYS), format!("{KEY}\n"));
    assert_eq!(
        root.read("etc/ssh/sshd_config.d/60-oxidation-firstboot.conf"),
        config.sshd()
    );
    assert_eq!(root.read(FIREWALL_PLAN), config.firewall());
    assert_eq!(
        root.read("etc/systemd/system/oxidation-bootc-check.timer"),
        TIMER
    );
    assert_eq!(
        root.read("etc/systemd/system/oxidation-bootc-check.service"),
        SERVICE
    );
    assert_eq!(root.read(STAMP), "configuration staged\n");
    assert_eq!(written.last().unwrap(), STAMP);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(ssh_dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
}

#[test]
fn apply_merges_keys_and_reapply_does_not_duplicate_them() {
    let root = TestRoot::new();
    let path = root.0.join(AUTHORIZED_KEYS);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let restricted = format!("command=\"echo with spaces\",restrict {RSA_KEY} original");
    let existing = [b"# existing keys \xff\n".as_slice(), restricted.as_bytes()].concat();
    fs::write(&path, &existing).unwrap();
    let config = options(&[
        "--ssh-key",
        KEY,
        "--ssh-key",
        &format!("{KEY} different"),
        "--ssh-key",
        &format!("{RSA_KEY} new-comment"),
    ])
    .unwrap()
    .config;

    let expected = [existing.as_slice(), format!("\n{KEY}\n").as_bytes()].concat();
    for _ in 0..2 {
        staging::apply(&root.0, &config).unwrap();
        assert_eq!(fs::read(&path).unwrap(), expected);
    }
    staging::apply(&root.0, &Config::default()).unwrap();
    assert_eq!(fs::read(&path).unwrap(), expected);
}

#[test]
fn no_auto_updates_omits_timer_and_service() {
    let root = TestRoot::new();
    let config = options(&["--no-auto-updates"]).unwrap().config;
    staging::apply(&root.0, &config).unwrap();
    assert!(!root
        .0
        .join("etc/systemd/system/oxidation-bootc-check.timer")
        .exists());
    assert!(!root
        .0
        .join("etc/systemd/system/oxidation-bootc-check.service")
        .exists());
    assert!(!config.plan().contains("systemctl enable --now"));
}

#[test]
fn interactive_accepts_scripted_input_and_retries_invalid_values() {
    let mut config = Config::default();
    let too_long = format!("{}.bc", "a".repeat(62));
    let input = format!(
        "bad host\n{too_long}\nnode-02\nAmerica/Toronto\nfr_CA.UTF-8\t\nfr_CA.UTF-8\noperator\n{KEY}\n{KEY}\n\nssh, ssh\nno\ny\n"
    );
    let mut output = Vec::new();
    assert!(interactive(&mut config, input.as_bytes(), &mut output, "dry-run").unwrap());
    assert_eq!(config.hostname, "node-02");
    assert_eq!(config.timezone, "America/Toronto");
    assert_eq!(config.locale, "fr_CA.UTF-8");
    assert_eq!(config.username, "operator");
    assert_eq!(config.keys.len(), 1);
    assert_eq!(config.services, ["ssh"]);
    assert!(!config.auto_updates);
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains(HOST_HINT));
    assert!(output.contains(LOCALE_HINT));
    assert!(output.contains("\n  locale: fr_CA.UTF-8\n"));
}

#[cfg(unix)]
#[test]
fn apply_refuses_directory_and_file_symlinks() {
    use std::os::unix::fs::symlink;

    let root = TestRoot::new();
    let outside = TestRoot::new();
    let etc = root.0.join("etc");
    let target = outside.0.join("hostname");
    fs::write(&target, "outside\n").unwrap();
    symlink(&outside.0, &etc).unwrap();
    assert!(staging::apply(&root.0, &Config::default()).is_err());
    fs::remove_file(&etc).unwrap();
    fs::create_dir(&etc).unwrap();
    symlink(&target, etc.join("hostname")).unwrap();
    assert!(staging::apply(&root.0, &Config::default()).is_err());
    assert_eq!(outside.read("hostname"), "outside\n");
    assert!(!root.0.join(STAMP).exists());
}

#[cfg(unix)]
#[test]
fn apply_replaces_hard_link_without_modifying_its_target() {
    let root = TestRoot::new();
    let outside = TestRoot::new();
    let target = outside.0.join("hostname");
    fs::write(&target, "outside\n").unwrap();
    fs::create_dir(root.0.join("etc")).unwrap();
    fs::hard_link(&target, root.0.join("etc/hostname")).unwrap();
    staging::apply(&root.0, &Config::default()).unwrap();
    assert_eq!(outside.read("hostname"), "outside\n");
    assert_eq!(root.read("etc/hostname"), "oxidation\n");
}

fn run_args(args: &[&str]) -> Result<u8, (String, u8)> {
    run(args.iter().map(|arg| (*arg).into()).collect())
}

fn root_arg(root: &TestRoot) -> &str {
    root.0.to_str().unwrap()
}

// Accepts the default hostname, timezone, locale and user, then continues with `tail`.
fn answers(tail: &str) -> String {
    format!("\n\n\n\n{tail}")
}

#[test]
fn status_reports_not_staged_then_staged_without_secrets() {
    let root = TestRoot::new();
    let dir = root_arg(&root);
    assert_eq!(run_args(&["--status", "--root", dir]), Ok(3));
    run_args(&[
        "--apply",
        "--root",
        dir,
        "--hostname",
        "n1",
        "--ssh-key",
        KEY,
    ])
    .unwrap();
    assert_eq!(run_args(&["--status", "--root", dir]), Ok(0));
    // A tampered summary must not leak unlisted lines such as key material.
    let summary = root.read("etc/oxidation/firstboot.toml");
    fs::write(
        root.0.join("etc/oxidation/firstboot.toml"),
        format!("{summary}ssh_key = \"{KEY}\"\n"),
    )
    .unwrap();
    let (staged, text) = status_report(&root.0).unwrap();
    assert!(staged);
    assert!(text.contains("hostname = \"n1\"") && text.contains("ssh_key_count = 1"));
    assert!(text.contains("\n  locale = \"en_US.UTF-8\"\n"));
    assert!(!text.contains("\n  keymap ="));
    assert!(!root.0.join("etc/vconsole.conf").exists());
    assert!(!text.contains("AAAA") && !text.contains("test@example"));
}

#[test]
fn apply_stages_keymap_and_status_reports_it() {
    let root = TestRoot::new();
    let config = options(&["--keymap", "uk"]).unwrap().config;
    let written = staging::apply(&root.0, &config).unwrap();
    assert!(written.iter().any(|path| path == "etc/vconsole.conf"));
    assert_eq!(root.read("etc/vconsole.conf"), "KEYMAP=uk\n");
    assert_eq!(run_args(&["--status", "--root", root_arg(&root)]), Ok(0));
    let (staged, text) = status_report(&root.0).unwrap();
    assert!(staged);
    assert!(text.contains("\n  keymap = \"uk\"\n"));
}

#[test]
fn status_reports_legacy_summary_without_locale() {
    let root = TestRoot::new();
    let summary = root.0.join("etc/oxidation/firstboot.toml");
    let stamp = root.0.join(STAMP);
    fs::create_dir_all(summary.parent().unwrap()).unwrap();
    fs::create_dir_all(stamp.parent().unwrap()).unwrap();
    fs::write(&summary, "hostname = \"legacy\"\ntimezone = \"UTC\"\n").unwrap();
    fs::write(stamp, "configuration staged\n").unwrap();

    assert_eq!(run_args(&["--status", "--root", root_arg(&root)]), Ok(0));
    let (staged, text) = status_report(&root.0).unwrap();
    assert!(staged);
    assert!(text.contains("\n  hostname = \"legacy\"\n"));
    assert!(!text.contains("\n  locale ="));
    assert!(!text.contains("\n  keymap ="));
}

#[test]
fn status_usage_errors() {
    let root = TestRoot::new();
    let dir = root_arg(&root);
    for args in [
        &["--status"][..],
        &["--status", "--root", dir, "--apply"],
        &["--status", "--root", dir, "--dry-run"],
        &["--status", "--root", dir, "--interactive"],
        &["--status", "--root", dir, "--force"],
        &["--status", "--root", dir, "--allow-system-root"],
        &["--force"],
        &["--dry-run", "--force"],
        &["--status", "--root", "/nonexistent-oxidation-root"],
    ] {
        assert_eq!(run_args(args).unwrap_err().1, 2, "{args:?}");
    }
}

#[test]
fn apply_refuses_restage_without_force_and_force_dedupes_keys() {
    let root = TestRoot::new();
    let dir = root_arg(&root);
    let args = ["--apply", "--root", dir, "--ssh-key", KEY];
    run_args(&args).unwrap();
    let (message, code) = run_args(&args).unwrap_err();
    assert_eq!(code, 2);
    assert!(message.contains("--force"));
    run_args(&["--apply", "--force", "--root", dir, "--ssh-key", KEY]).unwrap();
    assert_eq!(root.read(AUTHORIZED_KEYS), format!("{KEY}\n"));
}

#[test]
fn interactive_confirm_accepts_yes_and_aborts_otherwise() {
    for (reply, expected) in [
        ("yes\n", true),
        ("Y\n", true),
        ("n\n", false),
        ("\n", false),
    ] {
        let mut config = Config::default();
        let input = answers(&format!("\n\n\n{reply}"));
        let mut out = Vec::new();
        let mode = "apply, root /x";
        let proceed = interactive(&mut config, input.as_bytes(), &mut out, mode).unwrap();
        assert_eq!(proceed, expected, "{reply:?}");
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("Proceed? [y/N]") && out.contains("mode: apply, root /x"));
        assert!(out.contains("Locale [en_US.UTF-8]"));
        assert!(out.contains("\n  locale: en_US.UTF-8\n"));
        assert!(out.contains("auto-updates: on"));
        assert!(out.contains("firewall services: ssh,cockpit"));
    }
}

#[test]
fn interactive_ssh_loop_adds_two_keys_and_cli_keys_skip_it() {
    let mut config = Config::default();
    let input = answers(&format!("bad key\n{KEY}\n{RSA_KEY} two\n\n\n\ny\n"));
    let mut out = Vec::new();
    assert!(interactive(&mut config, input.as_bytes(), &mut out, "dry-run").unwrap());
    assert_eq!(config.keys.len(), 2);
    assert!(String::from_utf8(out).unwrap().contains(KEY_HINT));

    let mut config = options(&["--ssh-key", KEY, "--locale", "C.UTF-8"])
        .unwrap()
        .config;
    // No key prompt: the next lines are firewall, updates and confirm.
    let input = answers("\n\ny\n");
    let mut out = Vec::new();
    assert!(interactive(&mut config, input.as_bytes(), &mut out, "dry-run").unwrap());
    assert_eq!(config.keys.len(), 1);
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains("Add SSH public key") && out.contains("from command line"));
    assert!(out.contains("Locale [C.UTF-8]"));
    assert!(out.contains("\n  locale: C.UTF-8\n"));
}

#[test]
fn interactive_firewall_prompt_rejects_invalid_then_accepts() {
    let mut config = Config::default();
    let input = answers("\nhttp;x\nssh,,web\nhttp, https ,http\n\ny\n");
    let mut out = Vec::new();
    assert!(interactive(&mut config, input.as_bytes(), &mut out, "dry-run").unwrap());
    assert_eq!(config.services, ["http", "https"]);
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out.matches(SERVICE_HINT).count(), 2);
}

#[test]
fn status_json_converts_summary_values_and_nulls_absent_keys() {
    assert_eq!(summary_value_json("\"ox1\""), "\"ox1\"");
    assert_eq!(summary_value_json("2"), "2");
    assert_eq!(summary_value_json("true"), "true");
    assert_eq!(
        summary_value_json("[\"ssh\", \"cockpit\"]"),
        "[\"ssh\",\"cockpit\"]"
    );
    assert_eq!(summary_value_json("[]"), "[]");
    assert_eq!(summary_value_json("garbage"), "null");
    let root = std::env::temp_dir().join(format!("ox-fb-json-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("etc/oxidation")).unwrap();
    std::fs::write(
        root.join("etc/oxidation/firstboot.toml"),
        "hostname = \"ox1\"\nssh_key_count = 1\nauto_updates = false\n",
    )
    .unwrap();
    let (staged, json) = status_json(&root).unwrap();
    assert!(!staged);
    assert!(json.contains("\"staged\":false"));
    assert!(json.contains("\"hostname\":\"ox1\""));
    assert!(json.contains("\"keymap\":null"));
    assert!(json.contains("\"auto_updates\":false"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ssh_key_blobs_must_match_their_declared_type() {
    for key in [
        KEY,
        RSA_KEY,
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBOiUFC4USehxOCSCMTyPRVhiq6z6OJa6s0ZIDBC1oGLgx/CfvzT4ncB4lGT3rzV4lEdwiMBDZ6/+TPfT3VsLTac=",
        "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBMDZyQ/LysOXYaL6VYmbgyBiCSREyoDf8+kyukiNCXCJxzwJQciF560OgoKkNvHPFU5F6CHw6npcsEhlIU9EDmHgItdc4O//ME2nN8FH6LOM3d1o/y0RKd7RUHjTWRdMxQ==",
        "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAFY6xtfqPmH0XYETYTD/iTeXOjRMtpQGJQTLV+vxXnKgbJKzLQ++nd5T9Lga1MpUfgJGGYiPWg4UYr169RXoC/1NwCEONnlU/edsWKmiw5SzDq2oN4+XlmadHLHB+ikC7/oE7xEH9Rr3jrs40VA9wDlGxNfvcNbOxLC2k7aOsTBH2jL+Q==",
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABHNzaDo=",
    ] {
        assert!(valid_key(key), "{key}");
        // Dropping one base64 quantum truncates the last field.
        let (kind, data) = key_identity(key).unwrap();
        let encoded = key.split(' ').nth(1).unwrap();
        let truncated = &encoded[..encoded.len() - 4];
        assert!(!valid_key(&format!("{kind} {truncated}")), "{key}");
        let other = if kind == "ssh-rsa" { "ssh-ed25519" } else { "ssh-rsa" };
        assert!(!valid_key(&format!("{other} {data}")), "{key}");
    }
    // Well formed but 1024-bit RSA, and a valid blob with a trailing field.
    let short_rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCqfoBgr61IUloljbpCGlgbdH20CkspRX0Bx1fTJPH94dCHnAi05FDceWdxjZsO8i+ZA6Pd0+ragdQTYmMu4lODtWp6VQsaWqMfMpgnVyLo6OmN8eiYNeEUe+jtkIp0i+YGn5pDAb9RGYSGY0RNKKrW+CSvgxelcWqCjFCjcnEefQ==";
    for key in [
        short_rsa,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAXg=",
    ] {
        assert!(!valid_key(key), "{key}");
    }
}

#[test]
fn password_is_never_locked_without_an_ssh_key() {
    let plan = Config::default().plan();
    assert!(!plan.contains("--lock") && !plan.contains("-p '!'"));
    assert!(
        plan.contains("\npasswd oxadmin  #") || plan.contains("\npasswd admin  #"),
        "{plan}"
    );
    let config = options(&["--ssh-key", KEY]).unwrap().config;
    assert!(config.plan().contains("passwd --lock"));
    let user = &config.username;
    assert!(config
        .plan()
        .contains(&format!("chown {user}: /home/{user} /home/{user}/.ssh ")));
}

#[test]
fn failed_restage_removes_the_old_stamp() {
    let root = TestRoot::new();
    staging::apply(&root.0, &Config::default()).unwrap();
    fs::remove_file(root.0.join(FIREWALL_PLAN)).unwrap();
    fs::create_dir(root.0.join(FIREWALL_PLAN)).unwrap();
    assert!(staging::apply(&root.0, &Config::default()).is_err());
    assert!(!stamp_exists(&root.0).unwrap());
}

#[cfg(unix)]
#[test]
fn ancestor_swapped_for_a_symlink_mid_write_cannot_redirect_it() {
    use std::os::unix::fs::symlink;

    for swapped in ["home", "home/admin", "home/admin/.ssh"] {
        let root = TestRoot::new();
        let outside = TestRoot::new();
        let decoy = outside.0.join("admin/.ssh");
        fs::create_dir_all(&decoy).unwrap();
        let target = match swapped {
            "home" => outside.0.clone(),
            "home/admin" => outside.0.join("admin"),
            _ => decoy.clone(),
        };
        let moved = root.0.join("moved");
        // The closure runs after validation and before the temporary file.
        staging::write_file(&root.0, AUTHORIZED_KEYS, 0o600, |_| {
            fs::rename(root.0.join(swapped), &moved).unwrap();
            symlink(&target, root.0.join(swapped)).unwrap();
            Ok(b"key\n".to_vec())
        })
        .unwrap();
        assert_eq!(fs::read_dir(&decoy).unwrap().count(), 0, "{swapped}");
        let rest = AUTHORIZED_KEYS.strip_prefix(swapped).unwrap();
        let landed = moved.join(rest.trim_start_matches('/'));
        assert_eq!(fs::read_to_string(landed).unwrap(), "key\n");
    }
}

#[cfg(unix)]
#[test]
fn symlinked_authorized_keys_is_not_read() {
    let root = TestRoot::new();
    let outside = TestRoot::new();
    fs::write(outside.0.join("secret"), "secret\n").unwrap();
    let path = root.0.join(AUTHORIZED_KEYS);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(outside.0.join("secret"), &path).unwrap();
    let result = staging::write_file(&root.0, AUTHORIZED_KEYS, 0o600, |_| {
        panic!("symlinked destination was read")
    });
    assert!(result.is_err());
}

#[test]
fn interactive_eof_is_not_an_empty_line() {
    // EOF at the first prompt: no silent defaults, plain recovery.
    let mut config = Config::default();
    let mut out = Vec::new();
    let error = interactive(&mut config, "".as_bytes(), &mut out, "dry-run").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    let message = error.to_string();
    assert!(
        message.contains("EOF") && message.contains("Hostname"),
        "{message}"
    );
    assert!(message.contains("nothing staged"), "{message}");
    assert!(message.contains("--interactive"), "{message}");

    // EOF at the SSH-key prompt must not silently finish the loop.
    let mut config = Config::default();
    let mut out = Vec::new();
    let error = interactive(&mut config, answers("").as_bytes(), &mut out, "dry-run").unwrap_err();
    assert!(error.to_string().contains("Add SSH public key"), "{error}");

    // EOF at Proceed is an error, unlike an empty line (decline,
    // covered above) -- and a final "y" with no newline still counts.
    let mut config = Config::default();
    let mut out = Vec::new();
    let error = interactive(
        &mut config,
        answers("\n\n\n").as_bytes(),
        &mut out,
        "dry-run",
    )
    .unwrap_err();
    assert!(error.to_string().contains("Proceed?"), "{error}");
    let mut config = Config::default();
    let mut out = Vec::new();
    assert!(interactive(
        &mut config,
        answers("\n\n\ny").as_bytes(),
        &mut out,
        "dry-run"
    )
    .unwrap());
}
