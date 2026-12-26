use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;

#[derive(Default)]
struct FakeRunner {
    calls: RefCell<Vec<Vec<String>>>,
    replies: RefCell<VecDeque<Result<RunOutput, String>>>,
}

impl FakeRunner {
    fn with_replies(replies: impl IntoIterator<Item = Result<RunOutput, String>>) -> Self {
        Self {
            replies: RefCell::new(replies.into_iter().collect()),
            ..Self::default()
        }
    }
}

impl Runner for FakeRunner {
    fn run(&self, args: &[String]) -> Result<RunOutput, String> {
        self.calls.borrow_mut().push(args.to_vec());
        self.replies
            .borrow_mut()
            .pop_front()
            .expect("unexpected runner call")
    }
}

fn reply(code: i32, stdout: &[u8], stderr: &[u8]) -> Result<RunOutput, String> {
    Ok(RunOutput {
        success: code == 0,
        code: Some(code),
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
    })
}

fn cli(runner: &FakeRunner, args: &[&str]) -> CliOutput {
    run_cli(&args.iter().map(OsString::from).collect::<Vec<_>>(), runner)
}

fn assert_usage_error(result: &CliOutput) -> &str {
    assert_eq!(result.exit_code, 2);
    assert!(result.stdout.is_empty());
    let stderr = std::str::from_utf8(&result.stderr).unwrap();
    assert!(stderr.ends_with(USAGE));
    stderr
}

#[test]
fn mutations_preview_without_calling_runner() {
    let runner = FakeRunner::default();
    for (command, value, expected) in [
        ("add-port", "8080/tcp", "--add-port=8080/tcp"),
        (
            "remove-port",
            "8000-8010/udp",
            "--remove-port=8000-8010/udp",
        ),
        ("add-service", "cockpit", "--add-service=cockpit"),
        ("remove-service", "ssh", "--remove-service=ssh"),
    ] {
        let result = cli(&runner, &[command, value]);
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            result.stdout,
            format!("dry-run: would run: firewall-cmd {expected}\n").as_bytes()
        );
        assert!(result.stderr.is_empty());
    }
    assert!(runner.calls.borrow().is_empty());
}

#[test]
fn permanent_preview_includes_manual_reload_reminder() {
    let runner = FakeRunner::default();
    let result = cli(
        &runner,
        &["add-service", "cockpit", "--zone", "public", "--permanent"],
    );
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        result.stdout,
        [
            b"dry-run: would run: firewall-cmd --permanent --zone=public --add-service=cockpit\n"
                .as_slice(),
            RELOAD_REMINDER,
        ]
        .concat()
    );
    assert!(runner.calls.borrow().is_empty());
}

#[test]
fn apply_add_port_passes_a_single_option() {
    let runner = FakeRunner::with_replies([reply(0, b"success\n", b"")]);
    let result = cli(&runner, &["add-port", "8080/tcp", "--apply"]);
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, b"success\n");
    assert_eq!(*runner.calls.borrow(), [["--add-port=8080/tcp"]]);
}

#[test]
fn permanent_apply_uses_stable_option_order_and_reminds_without_reload() {
    let runner = FakeRunner::with_replies([reply(0, b"success", b"")]);
    let result = cli(
        &runner,
        &[
            "add-port",
            "8080/tcp",
            "--zone=public",
            "--apply",
            "--permanent",
        ],
    );
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        result.stdout,
        [b"success\n".as_slice(), RELOAD_REMINDER].concat()
    );
    assert_eq!(
        *runner.calls.borrow(),
        [["--permanent", "--zone=public", "--add-port=8080/tcp"]]
    );
}

#[test]
fn list_constructs_argv_and_preserves_output_bytes() {
    for (args, expected) in [
        (vec!["list"], vec!["--list-all"]),
        (
            vec!["list", "--zone", "edge-lab_2", "--permanent"],
            vec!["--permanent", "--zone=edge-lab_2", "--list-all"],
        ),
    ] {
        let runner =
            FakeRunner::with_replies([reply(0, b"public\n  services: ssh\n\xff", b"warning\n")]);
        let result = cli(&runner, &args);
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, b"public\n  services: ssh\n\xff");
        assert_eq!(result.stderr, b"warning\n");
        assert_eq!(*runner.calls.borrow(), [expected]);
    }
}

#[test]
fn export_uses_list_all_and_prints_sorted_unique_entries() {
    let listing = b"edge\n  services: ssh http ssh\n  ports: 80/tcp 443/tcp 080/TCP 8000-8010/udp\n  source-ports: 53/udp\n";
    let runner = FakeRunner::with_replies([reply(0, listing, b"warning\n")]);
    let result = cli(&runner, &["export", "--zone", "edge", "--permanent"]);
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stderr, b"warning\n");
    assert_eq!(
        result.stdout,
        b"# zone: edge\n# scope: permanent\nservice http\nservice ssh\nport 443/tcp\nport 80/tcp\nport 8000-8010/udp\n"
    );
    let export = parse_export(std::str::from_utf8(&result.stdout).unwrap()).unwrap();
    assert_eq!(export.zone, "edge");
    assert!(export.permanent);
    assert_eq!(
        *runner.calls.borrow(),
        [["--permanent", "--zone=edge", "--list-all"]]
    );
}

#[test]
fn export_resolves_default_zone_and_handles_empty_listings() {
    let runner = FakeRunner::with_replies([
        reply(0, b"public\n", b""),
        reply(0, b"public (active)\n  services:\n  ports:\n", b""),
    ]);
    let result = cli(&runner, &["export"]);
    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, b"# zone: public\n# scope: runtime\n");
    let export = parse_export(std::str::from_utf8(&result.stdout).unwrap()).unwrap();
    assert!(!export.permanent);
    assert!(export.services.is_empty());
    assert!(export.ports.is_empty());
    assert_eq!(
        *runner.calls.borrow(),
        [
            vec!["--get-default-zone"],
            vec!["--zone=public", "--list-all"]
        ]
    );
}

#[test]
fn export_failures_leave_stdout_empty() {
    for (response, detail) in [
        (reply(13, b"query failed\n", b""), "query failed"),
        (
            reply(0, b"public\n  services:\n", b""),
            "missing ports field",
        ),
        (
            reply(0, b"public\n  services:\n  ports: 0/tcp\n", b""),
            "invalid port",
        ),
        (reply(0, b"\xff", b""), "invalid UTF-8"),
    ] {
        let runner = FakeRunner::with_replies([response]);
        let result = cli(&runner, &["export", "--zone=public"]);
        assert_eq!(result.exit_code, 1);
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8(result.stderr).unwrap().contains(detail));
        assert_eq!(*runner.calls.borrow(), [["--zone=public", "--list-all"]]);
    }
}

#[test]
fn status_queries_state_default_zone_and_active_zones_or_named_zone() {
    for (args, expected_last) in [
        (vec!["status"], vec!["--get-active-zones"]),
        (
            vec!["status", "--zone=public"],
            vec!["--zone=public", "--list-all"],
        ),
    ] {
        let runner = FakeRunner::with_replies([
            reply(0, b"running\n", b""),
            reply(0, b"public\n", b""),
            reply(0, b"public\n  interfaces: eth0\n", b""),
        ]);
        let result = cli(&runner, &args);
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            result.stdout,
            b"running\npublic\npublic\n  interfaces: eth0\n"
        );
        assert_eq!(
            *runner.calls.borrow(),
            [vec!["--state"], vec!["--get-default-zone"], expected_last]
        );
    }
}

#[test]
fn status_stops_when_firewalld_is_not_running() {
    let runner = FakeRunner::with_replies([reply(252, b"not running\n", b"")]);
    let result = cli(&runner, &["status"]);
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stdout, b"not running\n");
    assert!(result.stderr.is_empty());
    assert_eq!(*runner.calls.borrow(), [["--state"]]);
}

#[test]
fn status_preserves_output_when_a_later_probe_fails() {
    let runner = FakeRunner::with_replies([
        reply(0, b"running\n", b""),
        reply(36, b"", b"Error: DBUS_ERROR\n"),
    ]);
    let result = cli(&runner, &["status"]);
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stdout, b"running\n");
    assert_eq!(result.stderr, b"Error: DBUS_ERROR\n");
    assert_eq!(
        *runner.calls.borrow(),
        [["--state"], ["--get-default-zone"]]
    );
}

#[test]
fn failed_apply_returns_runtime_failure_and_firewall_cmd_stderr() {
    let runner = FakeRunner::with_replies([reply(2, b"", b"Error: access denied\n")]);
    let result = cli(
        &runner,
        &["remove-service", "ssh", "--permanent", "--apply"],
    );
    assert_eq!(result.exit_code, 1);
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, b"Error: access denied\n");
    assert_eq!(
        *runner.calls.borrow(),
        [["--permanent", "--remove-service=ssh"]]
    );
}

#[test]
fn missing_firewall_cmd_is_a_runtime_error() {
    let runner = FakeRunner::with_replies([Err("firewall-cmd not found in PATH".to_owned())]);
    let result = cli(&runner, &["list"]);
    assert_eq!(result.exit_code, 1);
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, b"error: firewall-cmd not found in PATH\n");
}

#[test]
fn silent_firewall_cmd_failure_reports_exit_status() {
    let runner = FakeRunner::with_replies([reply(13, b"", b"")]);
    let result = cli(&runner, &["list"]);
    assert_eq!(result.exit_code, 1);
    assert_eq!(result.stderr, b"firewall-cmd exited with code 13\n");
}

#[test]
fn check_reports_drift_and_risky_openings_in_both_configurations() {
    let runtime = b"edge (active)\n  services: telnet ssh\n  ports: 443/tcp\n";
    let permanent = b"edge\n  services: ssh\n  ports: 443/tcp 69/udp\n";
    let runner = FakeRunner::with_replies([reply(0, runtime, b""), reply(0, permanent, b"")]);
    let result = cli(&runner, &["check", "--zone", "edge"]);
    assert_eq!(result.exit_code, 1);
    assert_eq!(
        String::from_utf8(result.stdout).unwrap(),
        "Zone: edge\nServices:\n  only-runtime (1): telnet\n  only-permanent (0):\n  in-both (1): ssh\n\
         Ports:\n  only-runtime (0):\n  only-permanent (1): 69/udp\n  in-both (1): 443/tcp\n\
         Risky openings (runtime, 1):\n  service telnet\nRisky openings (permanent, 1):\n  port 69/udp\n"
    );
    assert!(result.stderr.is_empty());
    assert_eq!(
        *runner.calls.borrow(),
        [
            vec!["--zone=edge", "--list-all"],
            vec!["--permanent", "--zone=edge", "--list-all"],
        ]
    );
}

#[test]
fn check_resolves_default_once_and_risks_do_not_change_exit_code() {
    let listing = b"public\n  services: ftp\n  ports:\n  rich rules:\n";
    let runner = FakeRunner::with_replies([
        reply(0, b"public\n", b""),
        reply(0, listing, b""),
        reply(0, listing, b""),
    ]);
    let result = cli(&runner, &["check"]);
    assert_eq!(result.exit_code, 0);
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("service ftp"));
    assert_eq!(
        *runner.calls.borrow(),
        [
            vec!["--get-default-zone"],
            vec!["--zone=public", "--list-all"],
            vec!["--permanent", "--zone=public", "--list-all"],
        ]
    );
}

#[test]
fn check_failed_query_or_incomplete_listing_returns_error_without_report() {
    for (permanent, detail) in [
        (reply(13, b"", b""), "exited with code 13"),
        (reply(36, b"DBUS_ERROR\n", b""), "DBUS_ERROR"),
        (
            reply(0, b"public\n  services:\n", b""),
            "missing ports field",
        ),
    ] {
        let runner = FakeRunner::with_replies([
            reply(0, b"public\n  services:\n  ports:\n", b""),
            permanent,
        ]);
        let result = cli(&runner, &["check", "--zone=public"]);
        assert_eq!(result.exit_code, 2);
        assert!(result.stdout.is_empty());
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(stderr.starts_with("error: permanent zone public:"));
        assert!(stderr.contains(detail));
    }
}

#[test]
fn invalid_service_names_never_reach_runner() {
    let runner = FakeRunner::default();
    let too_long = "a".repeat(65);
    for name in [
        "ssh;reboot",
        "--permanent",
        "$(reboot)",
        "a b",
        "ssh=cockpit",
        "a.b",
        "a/b",
        "_ssh",
        "café",
        "",
        &too_long,
    ] {
        let result = cli(&runner, &["add-service", name, "--apply"]);
        let err = assert_usage_error(&result);
        assert!(err.starts_with(&format!(
            "error: invalid service \"{}\": expected",
            name.escape_default()
        )));
    }
    assert!(runner.calls.borrow().is_empty());
}

#[test]
fn invalid_zone_names_never_reach_runner() {
    let runner = FakeRunner::default();
    for zone in ["public --add-service=ssh", "-x", ""] {
        let result = cli(&runner, &["status", "--zone", zone]);
        let err = assert_usage_error(&result);
        assert!(err.starts_with(&format!(
            "error: invalid zone \"{}\": expected",
            zone.escape_default()
        )));
    }
    assert!(runner.calls.borrow().is_empty());
}

#[test]
fn invalid_port_specs_never_reach_runner() {
    let runner = FakeRunner::default();
    for spec in [
        "0/tcp",
        "65536/tcp",
        "9000-8000/tcp",
        "8080/icmp",
        "8080",
        "/tcp",
        "8080/",
        "8080/tcp/extra",
        "80a0/tcp",
        "+8080/tcp",
        "-8080/tcp",
        "8000-/tcp",
        "8000-+8010/tcp",
        "8000-65536/tcp",
        "８０/tcp",
    ] {
        let result = cli(&runner, &["add-port", spec, "--apply"]);
        let err = assert_usage_error(&result);
        assert!(err.starts_with(&format!(
            "error: invalid port specification \"{}\": expected",
            spec.escape_default()
        )));
    }
    assert!(runner.calls.borrow().is_empty());
}

#[test]
fn validation_escapes_control_characters_in_diagnostics() {
    let runner = FakeRunner::default();
    let result = cli(&runner, &["remove-service", "ssh\u{1b}\nx\ty"]);
    let err = assert_usage_error(&result);
    assert!(err.starts_with(r#"error: invalid service "ssh\u{1b}\nx\ty": expected"#));
}

#[test]
fn ports_normalize_leading_zeros_and_protocol_case() {
    let runner = FakeRunner::default();
    for (input, expected) in [
        ("00080/TcP", "80/tcp"),
        ("08000-08010/UDP", "8000-8010/udp"),
        ("1/SCTP", "1/sctp"),
        ("65535-65535/DCCP", "65535-65535/dccp"),
    ] {
        let result = cli(&runner, &["add-port", input]);
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            result.stdout,
            format!("dry-run: would run: firewall-cmd --add-port={expected}\n").as_bytes()
        );
    }
}

#[test]
fn accepts_names_at_length_boundaries() {
    let runner = FakeRunner::default();
    let zone = format!("a_{}", "b".repeat(62));
    let result = cli(&runner, &["add-service", "1", "--zone", &zone]);
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        result.stdout,
        format!("dry-run: would run: firewall-cmd --zone={zone} --add-service=1\n").as_bytes()
    );
}

#[test]
fn malformed_usage_never_calls_runner() {
    let runner = FakeRunner::default();
    for args in [
        &[][..],
        &["bogus"],
        &["list", "--apply"],
        &["export", "--apply"],
        &["export", "--zone"],
        &["export", "--permanent", "--permanent"],
        &["status", "--apply"],
        &["status", "--permanent"],
        &["check", "--apply"],
        &["check", "--permanent"],
        &["check", "--zone"],
        &["check", "--zone", "--list-all"],
        &["check", "--zone=public", "--zone=other"],
        &["check", "public"],
        &["list", "--unknown"],
        &["list", "--zone"],
        &["list", "public"],
        &["list", "--zone=public", "--zone=other"],
        &["list", "--permanent", "--permanent"],
        &["add-port"],
        &["remove-service"],
        &["add-service", "ssh", "cockpit"],
        &["add-service", "ssh", "--apply=true"],
        &["add-service", "ssh", "--apply", "--apply"],
        &["--help", "--apply"],
        &["--version", "list"],
    ] {
        assert_usage_error(&cli(&runner, args));
    }
    assert!(runner.calls.borrow().is_empty());
}

#[cfg(unix)]
#[test]
fn invalid_utf8_is_a_usage_error() {
    use std::os::unix::ffi::OsStringExt;

    let runner = FakeRunner::default();
    let args = [
        OsString::from("add-service"),
        OsString::from_vec(vec![0xff]),
    ];
    let result = run_cli(&args, &runner);
    assert!(assert_usage_error(&result).contains("expected valid UTF-8"));
}

#[test]
fn help_and_version_print_to_stdout() {
    let runner = FakeRunner::default();
    for flag in ["--help", "-h", "help"] {
        let result = cli(&runner, &[flag]);
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, USAGE.as_bytes());
        assert!(result.stderr.is_empty());
    }
    let result = cli(&runner, &["--version"]);
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        result.stdout,
        format!("oxidation-fw {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
    assert!(result.stderr.is_empty());
    assert!(runner.calls.borrow().is_empty());
}

#[test]
fn full_port_range_is_always_refused_even_with_override() {
    let runner = FakeRunner::default();
    for args in [
        &["add-port", "1-65535/tcp", "--apply"][..],
        &["add-port", "1-65535/udp", "--allow-wide-range", "--apply"],
        &[
            "add-port",
            "0001-65535/TCP",
            "--allow-wide-range",
            "--apply",
        ],
    ] {
        let err = assert_usage_error(&cli(&runner, args)).to_owned();
        assert!(err.contains("refusing to open every port"), "{err}");
    }
    assert!(runner.calls.borrow().is_empty());
}

#[test]
fn wide_ranges_need_explicit_override_and_boundary_is_exact() {
    let runner = FakeRunner::with_replies([reply(0, b"success\n", b"")]);
    // 1024 ports is allowed, 1025 is not.
    assert_eq!(cli(&runner, &["add-port", "1000-2023/tcp"]).exit_code, 0);
    let result = cli(&runner, &["add-port", "1000-2024/tcp", "--apply"]);
    assert!(assert_usage_error(&result).contains("opens 1025 ports"));
    assert!(runner.calls.borrow().is_empty());

    let result = cli(
        &runner,
        &["add-port", "1000-2024/tcp", "--allow-wide-range", "--apply"],
    );
    assert_eq!(result.exit_code, 0);
    assert_eq!(*runner.calls.borrow(), [["--add-port=1000-2024/tcp"]]);
}

#[test]
fn wide_range_override_is_add_port_only_and_not_repeatable() {
    let runner = FakeRunner::default();
    for args in [
        &["remove-port", "1000-5000/tcp", "--allow-wide-range"][..],
        &["add-service", "ssh", "--allow-wide-range"],
        &["list", "--allow-wide-range"],
        &[
            "add-port",
            "80/tcp",
            "--allow-wide-range",
            "--allow-wide-range",
        ],
        &["add-port", "80/tcp", "--allow-wide-range=yes"],
    ] {
        assert_usage_error(&cli(&runner, args));
    }
    // Removing a wide range is not a loosening, so it stays allowed.
    assert_eq!(cli(&runner, &["remove-port", "1000-5000/tcp"]).exit_code, 0);
    assert!(runner.calls.borrow().is_empty());
}

#[test]
fn firewall_cmd_override_is_ignored_for_root() {
    let substitute = OsString::from("/tmp/fake-firewall-cmd");
    // Unprivileged test runs keep the documented substitute route.
    assert_eq!(
        firewall_program(Some(substitute.clone()), false, |_| false),
        Ok(substitute.clone())
    );
    // Root never execs an env-selected binary, even one that exists.
    assert_eq!(
        firewall_program(Some(substitute), true, |candidate| {
            candidate == Path::new("/usr/bin/firewall-cmd")
        }),
        Ok(OsString::from("/usr/bin/firewall-cmd"))
    );
    // Unprivileged without the override: plain PATH lookup, unchanged.
    assert_eq!(
        firewall_program(None, false, |_| false),
        Ok(OsString::from("firewall-cmd"))
    );
}

#[test]
fn root_resolves_firewall_cmd_from_trusted_dirs_only() {
    // A hostile PATH entry is never consulted: the resolver takes
    // no PATH input at all, only the fixed trusted candidates.
    // First existing candidate wins, in TRUSTED_DIRS order.
    assert_eq!(
        firewall_program(None, true, |candidate| {
            candidate == Path::new("/usr/sbin/firewall-cmd")
                || candidate == Path::new("/sbin/firewall-cmd")
        }),
        Ok(OsString::from("/usr/sbin/firewall-cmd"))
    );
    assert_eq!(
        firewall_program(None, true, |candidate| {
            candidate == Path::new("/bin/firewall-cmd")
        }),
        Ok(OsString::from("/bin/firewall-cmd"))
    );
    // No trusted candidate: fail closed with a clear error rather
    // than falling back to the inherited PATH.
    let err = firewall_program(None, true, |_| false).unwrap_err();
    assert!(
        err.contains("not found in trusted system directories"),
        "{err}"
    );
    assert!(err.contains("/usr/bin"), "{err}");
    assert!(
        err.contains("refusing to resolve it from PATH as root"),
        "{err}"
    );
}

#[test]
fn status_euid_parsing_fails_closed() {
    assert!(status_euid_is_root("Name:\tfoo\nUid:\t0\t0\t0\t0\n"));
    // Real uid 1000, effective uid 0 (setuid/sudo shape): root.
    assert!(status_euid_is_root("Uid:\t1000\t0\t0\t0\n"));
    assert!(!status_euid_is_root("Uid:\t1000\t1000\t1000\t1000\n"));
    // Missing or garbled Uid line: treat as root, ignore override.
    assert!(status_euid_is_root("Name:\tfoo\n"));
    assert!(status_euid_is_root("Uid:\t\n"));
    assert!(status_euid_is_root(""));
}
