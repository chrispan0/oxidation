use std::path::Path;
use std::process::Command;

#[test]
fn check_reports_missing_firewall_cmd_with_exit_code_two() {
    // OX_FW_FIREWALL_CMD is honoured only unprivileged (root guard);
    // a root test runner would take firewall-cmd from the trusted
    // system directories instead.
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let euid_is_root = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1))
        .is_none_or(|euid| euid == "0");
    if euid_is_root {
        return;
    }
    let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/missing-firewall-cmd");
    assert!(!missing.exists());
    let output = Command::new(env!("CARGO_BIN_EXE_oxidation-fw"))
        .args(["check", "--zone", "public"])
        .env("OX_FW_FIREWALL_CMD", missing)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("error: runtime zone public: firewall-cmd not found at "));
    assert!(stderr.contains("OX_FW_FIREWALL_CMD"));
}
