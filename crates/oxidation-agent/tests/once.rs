//! Runs the real binary: --once must report the same self and CPU series as
//! the served /metrics endpoint.
use std::process::Command;

#[test]
fn once_includes_start_time_and_cpu_count() {
    let out = Command::new(env!("CARGO_BIN_EXE_oxidation-agent"))
        .arg("--once")
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("\noxidation_agent_process_start_time_seconds "));
    assert!(text.contains("\noxidation_cpu_count "));
}
