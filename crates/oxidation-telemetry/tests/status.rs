use std::fs;
use std::process::Command;

use oxidation_telemetry::{Config, State};

#[test]
fn json_status_reports_configuration_without_secrets() {
    let dir =
        std::env::temp_dir().join(format!("oxidation-telemetry-status-{}", std::process::id()));
    let config_path = dir.join("config");
    let state_path = dir.join("state");
    let status = || {
        let output = Command::new(env!("CARGO_BIN_EXE_oxidation-telemetry"))
            .args(["status", "--json", "--config"])
            .arg(&config_path)
            .arg("--state")
            .arg(&state_path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(output.stderr.is_empty());
        String::from_utf8(output.stdout).unwrap()
    };

    fs::create_dir(&dir).unwrap();
    let disabled = status();
    assert!(!config_path.exists());
    assert!(!state_path.exists());

    let endpoint = "https://telemetry.example.org/private";
    let install_id = "0123456789abcdef0123456789abcdef";
    let mut config = Config::default();
    config.opt_in(endpoint).unwrap();
    config.save(&config_path).unwrap();
    let enabled_without_state = status();
    assert!(!state_path.exists());

    State {
        install_id: install_id.into(),
        created_day: 1,
        previous_ids: Vec::new(),
    }
    .save(&state_path)
    .unwrap();
    let enabled = status();
    fs::remove_file(&state_path).unwrap();
    fs::remove_file(&config_path).unwrap();
    fs::remove_dir(&dir).unwrap();

    assert!(disabled.starts_with(r#"{"enabled":false,"endpoint_configured":false,"#));
    assert!(enabled.starts_with(r#"{"enabled":true,"endpoint_configured":true,"#));
    assert_eq!(enabled, enabled_without_state);
    assert!(!enabled.contains(endpoint));
    assert!(!enabled.contains(install_id));
}
