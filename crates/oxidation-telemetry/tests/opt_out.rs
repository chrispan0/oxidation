use std::fs;
use std::process::Command;

use oxidation_telemetry::{Config, State};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_oxidation-telemetry"))
        .args(args)
        .output()
        .unwrap()
}

/// Failed deletion (loopback port with no listener) and a broken config must
/// not stop opt-out: consent is revoked and the id cleared regardless.
#[test]
fn opt_out_completes_when_delete_fails_or_config_is_broken() {
    let dir =
        std::env::temp_dir().join(format!("oxidation-telemetry-optout-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    let (cfg_p, st_p) = (dir.join("config"), dir.join("state"));
    let (cfg_s, st_s) = (cfg_p.to_str().unwrap(), st_p.to_str().unwrap());

    let mut cfg = Config::default();
    cfg.opt_in("http://127.0.0.1:1").unwrap();
    cfg.save(&cfg_p).unwrap();
    State {
        install_id: "0123456789abcdef0123456789abcdef".into(),
        created_day: 1,
    }
    .save(&st_p)
    .unwrap();
    let out = run(&[
        "opt-out",
        "--send-delete",
        "--config",
        cfg_s,
        "--state",
        st_s,
    ]);
    assert!(!out.status.success(), "delete failure is still reported");
    assert!(!Config::load(&cfg_p).unwrap().enabled);
    assert!(!st_p.exists());

    // A broken config that carries a policy lock keeps the lock after opt-out.
    fs::write(&cfg_p, "policy=disabled\nsurprise=1\n").unwrap();
    let out = run(&["opt-out", "--config", cfg_s, "--state", st_s]);
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(Config::load(&cfg_p).unwrap().policy_locked_off);

    // policy=disabled (valid) stays locked and opt-out still succeeds.
    let out = run(&["opt-out", "--config", cfg_s, "--state", st_s]);
    assert!(out.status.success());
    assert!(Config::load(&cfg_p).unwrap().policy_locked_off);

    fs::write(&cfg_p, "enabled=true\nsurprise=1\n").unwrap();
    let out = run(&["opt-out", "--config", cfg_s, "--state", st_s]);
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(!Config::load(&cfg_p).unwrap().enabled);
    fs::remove_dir_all(&dir).unwrap();
}
