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
        previous_ids: Vec::new(),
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

/// Opt-out revokes consent before the deletion request, a failed deletion
/// is kept as a deletion-only retry record, and `delete --apply` can
/// complete it later without re-enabling telemetry. `--dry-run` on
/// opt-out is rejected outright and changes nothing.
#[test]
fn opt_out_keeps_failed_deletion_for_retry() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let dir =
        std::env::temp_dir().join(format!("oxidation-telemetry-retry-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    let (cfg_p, st_p) = (dir.join("config"), dir.join("state"));
    let (cfg_s, st_s) = (cfg_p.to_str().unwrap(), st_p.to_str().unwrap());
    let pending_p = oxidation_telemetry::pending_delete_path(&st_p);

    // Reserve a port, then release it so the deletion will be refused.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut cfg = Config::default();
    cfg.opt_in(&format!("http://127.0.0.1:{port}")).unwrap();
    cfg.save(&cfg_p).unwrap();
    State {
        install_id: "0123456789abcdef0123456789abcdef".into(),
        created_day: 1,
        previous_ids: Vec::new(),
    }
    .save(&st_p)
    .unwrap();

    // --dry-run must not be silently ignored by opt-out.
    let out = run(&[
        "opt-out",
        "--dry-run",
        "--send-delete",
        "--config",
        cfg_s,
        "--state",
        st_s,
    ]);
    assert!(!out.status.success());
    assert!(
        Config::load(&cfg_p).unwrap().enabled,
        "dry-run changed config"
    );
    assert!(st_p.exists(), "dry-run cleared state");

    // Real opt-out: deletion refused, but consent revoked, id cleared,
    // and a retry record kept.
    let out = run(&[
        "opt-out",
        "--send-delete",
        "--config",
        cfg_s,
        "--state",
        st_s,
    ]);
    assert!(!out.status.success(), "delete failure is reported");
    assert!(!Config::load(&cfg_p).unwrap().enabled);
    assert!(!st_p.exists());
    let pending = oxidation_telemetry::PendingDelete::load(&st_p)
        .unwrap()
        .expect("failed deletion kept for retry");
    assert_eq!(pending.install_id, "0123456789abcdef0123456789abcdef");

    // Receiver comes back: delete --apply completes the retry without
    // re-enabling telemetry, then clears the record.
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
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
                // Body may arrive with headers; read once more if short.
                let text = String::from_utf8_lossy(&req).into_owned();
                if text.contains("0123456789abcdef0123456789abcdef") {
                    break;
                }
            }
        }
        socket
            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        String::from_utf8(req).unwrap()
    });
    let out = run(&["delete", "--apply", "--config", cfg_s, "--state", st_s]);
    assert!(out.status.success(), "{:?}", out.stderr);
    let request = server.join().unwrap();
    assert!(request.starts_with("POST /v1/delete HTTP/1.1"), "{request}");
    assert!(request.contains("\"action\":\"delete\""), "{request}");
    assert!(!pending_p.exists(), "retry record cleared after success");
    assert!(!Config::load(&cfg_p).unwrap().enabled, "still opted out");
    assert!(!st_p.exists(), "no new install id created by retry");
    fs::remove_dir_all(&dir).unwrap();
}

/// Timer contract: send --apply --if-enabled on a disabled install is a
/// successful no-op that creates no state (opt-out sends nothing), while
/// plain send --apply still errors so manual misuse is visible.
#[test]
fn if_enabled_send_is_quiet_noop_when_disabled() {
    let dir = std::env::temp_dir().join(format!(
        "oxidation-telemetry-ifenabled-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    let (cfg_p, st_p) = (dir.join("config"), dir.join("state"));
    let (cfg_s, st_s) = (cfg_p.to_str().unwrap(), st_p.to_str().unwrap());
    // No config file at all = disabled (fresh install / answered no).
    let out = run(&[
        "send",
        "--apply",
        "--if-enabled",
        "--config",
        cfg_s,
        "--state",
        st_s,
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(!st_p.exists(), "no state created while disabled");
    let out = run(&["send", "--apply", "--config", cfg_s, "--state", st_s]);
    assert!(!out.status.success());
    assert!(!st_p.exists());
    fs::remove_dir_all(&dir).unwrap();
}
