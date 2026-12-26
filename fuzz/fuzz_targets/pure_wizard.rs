#![no_main]
//! oxidation-pure console wizard: the byte-level line editor
//! (raw console bytes: escapes, controls, invalid UTF-8,
//! over-cap pastes) and the wizard state machine driven by
//! scripted answers (menu choices, username/hostname, SSH key
//! paste, password set, YES confirmation). The wizard is the
//! local-TTY path to the first credential on a keyless image,
//! so hostile or garbled console input must never panic,
//! never render escapes into prompts or the summary, never
//! accept a destructive or unintended option, and anything it
//! accepts must be a valid single-admin identity within the
//! key/password caps. Password answers come from the same
//! transcript pool; no password is printed or asserted on.
use libfuzzer_sys::fuzz_target;
use oxidation_pure::firstboot::{
    valid_admin_user, validate_authorized_keys, validate_console_shadow,
};
use oxidation_pure::seed::valid_hostname;
use oxidation_pure::wizard::{
    run_wizard, ConsoleEvent, LineEditor, WizardError, WizardIo, MAX_WIZARD_LINE_BYTES,
};
use std::collections::VecDeque;
use std::time::Duration;

struct MockIo {
    answers: VecDeque<String>,
    said: String,
}

impl WizardIo for MockIo {
    fn say(&mut self, text: &str) {
        self.said.push_str(text);
    }
    fn prompt(&mut self, text: &str) -> Result<String, WizardError> {
        self.said.push_str(text);
        self.answers.pop_front().ok_or(WizardError::Eof)
    }
    fn prompt_secret(&mut self, text: &str) -> Result<String, WizardError> {
        self.said.push_str(text);
        self.answers.pop_front().ok_or(WizardError::Eof)
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. Raw console bytes through the line editor, echo on
    // and off. Echo must never carry ESC or C0 controls other
    // than newline and the erase sequence; submitted lines
    // are valid UTF-8 within the cap and carry no controls
    // except tab; refusals are fixed reasons.
    for echo in [true, false] {
        let mut editor = LineEditor::default();
        for &byte in data {
            let (event, echoed) = editor.feed(byte, echo);
            if !echo {
                assert!(echoed.is_empty(), "secret echo leaked");
            }
            for &b in &echoed {
                assert!(
                    b == b'\n' || b == b'\t' || b == 0x08 || (0x20..0x7f).contains(&b) || b >= 0x80,
                    "echo carried control byte {b:#04x}"
                );
                assert_ne!(b, 0x1b, "echo carried ESC");
            }
            match event {
                Some(ConsoleEvent::Line(line)) => {
                    assert!(line.len() <= MAX_WIZARD_LINE_BYTES);
                    assert!(
                        !line.chars().any(|c| c.is_control() && c != '\t'),
                        "submitted line carried a control character"
                    );
                }
                Some(ConsoleEvent::InvalidLine(reason)) => {
                    assert!(!reason.is_empty());
                    assert!(!reason.chars().any(char::is_control));
                }
                Some(ConsoleEvent::Abort) => {}
                Some(ConsoleEvent::Eof) => panic!("editor must never produce Eof"),
                None => {}
            }
        }
    }

    // 2. Wizard state machine over a scripted transcript:
    // one answer per line, bounded count and length. Every
    // fourth input instead supplies the first two lines as
    // the default admin/hostname, so default validation (the
    // prompt-rendering path) is fuzzed too.
    let text = String::from_utf8_lossy(data);
    let mut lines: Vec<String> = text
        .lines()
        .take(64)
        .map(|line| line.chars().take(4096).collect())
        .collect();
    let (default_admin, default_hostname) = if data.first().is_some_and(|b| b % 4 == 0) {
        let admin = if lines.is_empty() {
            String::new()
        } else {
            lines.remove(0)
        };
        let host = if lines.is_empty() {
            String::new()
        } else {
            lines.remove(0)
        };
        (admin, host)
    } else {
        ("oxidation".to_string(), "oxidation".to_string())
    };
    let mut io = MockIo {
        answers: lines.into(),
        said: String::new(),
    };
    let result = run_wizard(
        &mut io,
        &default_admin,
        &default_hostname,
        Duration::from_secs(600),
    );
    // Nothing the wizard renders may carry terminal escapes
    // or controls beyond newline, whatever was typed or
    // supplied as a default.
    assert!(
        !io.said.chars().any(|c| c.is_control() && c != '\n'),
        "wizard output carried a control character"
    );
    if let Ok(seed) = result {
        let admin = seed
            .admin_user
            .clone()
            .expect("wizard always names an admin");
        let hostname = seed
            .hostname
            .clone()
            .expect("wizard always names a hostname");
        assert!(valid_admin_user(&admin), "accepted admin {admin:?}");
        assert!(valid_hostname(&hostname), "accepted hostname {hostname:?}");
        assert!(seed.has_credential(), "wizard produced no credential");
        assert!(seed.authorized_keys.len() <= 4, "key cap exceeded");
        for key in &seed.authorized_keys {
            assert!(!key.chars().any(char::is_control));
            assert_eq!(
                validate_authorized_keys(key).expect("accepted key revalidates"),
                vec![key.clone()],
                "accepted key is not in canonical form"
            );
        }
        if let Some(hash) = &seed.console_password_hash {
            // The staged shadow line must pass the strict
            // validator the getty mirrors, for this admin.
            assert!(
                validate_console_shadow(&format!("{admin}:{hash}\nroot:!\n"), &admin)
                    .expect("accepted hash revalidates"),
                "accepted hash is not a usable admin credential"
            );
            assert!(seed.authorized_keys.is_empty());
        } else {
            assert!(!seed.authorized_keys.is_empty());
        }
        assert!(seed.static_ipv4.is_none() && seed.wifi.is_none());
    }
});
