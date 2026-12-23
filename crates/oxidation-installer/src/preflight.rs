//! Deterministic dry-run preflight: push the exact validated config through
//! every pure stage a real install would consume (validation, answer-file
//! export round trip, plan, Kickstart) and list blockers. Touches no disk,
//! reads no clock, executes nothing, so output depends only on the input.

use crate::{
    answers_from, parse_answer_file, plan, render_kickstart, to_answer_file, validate, Answers,
};

pub(crate) struct Stage {
    pub name: &'static str,
    /// `None` = skipped because an earlier stage blocked.
    pub blockers: Option<Vec<String>>,
}

/// Export -> parse -> import must reproduce the config exactly, so what a
/// surface saved is what the installer will later read.
pub(crate) fn roundtrip(a: &Answers) -> Vec<String> {
    match parse_answer_file(&to_answer_file(a)).map(|map| answers_from(&map)) {
        Ok(Ok(back)) if back == *a => Vec::new(),
        Ok(Ok(_)) => vec!["answer-file export does not reproduce the configuration".into()],
        Ok(Err(errors)) => errors,
        Err(error) => vec![error],
    }
}

pub(crate) fn run(a: &Answers) -> Vec<Stage> {
    let mut stages = Vec::new();
    let invalid = validate(a);
    let ok = invalid.is_empty();
    stages.push(Stage {
        name: "validate",
        blockers: Some(invalid),
    });
    let gated = |blockers: Vec<String>| ok.then_some(blockers);
    stages.push(Stage {
        name: "answer-file round trip",
        blockers: gated(if ok { roundtrip(a) } else { Vec::new() }),
    });
    stages.push(Stage {
        name: "plan renders without secrets",
        blockers: gated(match &a.password_hash {
            Some(hash) if ok && plan(a).contains(hash.as_str()) => {
                vec!["plan would print the password hash".into()]
            }
            _ => Vec::new(),
        }),
    });
    stages.push(Stage {
        name: "kickstart renders",
        blockers: gated(
            match ok.then(|| render_kickstart(a, crate::KickstartMode::Locked)) {
                Some(Err(error)) => error.lines().map(str::to_owned).collect(),
                _ => Vec::new(),
            },
        ),
    });
    let mut pins = Vec::new();
    if ok {
        for (missing, what) in [
            (a.disk_serial.is_none(), "disk.serial is not pinned"),
            (a.disk_size_bytes.is_none(), "disk.size_bytes is not pinned"),
            (a.wipe_phrase.is_none(), "safety.wipe_phrase is missing"),
        ] {
            if missing {
                pins.push(format!("a destructive install would refuse: {what}"));
            }
        }
        pins.extend(
            crate::safety::static_backup_blockers(a)
                .into_iter()
                .map(|blocker| format!("a destructive install would refuse: {blocker}")),
        );
    }
    stages.push(Stage {
        name: "destructive-install pins (static; --safety-check probes the disk)",
        blockers: gated(pins),
    });
    stages
}

pub(crate) fn render(stages: &[Stage]) -> (String, u8) {
    let mut out = String::from("preflight (dry run: no disk probed, nothing executed)\n");
    out += &format!("warning: {}\n", crate::LOCKED_NOTICE);
    let mut total = 0;
    for stage in stages {
        match &stage.blockers {
            None => out += &format!("[skipped] {}\n", stage.name),
            Some(b) if b.is_empty() => out += &format!("[ok] {}\n", stage.name),
            Some(b) => {
                total += b.len();
                out += &format!("[BLOCKED] {}\n", stage.name);
                for line in b {
                    out += &format!("  - {line}\n");
                }
            }
        }
    }
    if total == 0 {
        out += "result: no blockers; a real install is still unimplemented";
        (out, 0)
    } else {
        out += &format!("result: BLOCKED ({total} blockers)");
        (out, 2)
    }
}

/// `--answer-file FILE --preflight`
pub(crate) fn from_file(path: &str) -> (String, u8) {
    let answers = match std::fs::read_to_string(path)
        .map_err(|error| vec![format!("cannot read {path}: {error}")])
        .and_then(|text| parse_answer_file(&text).map_err(|error| vec![error]))
        .and_then(|map| answers_from(&map))
    {
        Ok(answers) => answers,
        Err(errors) => {
            return (
                format!(
                    "error: {path} is not a valid answer file:\n  - {}",
                    errors.join("\n  - ")
                ),
                2,
            )
        }
    };
    render(&run(&answers))
}
