use crate::{
    answers_from, parse_answer_file, plan, to_answer_file, validate, validate_disk, validate_image,
    validate_network, validate_ssh, validate_system, validate_username, Answers, EXAMPLE,
};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Disk,
    Network,
    User,
    Ssh,
    Update,
    Review,
}

impl Step {
    pub(crate) const ALL: [Self; 6] = [
        Self::Disk,
        Self::Network,
        Self::User,
        Self::Ssh,
        Self::Update,
        Self::Review,
    ];

    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Disk => "Disk",
            Self::Network => "Network",
            Self::User => "User",
            Self::Ssh => "SSH",
            Self::Update => "Update",
            Self::Review => "Review",
        }
    }

    pub(crate) fn next(self) -> Option<Self> {
        Self::ALL.get(self as usize + 1).copied()
    }

    pub(crate) fn prev(self) -> Option<Self> {
        (self as usize).checked_sub(1).map(|index| Self::ALL[index])
    }

    fn validate(self, a: &Answers) -> Vec<String> {
        let mut errors = Vec::new();
        match self {
            Self::Disk => {
                validate_disk(a, &mut errors);
                if a.disk.strip_prefix("/dev/").is_some_and(|name| {
                    matches!(name, "" | ".")
                        || name
                            .chars()
                            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
                }) {
                    errors.push("disk: enter a whole-disk device such as /dev/vda".into());
                }
                if !a.wipe {
                    errors.push("wipe: set wipe=yes to acknowledge the disk wipe".into());
                }
            }
            Self::Network => validate_network(a, &mut errors),
            Self::User => {
                validate_system(a, &mut errors);
                validate_username(a, &mut errors);
            }
            Self::Ssh => validate_ssh(a, &mut errors),
            Self::Update => {
                validate_image(a, &mut errors);
                if errors.is_empty() && !image_has_pin(&a.image) {
                    errors.push(
                        "image: include a non-empty tag or @sha256: digest after the image name"
                            .into(),
                    );
                }
            }
            Self::Review => return validate(a),
        }
        errors
    }
}

fn image_has_pin(image: &str) -> bool {
    if let Some((name, digest)) = image.split_once('@') {
        return !name.is_empty()
            && digest.strip_prefix("sha256:").is_some_and(|hex| {
                !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
    }
    image.rsplit('/').next().is_some_and(|name| {
        name.split_once(':')
            .is_some_and(|(name, tag)| !name.is_empty() && !tag.is_empty() && !tag.contains(':'))
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Editing,
    Aborted,
    Confirmed,
}

pub(crate) enum Command {
    Next,
    Back,
    Quit,
    Confirm,
    Set(String, String),
}

impl Command {
    fn parse(line: &str) -> Option<Self> {
        match line.trim() {
            "n" | "next" => Some(Self::Next),
            "b" | "back" => Some(Self::Back),
            "q" | "quit" => Some(Self::Quit),
            "confirm" => Some(Self::Confirm),
            input => input
                .split_once('=')
                .map(|(field, value)| Self::Set(field.trim().into(), value.trim().into())),
        }
    }
}

pub(crate) struct Wizard {
    pub(crate) answers: Answers,
    pub(crate) step: Step,
    pub(crate) errors: Vec<String>,
    pub(crate) status: Status,
}

impl Wizard {
    fn new(answers: Answers, step: Step) -> Self {
        Self {
            answers,
            step,
            errors: Vec::new(),
            status: Status::Editing,
        }
    }

    pub(crate) fn apply(&mut self, cmd: Command) {
        if self.status != Status::Editing {
            return;
        }
        self.errors.clear();
        match cmd {
            Command::Next => {
                let Some(next) = self.step.next() else {
                    self.errors
                        .push("Use confirm to finish the dry run.".into());
                    return;
                };
                self.errors = self.step.validate(&self.answers);
                if self.errors.is_empty() {
                    self.step = next;
                }
            }
            Command::Back => self.step = self.step.prev().unwrap_or(self.step),
            Command::Quit => self.status = Status::Aborted,
            Command::Confirm if self.step == Step::Review => {
                self.errors = self.step.validate(&self.answers);
                if self.errors.is_empty() {
                    self.status = Status::Confirmed;
                }
            }
            Command::Confirm => self
                .errors
                .push("Confirm is only available on Review.".into()),
            Command::Set(field, value) => {
                if let Err(error) = self.set(&field, value) {
                    self.errors.push(error);
                }
            }
        }
    }

    fn set(&mut self, field: &str, value: String) -> Result<(), String> {
        let boolean = || match value.as_str() {
            "yes" | "true" => Ok(true),
            "no" | "false" => Ok(false),
            _ => Err(format!("{field}: expected yes/no or true/false")),
        };
        let size = || {
            value
                .parse()
                .map_err(|_| format!("{field}: expected an integer in MiB"))
        };
        let a = &mut self.answers;
        match (self.step, field) {
            (Step::Disk, "disk") => a.disk = value,
            (Step::Disk, "wipe") => a.wipe = boolean()?,
            (Step::Disk, "efi_size_mib") => a.efi_size_mib = size()?,
            (Step::Disk, "boot_size_mib") => a.boot_size_mib = size()?,
            (Step::Network, "dhcp") => a.dhcp = boolean()?,
            (Step::Network, "address") => a.address = optional(value),
            (Step::Network, "gateway") => a.gateway = optional(value),
            (Step::Network, "dns") => {
                a.dns = value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            (Step::User, "hostname") => a.hostname = value,
            (Step::User, "timezone") => a.timezone = value,
            (Step::User, "locale") => a.locale = value,
            (Step::User, "username") => a.username = value,
            (Step::Ssh, "ssh_key") if value.is_empty() => a.ssh_authorized_keys.clear(),
            (Step::Ssh, "ssh_key") => a.ssh_authorized_keys.push(value),
            (Step::Ssh, "password_hash") => a.password_hash = optional(value),
            (Step::Update, "image") => a.image = value,
            _ => return Err(format!("Unknown field on {}: {field}", self.step.title())),
        }
        Ok(())
    }
}

fn optional(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

pub(crate) fn render_frame(wizard: &Wizard) -> String {
    const WIDTH: usize = 68;
    let border = format!("+{}+\n", "-".repeat(WIDTH + 2));
    let mut frame = border.clone();
    let mut row = |line: &str| {
        let line: String = line
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let mut chars = line.chars();
        loop {
            let segment: String = chars.by_ref().take(WIDTH).collect();
            let _ = writeln!(frame, "| {segment:<WIDTH$} |");
            if chars.as_str().is_empty() {
                break;
            }
        }
    };
    row("Oxidation OS installer                                  [DRY RUN]");
    let progress: Vec<_> = Step::ALL
        .iter()
        .map(|step| {
            if *step == wizard.step {
                format!("[{}]", step.title())
            } else {
                step.title().into()
            }
        })
        .collect();
    row(&progress.join("  "));
    row("");
    let a = &wizard.answers;
    match wizard.step {
        Step::Disk => {
            row(&format!("disk={}", a.disk));
            row(&format!("wipe={}", a.wipe));
            row(&format!("efi_size_mib={}", a.efi_size_mib));
            row(&format!("boot_size_mib={}", a.boot_size_mib));
            row("WARNING: A real install with wipe=yes would erase the target disk.");
        }
        Step::Network => {
            row(&format!("dhcp={}", a.dhcp));
            row(&format!("address={}", a.address.as_deref().unwrap_or("")));
            row(&format!("gateway={}", a.gateway.as_deref().unwrap_or("")));
            row(&format!("dns={}", a.dns.join(", ")));
        }
        Step::User => {
            row(&format!("hostname={}", a.hostname));
            row(&format!("timezone={}", a.timezone));
            row(&format!("locale={}", a.locale));
            row(&format!("username={}", a.username));
        }
        Step::Ssh => {
            row(&format!(
                "ssh_key: {} configured (enter ssh_key= to clear)",
                a.ssh_authorized_keys.len()
            ));
            for key in &a.ssh_authorized_keys {
                row(&format!("  {key}"));
            }
            let hash = if a.password_hash.is_some() {
                "set (redacted)"
            } else {
                "none"
            };
            row(&format!("password_hash: {hash}"));
        }
        Step::Update => row(&format!("image={}", a.image)),
        Step::Review => {
            row("WARNING: A real install with wipe=yes would erase the target disk.");
            for line in plan(a).lines() {
                row(line);
            }
        }
    }
    if !wizard.errors.is_empty() {
        row("");
        row("Errors");
        for error in &wizard.errors {
            row(&format!("- {error}"));
        }
    }
    row("");
    row("field=value  n/next  b/back  q/quit  confirm (Review)");
    frame.push_str(&border);
    frame
}

pub(crate) fn preview(args: &[String]) -> (String, u8) {
    let step = match args {
        [] => Some(Step::Disk),
        [name] => Step::ALL
            .into_iter()
            .find(|step| step.title().eq_ignore_ascii_case(name)),
        _ => None,
    };
    let Some(step) = step else {
        return (
            "usage: oxidation-installer --tui-frame [disk|network|user|ssh|update|review]".into(),
            2,
        );
    };
    match parse_answer_file(EXAMPLE)
        .and_then(|map| answers_from(&map).map_err(|errors| errors.join("\n")))
    {
        Ok(answers) => (render_frame(&Wizard::new(answers, step)), 0),
        Err(error) => (format!("error: built-in example is invalid: {error}"), 1),
    }
}

pub(crate) fn run_tui(answer_path: Option<&Path>) -> (String, u8) {
    run_session(
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
        answer_path,
    )
}

fn save_answers(path: &Path, answers: &Answers) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    for sequence in 0u64.. {
        let temp = path.with_file_name(format!(
            ".oxidation-answers-{}-{sequence}.tmp",
            std::process::id()
        ));
        if temp == path {
            continue;
        }
        let mut file = match options.open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let result = file.write_all(to_answer_file(answers).as_bytes());
        #[cfg(unix)]
        let result = result.and_then(|()| file.set_permissions(fs::Permissions::from_mode(0o600)));
        let result = result.and_then(|()| file.sync_all());
        drop(file);
        // A hard link installs the complete file atomically and fails if the
        // destination appeared since the check above.
        let result = result.and_then(|()| fs::hard_link(&temp, path));
        let cleanup = fs::remove_file(&temp);
        return result.and(cleanup);
    }
    unreachable!()
}

fn run_session(
    input: &mut impl BufRead,
    output: &mut impl Write,
    answer_path: Option<&Path>,
) -> (String, u8) {
    let mut wizard = Wizard::new(Answers::default(), Step::Disk);
    let mut line = String::new();
    while wizard.status == Status::Editing {
        if let Err(error) =
            write!(output, "{}> ", render_frame(&wizard)).and_then(|()| output.flush())
        {
            return (format!("error: cannot write installer frame: {error}"), 1);
        }
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) => wizard.apply(Command::Quit),
            Ok(_) => match Command::parse(&line) {
                Some(command) => wizard.apply(command),
                None => {
                    wizard.errors = vec!["Enter field=value or a command from the footer.".into()]
                }
            },
            Err(error) => return (format!("error: cannot read installer input: {error}"), 1),
        }
    }
    if wizard.status == Status::Confirmed {
        let mut message = String::new();
        if let Some(path) = answer_path {
            if let Err(error) = save_answers(path, &wizard.answers) {
                let (error, code) = if error.kind() == io::ErrorKind::AlreadyExists {
                    ("file already exists".into(), 2)
                } else {
                    (error.to_string(), 1)
                };
                return (
                    format!("error: cannot write {}: {error}", path.display()),
                    code,
                );
            }
            let _ = writeln!(message, "answer file written to {}", path.display());
        }
        let _ = write!(
            message,
            "{}\ndry run only - nothing was installed",
            plan(&wizard.answers).trim_end()
        );
        (message, 0)
    } else {
        ("Installer aborted - nothing was installed".into(), 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wizard() -> Wizard {
        Wizard::new(Answers::default(), Step::Disk)
    }

    fn set(wizard: &mut Wizard, field: &str, value: &str) {
        wizard.apply(Command::Set(field.into(), value.into()));
    }

    #[test]
    fn step_order_and_endpoints() {
        use Step::*;
        assert_eq!(Step::ALL, [Disk, Network, User, Ssh, Update, Review]);
        assert_eq!(
            Step::ALL.map(Step::next),
            [
                Some(Network),
                Some(User),
                Some(Ssh),
                Some(Update),
                Some(Review),
                None
            ],
        );
        assert_eq!(
            Step::ALL.map(Step::prev),
            [
                None,
                Some(Disk),
                Some(Network),
                Some(User),
                Some(Ssh),
                Some(Update)
            ],
        );
    }

    #[test]
    fn disk_requires_whole_device_and_explicit_wipe() {
        let mut wizard = wizard();
        set(&mut wizard, "disk", "/dev/vda1");
        set(&mut wizard, "wipe", "yes");
        wizard.apply(Command::Next);
        assert_eq!(wizard.step, Step::Disk);
        assert!(wizard
            .errors
            .iter()
            .any(|error| error.contains("whole-disk")));
        set(&mut wizard, "disk", "/dev/vda");
        set(&mut wizard, "wipe", "false");
        wizard.apply(Command::Next);
        assert_eq!(wizard.step, Step::Disk);
        assert!(wizard.errors.iter().any(|error| error.contains("wipe")));
    }

    #[test]
    fn happy_path_sets_each_step_and_confirms() {
        let mut wizard = wizard();
        for (step, fields) in [
            (Step::Disk, &[("disk", "/dev/vda"), ("wipe", "yes")][..]),
            (
                Step::Network,
                &[
                    ("dhcp", "no"),
                    ("address", "192.0.2.10/24"),
                    ("gateway", "192.0.2.1"),
                    ("dns", "192.0.2.53, 2001:db8::53"),
                ],
            ),
            (Step::User, &[("hostname", "ox-01")]),
            (Step::Ssh, &[("ssh_key", "ssh-ed25519 AAAA admin")]),
            (Step::Update, &[("image", "registry.example:5000/os:1")]),
        ] {
            assert_eq!(wizard.step, step);
            for (field, value) in fields {
                set(&mut wizard, field, value);
            }
            wizard.apply(Command::Next);
            assert!(wizard.errors.is_empty(), "{:?}", wizard.errors);
        }
        assert_eq!(wizard.step, Step::Review);
        wizard.apply(Command::Next);
        assert_eq!(wizard.step, Step::Review);
        assert!(wizard.errors[0].contains("confirm"));
        wizard.apply(Command::Confirm);
        assert_eq!(wizard.status, Status::Confirmed);
        wizard.apply(Command::Quit);
        assert_eq!(wizard.status, Status::Confirmed);
    }

    #[test]
    fn back_keeps_answers_and_stops_at_disk() {
        let mut wizard = wizard();
        wizard.apply(Command::Back);
        assert_eq!(wizard.step, Step::Disk);
        set(&mut wizard, "disk", "/dev/vda");
        set(&mut wizard, "wipe", "true");
        wizard.apply(Command::Next);
        wizard.apply(Command::Back);
        assert_eq!(wizard.step, Step::Disk);
        assert_eq!(wizard.answers.disk, "/dev/vda");
        assert!(wizard.answers.wipe);
    }

    #[test]
    fn quit_aborts_and_ignores_subsequent_commands() {
        let mut wizard = wizard();
        wizard.apply(Command::Quit);
        set(&mut wizard, "disk", "/dev/vda");
        wizard.apply(Command::Next);
        assert_eq!(wizard.status, Status::Aborted);
        assert_eq!(wizard.step, Step::Disk);
        assert!(wizard.answers.disk.is_empty());
        assert!(wizard.errors.is_empty());
    }

    #[test]
    fn confirm_requires_review_and_valid_answers() {
        let mut wizard = wizard();
        wizard.apply(Command::Confirm);
        assert_eq!(wizard.status, Status::Editing);
        assert!(wizard.errors[0].contains("Review"));
        wizard.step = Step::Review;
        wizard.apply(Command::Confirm);
        assert_eq!(wizard.status, Status::Editing);
        assert!(wizard
            .errors
            .iter()
            .any(|error| error.contains("disk.device")));
    }

    #[test]
    fn unknown_field_and_parse_errors_preserve_values() {
        let mut wizard = wizard();
        set(&mut wizard, "hostname", "another");
        assert!(wizard.errors[0].contains("Unknown field"));
        assert_eq!(wizard.answers.hostname, "oxidation");
        set(&mut wizard, "efi_size_mib", "-1");
        assert!(wizard.errors[0].contains("integer"));
        assert_eq!(wizard.answers.efi_size_mib, 512);
        set(&mut wizard, "wipe", "maybe");
        assert!(wizard.errors[0].contains("yes/no"));
        assert!(!wizard.answers.wipe);
    }

    #[test]
    fn frames_show_progress_and_redact_password_hash() {
        let mut wizard = Wizard::new(
            Answers {
                password_hash: Some("$6$secret".into()),
                ..Answers::default()
            },
            Step::Ssh,
        );
        let frame = render_frame(&wizard);
        for step in Step::ALL {
            assert!(frame.contains(step.title()));
        }
        assert!(frame.contains("[SSH]"));
        assert!(frame.contains("DRY RUN"));
        assert!(frame.contains("set (redacted)"));
        assert!(!frame.contains("$6$secret"));
        assert!(!frame.contains('\x1b'));
        wizard.step = Step::Review;
        assert!(!render_frame(&wizard).contains("$6$secret"));
    }

    const REVIEW_SCRIPT: &str = concat!(
        "disk=/dev/vda\nwipe=yes\nn\nnext\nn\n",
        "password_hash=$6$secret\nssh_key=ssh-ed25519 AAAA first\\\n",
        "ssh_key=ssh-rsa AAAA cafe\u{301} # backup\nn\nimage=example:1\nn\n",
    );

    #[test]
    fn session_saves_only_after_confirm_and_refuses_overwrite() {
        let dir = std::env::temp_dir().join(format!("oxidation-tui-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("answers.toml");

        for script in [REVIEW_SCRIPT.to_owned(), format!("{REVIEW_SCRIPT}q\n")] {
            let (output, code) = run_session(&mut script.as_bytes(), &mut Vec::new(), Some(&path));
            assert_eq!(code, 1);
            assert!(output.contains("aborted"));
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        }

        let script = format!("{REVIEW_SCRIPT}confirm\n");
        let mut frames = Vec::new();
        let (output, code) = run_session(&mut script.as_bytes(), &mut frames, Some(&path));
        assert_eq!(code, 0);
        assert!(output.contains(&format!("answer file written to {}", path.display())));
        assert!(output.contains("bootc install to-disk"));
        assert!(output.ends_with("dry run only - nothing was installed"));
        assert!(!output.contains("$6$secret"));
        assert!(!String::from_utf8(frames).unwrap().contains("$6$secret"));

        let saved = fs::read_to_string(&path).unwrap();
        let expected = Answers {
            disk: "/dev/vda".into(),
            wipe: true,
            password_hash: Some("$6$secret".into()),
            ssh_authorized_keys: vec![
                "ssh-ed25519 AAAA first\\".into(),
                "ssh-rsa AAAA cafe\u{301} # backup".into(),
            ],
            image: "example:1".into(),
            ..Answers::default()
        };
        assert_eq!(
            answers_from(&parse_answer_file(&saved).unwrap()).unwrap(),
            expected
        );
        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let (output, code) = run_session(&mut script.as_bytes(), &mut Vec::new(), Some(&path));
        assert_eq!(code, 2);
        assert!(output.contains("file already exists"));
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
