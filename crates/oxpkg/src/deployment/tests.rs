use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

pub(crate) static SCRIPT_TESTS: Mutex<()> = Mutex::new(());

macro_rules! digest {
    (old) => {
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    };
    (new) => {
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    };
    (pending) => {
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    };
}
pub(crate) const NEW_DIGEST: &str = digest!(new);
const PENDING_DIGEST: &str = digest!(pending);
pub(crate) const BOOTED: &str = concat!(
    "● Booted image: example/os:latest\n        Digest: ",
    digest!(old),
    " (amd64)\n"
);
pub(crate) const ROLLBACK: &str = "  Rollback image: example/os:previous\n";
pub(crate) const STAGED: &str = concat!(
    "  Staged image: example/os:latest\n        Digest: ",
    digest!(new),
    " (amd64)\n"
);
pub(crate) const STATUS: &str = "bootc status --format=humanreadable";
pub(crate) const HEALTH: &str = "systemctl --failed --no-legend";

pub(crate) struct FakeHost {
    pub(crate) dir: PathBuf,
    pub(crate) limits: Limits,
    _script_guard: MutexGuard<'static, ()>,
}

impl FakeHost {
    pub(crate) fn new(before: &str, after: &str) -> Self {
        // A concurrent fork can briefly inherit a writable script descriptor,
        // causing exec to fail with ETXTBSY even after the writer closes it.
        let script_guard = SCRIPT_TESTS.lock().unwrap_or_else(|err| err.into_inner());
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = loop {
            let candidate = std::env::temp_dir().join(format!(
                "oxpkg-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("cannot create test directory: {err}"),
            }
        };
        let host = Self {
            dir,
            limits: Limits {
                query: Duration::from_secs(10),
                mutate: Duration::from_secs(10),
            },
            _script_guard: script_guard,
        };
        host.write("before", before);
        host.write("after", after);
        host.script(
            "bootc",
            r#"case "$1" in
  status)
    if [ -e status-hangs ] && [ -e mutated ]; then exec sleep 30; fi
    if [ -e status-fails ] && [ -e mutated ]; then
      printf 'status unavailable\n' >&2
      exit 1
    fi
    if [ -e verify-fails ] && [ -e rolled-back ]; then
      printf 'status unavailable after rollback\n' >&2
      exit 1
    fi
    if [ -e status-garbage ] && [ -e mutated ]; then
      printf '<html>not bootc output</html>\n'
      exit 0
    fi
    if [ -e mutated ]; then /bin/cat after; else /bin/cat before; fi
    ;;
  upgrade)
    if [ -e upgrade-hangs ]; then exec sleep 30; fi
    if [ -e upgrade-stages-then-fails ]; then
      : > mutated
      printf 'disk error\n' >&2
      exit 1
    fi
    if [ -e upgrade-fails ]; then
      printf 'network down\n' >&2
      exit 1
    fi
    : > mutated
    ;;
  rollback)
    if [ -e rollback-fails ]; then exit 1; fi
    : > mutated
    : > rolled-back
    ;;
  *) exit 1 ;;
esac
"#,
        );
        host.script(
            "systemctl",
            r#"case "$1" in
  --failed)
    if [ -e systemctl-hangs ] && [ -e mutated ]; then exec sleep 30; fi
    if [ -e preflight-fails ] || { [ -e post-fails ] && [ -e mutated ]; }; then
      printf 'example.service loaded failed failed\n'
    fi
    ;;
  reboot)
    if [ -e reboot-fails ]; then exit 1; fi
    ;;
  *) exit 1 ;;
esac
"#,
        );
        host
    }

    pub(crate) fn state_dir(&self) -> PathBuf {
        self.dir.join("state")
    }

    pub(crate) fn write(&self, file: &str, contents: &str) {
        fs::write(self.dir.join(file), contents).unwrap();
    }

    fn script(&self, name: &str, body: &str) {
        self.write(
            name,
            &format!(
                "#!/bin/sh\ncd \"${{0%/*}}\" || exit 1\nprintf '{name} %s\\n' \"$*\" >> log\n{body}"
            ),
        );
        fs::set_permissions(self.dir.join(name), fs::Permissions::from_mode(0o700)).unwrap();
    }

    pub(crate) fn commands(&self, expected: &[&str]) {
        let log = fs::read_to_string(self.dir.join("log")).unwrap_or_default();
        assert_eq!(log.lines().collect::<Vec<_>>(), expected);
    }

    fn run(&self, action: Action, flags: &[&str]) -> (String, u8) {
        self.run_with(action, flags, true, true)
    }

    fn run_with(
        &self,
        action: Action,
        flags: &[&str],
        root: bool,
        systemctl: bool,
    ) -> (String, u8) {
        let options =
            Options::parse(&flags.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap();
        let systemctl = systemctl.then(|| self.dir.join("systemctl"));
        let bootc = self.dir.join("bootc");
        let state_dir = self.state_dir();
        execute(
            action,
            options,
            &Ctx {
                bootc: Some(&bootc),
                systemctl: systemctl.as_deref(),
                is_root: root,
                lock_path: &self.dir.join("lock"),
                state_dir: &state_dir,
                limits: self.limits,
            },
        )
    }
}

impl Drop for FakeHost {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

#[test]
fn default_and_explicit_preview_only_read_status() {
    let host = FakeHost::new(BOOTED, "");
    for flags in [&[][..], &["--dry-run", "--reboot"][..]] {
        let (out, code) = host.run_with(Action::Update, flags, false, true);
        assert_eq!(code, 0, "{out}");
        assert!(
            out.contains(&format!("{}/bootc upgrade", host.dir.display())),
            "{out}"
        );
        assert_eq!(
            out.contains("Would reboot"),
            flags.contains(&"--reboot"),
            "{out}"
        );
    }
    host.commands(&[STATUS, STATUS]);
}

#[test]
fn apply_update_stages_and_checks_health_without_rebooting() {
    let host = FakeHost::new(BOOTED, &format!("{STAGED}{BOOTED}"));
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Reboot required"), "{out}");
    host.commands(&[STATUS, HEALTH, "bootc upgrade", STATUS, HEALTH]);
}

#[test]
fn staged_pending_guard_requires_force_for_either_action() {
    let before = format!("{STAGED}{BOOTED}{ROLLBACK}");
    let host = FakeHost::new(&before, &before);
    for action in [Action::Update, Action::Rollback] {
        let (out, code) = host.run(action, &["--apply"]);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("Reboot first or use --force"), "{out}");
    }
    host.commands(&[STATUS, STATUS]);

    let (out, code) = host.run(Action::Update, &["--apply", "--force"]);
    assert_eq!(code, 0, "{out}");
    host.commands(&[
        STATUS,
        STATUS,
        STATUS,
        HEALTH,
        "bootc upgrade",
        STATUS,
        HEALTH,
    ]);
}

#[test]
fn preflight_health_failure_aborts_before_upgrade() {
    let host = FakeHost::new(BOOTED, "");
    host.write("preflight-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Preflight health check failed"), "{out}");
    host.commands(&[STATUS, HEALTH]);
}

#[test]
fn post_stage_health_failure_compensates_even_for_a_changed_digest_on_the_same_tag() {
    let before = format!(
        "{}{BOOTED}{ROLLBACK}",
        STAGED.replace(NEW_DIGEST, PENDING_DIGEST)
    );
    let host = FakeHost::new(&before, &format!("{STAGED}{BOOTED}{ROLLBACK}"));
    host.write("post-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--force", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("POST-STAGE HEALTH CHECK FAILED"), "{out}");
    assert!(
        out.contains("Compensating bootc rollback succeeded"),
        "{out}"
    );
    host.commands(&[
        STATUS,
        HEALTH,
        "bootc upgrade",
        STATUS,
        HEALTH,
        "bootc rollback",
        STATUS,
    ]);
}

#[test]
fn failed_compensation_is_reported() {
    let host = FakeHost::new(BOOTED, &format!("{STAGED}{BOOTED}"));
    host.write("post-fails", "");
    host.write("rollback-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, EXIT_ESCALATE, "{out}");
    assert!(out.contains("CRITICAL"), "{out}");
    assert!(out.contains("Compensating bootc rollback failed"), "{out}");
    host.commands(&[
        STATUS,
        HEALTH,
        "bootc upgrade",
        STATUS,
        HEALTH,
        "bootc rollback",
    ]);
}

#[test]
fn failed_health_does_not_compensate_for_an_unchanged_stage() {
    let before = format!("{STAGED}{BOOTED}");
    let host = FakeHost::new(&before, &before);
    host.write("post-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--force", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Compensating rollback skipped"), "{out}");
    host.commands(&[STATUS, HEALTH, "bootc upgrade", STATUS, HEALTH]);
}

#[test]
fn failed_post_status_withholds_reboot_and_unverified_compensation() {
    let host = FakeHost::new(BOOTED, &format!("{STAGED}{BOOTED}"));
    host.write("status-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("status unavailable"), "{out}");
    assert!(out.contains("Reboot was withheld"), "{out}");
    host.commands(&[STATUS, HEALTH, "bootc upgrade", STATUS]);
}

#[test]
fn rollback_without_a_deployment_is_refused_even_with_force() {
    let host = FakeHost::new(BOOTED, "");
    for (flags, expected) in [(&[][..], 0), (&["--apply", "--force"][..], 1)] {
        let (out, code) = host.run(Action::Rollback, flags);
        assert_eq!(code, expected, "{out}");
        assert!(out.contains("No rollback deployment"), "{out}");
    }
    host.commands(&[STATUS, STATUS]);
}

#[test]
fn rollback_applies_and_explicitly_reboots_after_both_health_checks() {
    let host = FakeHost::new(
        &format!("{BOOTED}{ROLLBACK}"),
        &format!("{BOOTED}{}", ROLLBACK.replace("image:", "image (queued):")),
    );
    let (out, code) = host.run(Action::Rollback, &["--apply", "--reboot"]);
    assert_eq!(code, 0, "{out}");
    host.commands(&[
        STATUS,
        HEALTH,
        "bootc rollback",
        STATUS,
        HEALTH,
        "systemctl reboot",
    ]);
}

#[test]
fn unhealthy_rollback_neither_retries_nor_reboots() {
    let before = format!("{BOOTED}{ROLLBACK}");
    let host = FakeHost::new(&before, &before);
    host.write("post-fails", "");
    let (out, code) = host.run(Action::Rollback, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("POST-STAGE HEALTH CHECK FAILED"), "{out}");
    host.commands(&[STATUS, HEALTH, "bootc rollback", STATUS, HEALTH]);
}

#[test]
fn status_parses_deployments_and_staged_placeholders() {
    let host = FakeHost::new(&format!("{STAGED}{BOOTED}{ROLLBACK}"), "");
    let out = status(&host.dir.join("bootc"));
    assert!(out.contains("Booted image: example/os:latest"), "{out}");
    assert!(out.contains("Rollback image: example/os:previous"), "{out}");
    assert!(out.contains("Staged pending reboot: yes"), "{out}");
    for absent in ["", "none", "N/A"] {
        let parsed = Deployments::parse(&format!(" \tStaged image: {absent}\n{BOOTED}"));
        assert!(parsed.summary().contains("Staged pending reboot: no"));
    }
    assert!(
        Deployments::parse("Rollback image (queued): example/os:old")
            .rollback
            .is_some()
    );
}

#[test]
fn apply_requires_effective_root() {
    let host = FakeHost::new(BOOTED, "");
    let (out, code) = host.run_with(Action::Update, &["--apply"], false, true);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("requires root"), "{out}");
    host.commands(&[]);
}

#[test]
fn absent_systemctl_means_unverifiable_health_and_refuses_to_mutate() {
    let host = FakeHost::new(BOOTED, &format!("{STAGED}{BOOTED}"));
    let (out, code) = host.run_with(Action::Update, &["--apply"], true, false);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("health is unverifiable"), "{out}");
    host.commands(&[STATUS]);
}

#[test]
fn cli_rejects_conflicting_and_unknown_flags() {
    for action in ["update", "rollback"] {
        for flags in [
            &["--dry-run", "--apply"][..],
            &["--refresh"][..],
            &["--bogus"][..],
        ] {
            let args = std::iter::once(action)
                .chain(flags.iter().copied())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let (out, code) = crate::run(&args);
            assert_eq!(code, 2, "{out}");
            assert!(out.contains("usage: oxpkg"), "{out}");
        }
    }
}
