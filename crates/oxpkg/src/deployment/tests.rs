use super::*;
use crate::state;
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
const QUEUED_ROLLBACK: &str = "  Rollback image (queued): example/os:previous\n";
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
    if [ -e rolled-back ] && [ ! -e rollback-leaves-staged ]; then /bin/cat after-rollback
    elif [ -e mutated ]; then /bin/cat after; else /bin/cat before; fi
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
    if [ -e rollback-queues-then-fails ]; then
      : > mutated
      printf 'rollback failed after queueing\n' >&2
      exit 1
    fi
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
    if [ -e crash-before-commit ] && [ -e mutated ]; then kill -KILL "$PPID"; exit 1; fi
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
        host.write("after-rollback", before);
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
        Self::run_in(&self.dir, self.limits, action, flags, root, systemctl)
    }

    fn run_in(
        dir: &Path,
        limits: Limits,
        action: Action,
        flags: &[&str],
        root: bool,
        systemctl: bool,
    ) -> (String, u8) {
        let options =
            Options::parse(&flags.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap();
        let systemctl = systemctl.then(|| dir.join("systemctl"));
        let bootc = dir.join("bootc");
        execute(
            action,
            options,
            &Ctx {
                bootc: Some(&bootc),
                systemctl: systemctl.as_deref(),
                is_root: root,
                lock_path: &dir.join("lock"),
                state_dir: &dir.join("state"),
                limits,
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
    // Boot order is state: queueing the existing rollback image is a
    // change even though the image name is identical.
    let available = Deployments::parse(&format!("{BOOTED}{ROLLBACK}"));
    let queued = Deployments::parse(&format!("{BOOTED}{QUEUED_ROLLBACK}"));
    assert_ne!(available, queued);
    assert!(queued.rollback_queued);
    assert!(!available.rollback_queued);
    assert!(
        queued.summary().contains("(queued)"),
        "{}",
        queued.summary()
    );
}

#[test]
fn failed_rollback_that_queues_the_rollback_image_is_not_unchanged_state() {
    let host = FakeHost::new(
        &format!("{BOOTED}{ROLLBACK}"),
        &format!("{BOOTED}{QUEUED_ROLLBACK}"),
    );
    host.write("rollback-queues-then-fails", "");
    let (out, code) = host.run(Action::Rollback, &["--apply"]);
    assert_eq!(code, 1, "{out}");
    assert!(!out.contains("No deployment change was made"), "{out}");
    assert!(out.contains("changed unexpectedly"), "{out}");
    assert!(marker(&host).is_some(), "marker retained: {out}");
}

#[test]
fn compensation_without_a_digest_retains_the_recovery_marker() {
    // Staged image with no digest line: rollback removes it (verified),
    // but nothing durable records the failure, so the marker stays.
    let staged_no_digest = "  Staged image: example/os:latest\n";
    let host = FakeHost::new(BOOTED, &format!("{staged_no_digest}{BOOTED}"));
    host.write("post-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("Compensating bootc rollback succeeded"),
        "{out}"
    );
    assert!(out.contains("marker is retained"), "{out}");
    assert!(marker(&host).is_some(), "recovery record kept: {out}");
}

#[test]
fn compensation_leaving_an_unidentified_stage_is_escalated() {
    // After rollback a staged image remains but reports no digest: that
    // is not verified compensation, whatever the booted image says.
    let host = FakeHost::new(BOOTED, &format!("{STAGED}{BOOTED}"));
    host.write("post-fails", "");
    host.write(
        "after-rollback",
        &format!("  Staged image: example/os:latest\n{BOOTED}"),
    );
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, EXIT_ESCALATE, "{out}");
    assert!(out.contains("no verifiable digest"), "{out}");
    assert!(
        !out.contains("Compensating bootc rollback succeeded"),
        "{out}"
    );
    assert!(marker(&host).unwrap().contains("phase=compensating"));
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

// ---------------------------------------------------------------------
// Hardening suite: durable state, bounded commands, fail-closed gates.
// ---------------------------------------------------------------------

const UPGRADED: &str = concat!(
    "  Staged image: example/os:latest\n        Digest: ",
    digest!(new),
    " (amd64)\n",
    "● Booted image: example/os:latest\n        Digest: ",
    digest!(old),
    " (amd64)\n"
);

fn short_limits() -> Limits {
    Limits {
        query: Duration::from_millis(400),
        mutate: Duration::from_millis(400),
    }
}

fn marker(host: &FakeHost) -> Option<String> {
    fs::read_to_string(host.state_dir().join("oxpkg-txn")).ok()
}

fn ledger_lines(host: &FakeHost) -> usize {
    fs::read_to_string(host.state_dir().join("reboot-ledger"))
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

fn quarantined(host: &FakeHost) -> String {
    fs::read_to_string(host.state_dir().join("oxpkg-failed-digests")).unwrap_or_default()
}

fn seed_state(host: &FakeHost, file: &str, body: &str) {
    state::ensure_dir(&host.state_dir()).unwrap();
    fs::write(host.state_dir().join(file), body).unwrap();
}

#[test]
fn upgrade_then_rollback_before_reboot() {
    let host = FakeHost::new(
        &format!("{BOOTED}{ROLLBACK}"),
        &format!("{UPGRADED}{ROLLBACK}"),
    );
    host.write("after-rollback", &format!("{BOOTED}{QUEUED_ROLLBACK}"));

    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(marker(&host), None);
    let bootc = host.dir.join("bootc");
    let staged = read_status(&bootc, host.limits).unwrap();
    assert_eq!(staged.staged_digest.as_deref(), Some(NEW_DIGEST));

    let (out, code) = host.run(Action::Rollback, &["--apply", "--force"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Reboot required"), "{out}");
    let status = run_command(
        &bootc,
        &["status", "--format=humanreadable"],
        host.limits.query,
    )
    .unwrap();
    assert_eq!(status, format!("{BOOTED}{QUEUED_ROLLBACK}").trim());
    assert_eq!(marker(&host), None);
    assert_eq!(quarantined(&host), "");
    assert!(!RebootLedger::new(&host.state_dir()).path().exists());
    host.commands(&[
        STATUS,
        HEALTH,
        "bootc upgrade",
        STATUS,
        HEALTH,
        STATUS,
        STATUS,
        HEALTH,
        "bootc rollback",
        STATUS,
        HEALTH,
        STATUS,
    ]);
}

#[test]
fn explicit_rollback_that_leaves_an_upgrade_staged_withholds_reboot() {
    let staged = format!("{UPGRADED}{ROLLBACK}");
    let host = FakeHost::new(&staged, &staged);
    host.write("rollback-leaves-staged", "");
    let (out, code) = host.run(Action::Rollback, &["--apply", "--force", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("still staged after rollback"), "{out}");
    assert!(marker(&host).is_some());
    assert!(!RebootLedger::new(&host.state_dir()).path().exists());
    host.commands(&[STATUS, HEALTH, "bootc rollback", STATUS, HEALTH]);
}

#[test]
fn crash_after_staging_preserves_ledger_through_rollback_recovery() {
    use std::os::unix::process::ExitStatusExt;

    const CHILD_DIR: &str = "OXPKG_TEST_CRASH_CHILD_DIR";
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        let result = FakeHost::run_in(
            Path::new(&dir),
            Limits::DEFAULT,
            Action::Update,
            &["--apply", "--reboot"],
            true,
            true,
        );
        panic!("update survived the simulated crash: {result:?}");
    }

    let host = FakeHost::new(
        &format!("{BOOTED}{ROLLBACK}"),
        &format!("{UPGRADED}{ROLLBACK}"),
    );
    let original_ledger = "1700000000\n1700000300\n";
    seed_state(&host, "reboot-ledger", original_ledger);
    let ledger = RebootLedger::new(&host.state_dir());
    host.write("after-rollback", &format!("{BOOTED}{QUEUED_ROLLBACK}"));
    host.write("crash-before-commit", "");
    // The fake post-stage health probe kills only the child transaction process.
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "deployment::tests::crash_after_staging_preserves_ledger_through_rollback_recovery",
        ])
        .env(CHILD_DIR, &host.dir)
        .output()
        .unwrap();
    assert_eq!(child.status.signal(), Some(9), "{child:?}");
    fs::remove_file(host.dir.join("crash-before-commit")).unwrap();
    host.commands(&[STATUS, HEALTH, "bootc upgrade", STATUS, HEALTH]);
    let txn = Txn::load(&host.state_dir()).unwrap().unwrap();
    assert_eq!(txn.action, "update");
    assert_eq!(txn.phase, "verifying");
    assert_eq!(fs::read_to_string(ledger.path()).unwrap(), original_ledger);
    let bootc = host.dir.join("bootc");
    let staged = read_status(&bootc, host.limits).unwrap();
    assert_eq!(staged.staged_digest.as_deref(), Some(NEW_DIGEST));

    let (out, code) = host.run(Action::Rollback, &["--apply", "--force"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("--force: overriding interrupted update"),
        "{out}"
    );
    assert_eq!(marker(&host), None);
    assert_eq!(fs::read_to_string(ledger.path()).unwrap(), original_ledger);
    host.commands(&[
        STATUS,
        HEALTH,
        "bootc upgrade",
        STATUS,
        HEALTH,
        STATUS,
        STATUS,
        HEALTH,
        "bootc rollback",
        STATUS,
        HEALTH,
    ]);
}

#[test]
fn dry_run_default_mutates_nothing_and_never_reboots() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    for action in [Action::Update, Action::Rollback] {
        for flags in [&[][..], &["--dry-run", "--reboot", "--force"][..]] {
            let (out, code) = host.run_with(action, flags, true, true);
            assert_eq!(code, 0, "{out}");
        }
    }
    assert!(!host.state_dir().exists(), "dry run must not create state");
    assert!(!host.dir.join("mutated").exists());
    let log = fs::read_to_string(host.dir.join("log")).unwrap();
    assert!(!log.contains("upgrade") && !log.contains("reboot"), "{log}");
}

#[test]
fn explicit_reboot_issues_exactly_one_reboot_after_success_and_records_it() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Reboot requested"), "{out}");
    host.commands(&[
        STATUS,
        HEALTH,
        "bootc upgrade",
        STATUS,
        HEALTH,
        "systemctl reboot",
    ]);
    assert_eq!(ledger_lines(&host), 1, "reboot recorded before issuing");
    assert_eq!(marker(&host), None, "marker cleared on verified success");
}

#[test]
fn success_without_reboot_flag_leaves_no_reboot_and_no_ledger() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Reboot required"), "{out}");
    assert_eq!(ledger_lines(&host), 0);
    assert_eq!(marker(&host), None);
    assert!(!fs::read_to_string(host.dir.join("log"))
        .unwrap()
        .contains("reboot"));
}

#[test]
fn reboot_flag_with_nothing_staged_does_not_reboot() {
    // `bootc upgrade` was a no-op (already current): a reboot would be
    // pure downtime and, on a timer, a reboot loop.
    let host = FakeHost::new(BOOTED, BOOTED);
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("reboot not requested"), "{out}");
    host.commands(&[STATUS, HEALTH, "bootc upgrade", STATUS, HEALTH]);
    assert_eq!(ledger_lines(&host), 0);
}

#[test]
fn reboot_is_withheld_when_the_request_cannot_be_recorded() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    // A directory where the ledger file belongs makes the atomic replace fail.
    state::ensure_dir(&host.state_dir()).unwrap();
    fs::create_dir(host.state_dir().join("reboot-ledger")).unwrap();
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Reboot withheld"), "{out}");
    assert!(!fs::read_to_string(host.dir.join("log"))
        .unwrap()
        .contains("reboot"));
}

#[test]
fn reboot_command_failure_is_an_error_not_success() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    host.write("reboot-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Could not reboot"), "{out}");
    assert!(!out.contains("Reboot requested"), "{out}");
}

#[test]
fn bootc_upgrade_failure_leaves_prior_state_intact_without_rollback_or_reboot() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    host.write("upgrade-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("network down"), "{out}");
    assert!(out.contains("prior state intact"), "{out}");
    host.commands(&[STATUS, HEALTH, "bootc upgrade", STATUS]);
    assert_eq!(marker(&host), None, "verified unchanged: marker cleared");
    assert_eq!(ledger_lines(&host), 0);
}

#[test]
fn bootc_upgrade_that_stages_then_fails_is_compensated_and_verified() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    host.write("upgrade-stages-then-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("disk error"), "{out}");
    assert!(
        out.contains("Compensating bootc rollback succeeded"),
        "{out}"
    );
    host.commands(&[
        STATUS,
        HEALTH,
        "bootc upgrade",
        STATUS,
        "bootc rollback",
        STATUS,
    ]);
    assert_eq!(marker(&host), None);
    assert!(quarantined(&host).contains(NEW_DIGEST));
}

#[test]
fn hung_bootc_upgrade_times_out_and_does_not_reboot() {
    let mut host = FakeHost::new(BOOTED, UPGRADED);
    host.limits = short_limits();
    host.write("upgrade-hangs", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("timed out"), "{out}");
    assert!(!out.contains("Reboot requested"), "{out}");
    assert!(!fs::read_to_string(host.dir.join("log"))
        .unwrap()
        .contains("systemctl reboot"));
}

#[test]
fn hung_post_stage_status_fails_closed_and_keeps_the_marker() {
    let mut host = FakeHost::new(BOOTED, UPGRADED);
    host.limits = short_limits();
    host.write("status-hangs", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("timed out"), "{out}");
    assert!(out.contains("Reboot was withheld"), "{out}");
    assert!(marker(&host).unwrap().contains("phase=verifying"));
    host.commands(&[STATUS, HEALTH, "bootc upgrade", STATUS]);
}

#[test]
fn hung_health_check_is_unhealthy_and_triggers_compensation() {
    let mut host = FakeHost::new(BOOTED, UPGRADED);
    host.limits = short_limits();
    host.write("systemctl-hangs", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("POST-STAGE HEALTH CHECK FAILED"), "{out}");
    assert!(out.contains("timed out"), "{out}");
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
fn unparseable_post_stage_status_fails_closed() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    host.write("status-garbage", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("did not report a booted image"), "{out}");
    assert!(out.contains("Reboot was withheld"), "{out}");
    assert!(
        marker(&host).is_some(),
        "garbage proves nothing: keep marker"
    );
    assert_eq!(ledger_lines(&host), 0);
    assert!(!fs::read_to_string(host.dir.join("log"))
        .unwrap()
        .contains("systemctl reboot"));
}

#[test]
fn unverifiable_compensation_is_escalated_not_reported_as_success() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    host.write("post-fails", "");
    host.write("verify-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, EXIT_ESCALATE, "{out}");
    assert!(out.contains("CRITICAL"), "{out}");
    assert!(out.contains("could not be verified"), "{out}");
    assert!(out.contains("Manual intervention required"), "{out}");
    assert!(marker(&host).unwrap().contains("phase=compensating"));
    assert!(
        !out.contains("Compensating bootc rollback succeeded"),
        "{out}"
    );
}

#[test]
fn rollback_that_leaves_the_failed_deployment_staged_is_escalated() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    host.write("post-fails", "");
    host.write("rollback-leaves-staged", "");
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, EXIT_ESCALATE, "{out}");
    assert!(out.contains("still staged after rollback"), "{out}");
    assert!(
        !out.contains("Compensating bootc rollback succeeded"),
        "{out}"
    );
    assert!(marker(&host).unwrap().contains("phase=compensating"));
    assert!(quarantined(&host).contains(NEW_DIGEST));
}

#[test]
fn failed_compensation_keeps_marker_and_still_quarantines() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    host.write("post-fails", "");
    host.write("rollback-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, EXIT_ESCALATE, "{out}");
    assert!(out.contains("NOT reverted"), "{out}");
    assert!(marker(&host).is_some());
    assert!(quarantined(&host).contains(NEW_DIGEST));
}

#[test]
fn successful_compensation_quarantines_the_digest_and_clears_the_marker() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    host.write("post-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(marker(&host), None);
    assert_eq!(quarantined(&host), format!("{NEW_DIGEST}\n"));
}

#[test]
fn previously_failed_digest_is_not_reapplied_even_when_healthy() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    seed_state(&host, "oxpkg-failed-digests", &format!("{NEW_DIGEST}\n"));
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("previously failed health checks"), "{out}");
    assert!(
        out.contains("Compensating bootc rollback succeeded"),
        "{out}"
    );
    assert!(!fs::read_to_string(host.dir.join("log"))
        .unwrap()
        .contains("systemctl reboot"));
}

#[test]
fn corrupt_quarantine_file_refuses_before_any_mutation() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    seed_state(&host, "oxpkg-failed-digests", "sha256:new\n; reboot\n");
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("corrupt"), "{out}");
    host.commands(&[STATUS, HEALTH]);
    drop(host); // FakeHost serializes script tests; release before the next one.
                // Rollback is the recovery path and does not consult the quarantine.
    let host = FakeHost::new(
        &format!("{BOOTED}{ROLLBACK}"),
        &format!("{BOOTED}{ROLLBACK}"),
    );
    seed_state(&host, "oxpkg-failed-digests", "garbage\n");
    let (out, code) = host.run(Action::Rollback, &["--apply"]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn interrupted_transaction_marker_refuses_both_actions_until_forced() {
    let before = format!("{BOOTED}{ROLLBACK}");
    let host = FakeHost::new(&before, &UPGRADED.replace("Staged", "Gone"));
    seed_state(
        &host,
        "oxpkg-txn",
        "action=update\nphase=verifying\nstarted=1700000000\n",
    );
    for action in [Action::Update, Action::Rollback] {
        let (out, code) = host.run(action, &["--apply"]);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("interrupted update (phase verifying"), "{out}");
    }
    host.commands(&[STATUS, HEALTH, STATUS, HEALTH]);
    let (out, code) = host.run(Action::Update, &["--apply", "--force"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("--force: overriding"), "{out}");
    assert_eq!(marker(&host), None, "forced run completes and clears");
}

#[test]
fn corrupt_marker_fails_closed_and_dry_run_reports_it() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    seed_state(&host, "oxpkg-txn", "\u{0}garbage");
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("corrupt"), "{out}");
    host.commands(&[STATUS, HEALTH]);
    let (out, code) = host.run(Action::Update, &[]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("--apply will refuse"), "{out}");
}

#[test]
fn unsafe_state_directory_refuses_before_mutation() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    fs::create_dir(host.state_dir()).unwrap();
    fs::set_permissions(host.state_dir(), fs::Permissions::from_mode(0o777)).unwrap();
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("writable"), "{out}");
    host.commands(&[STATUS, HEALTH]);
}

#[test]
fn second_invocation_is_refused_while_the_lock_is_held() {
    let host = FakeHost::new(BOOTED, UPGRADED);
    let held = acquire_lock(&host.dir.join("lock")).unwrap();
    let (out, code) = host.run(Action::Update, &["--apply", "--reboot"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("Cannot acquire oxpkg deployment lock"),
        "{out}"
    );
    host.commands(&[]);
    drop(held);
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 0, "lock is released with its holder: {out}");
}

#[test]
fn rollback_with_no_prior_deployment_is_refused_without_reboot_or_state() {
    let host = FakeHost::new(BOOTED, "");
    let (out, code) = host.run(Action::Rollback, &["--apply", "--reboot", "--force"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("No rollback deployment available"), "{out}");
    host.commands(&[STATUS]);
    assert_eq!(marker(&host), None);
    assert_eq!(ledger_lines(&host), 0);
}

#[test]
fn injection_shaped_arguments_are_rejected_before_any_command_runs() {
    for bad in [
        "--image=evil",
        "ostree-unverified-image:docker://evil/os",
        "-x",
        "--apply;reboot",
        "$(touch /tmp/pwned)",
        "`id`",
        "--reboot=now",
        "",
        "--apply\n--reboot",
    ] {
        assert!(Options::parse(&[bad.to_owned()]).is_err(), "{bad:?}");
        for action in ["update", "rollback"] {
            let (out, code) = crate::run(&[action.to_owned(), bad.to_owned()]);
            assert_eq!(code, 2, "{action} {bad:?}: {out}");
        }
    }
}

#[test]
fn staged_images_are_not_taken_from_bootc_output_into_state_files() {
    // A malicious/odd digest value must never reach a state file.
    let hostile = UPGRADED.replace(NEW_DIGEST, "sha256:bad\nsha256:evil");
    let host = FakeHost::new(BOOTED, &hostile);
    host.write("post-fails", "");
    let (out, code) = host.run(Action::Update, &["--apply"]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(quarantined(&host), "");
    assert!(out.contains("not quarantined") || out.contains("Could not quarantine"));
    assert!(
        marker(&host).is_some(),
        "unquarantined failure keeps its recovery marker: {out}"
    );
}

#[test]
fn root_binary_resolution_ignores_relative_and_untrusted_entries() {
    let dir = std::env::temp_dir().join(format!("oxpkg-resolve-{}", std::process::id()));
    // A previous failed run can leave this pid-named directory behind
    // (pids repeat quickly in containers); start from a clean slate.
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let bin = dir.join("tool");
    fs::write(&bin, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o777)).unwrap();
    let paths = std::env::join_paths([Path::new("."), Path::new(""), dir.as_path()]).unwrap();
    assert_eq!(resolve_in(&paths, "tool", false), Some(bin.clone()));
    assert_eq!(resolve_in(&paths, "tool", true), None, "world-writable");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    if !is_root() {
        assert_eq!(resolve_in(&paths, "tool", true), None, "not root-owned");
    }
    let relative = std::env::join_paths([Path::new("relative-dir")]).unwrap();
    assert_eq!(resolve_in(&relative, "tool", true), None);
    assert!(trusted_for_root(Path::new("/bin/sh")));
    // A symlink in an untrusted directory to the real root-owned binary
    // passes a target-only check, but its directory entry can be swapped
    // before root execs it: the supplying directory must be trusted too.
    // Make the supplying directory untrusted deterministically: a temp
    // directory is not automatically untrusted (as root under a
    // root-owned, non-writable TMPDIR the whole chain is trusted, and
    // this assertion inverted). Group/world-writable is untrusted in
    // every environment, whoever owns the ancestors.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    let link = dir.join("systemctl");
    std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
    assert!(!trusted_for_root(&link), "untrusted supplying directory");
    let paths = std::env::join_paths([dir.as_path()]).unwrap();
    assert_eq!(resolve_in(&paths, "systemctl", true), None);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn unknown_euid_refuses_privilege_but_keeps_exec_restrictions() {
    // Confirmed root / confirmed non-root: both checks agree.
    assert!(is_root_from(Some("Uid:\t1000\t0\t0\t0\n")));
    assert!(root_for_exec_from(Some("Uid:\t1000\t0\t0\t0\n")));
    assert!(!is_root_from(Some("Uid:\t1000\t1000\t1000\t1000\n")));
    assert!(!root_for_exec_from(Some("Uid:\t1000\t1000\t1000\t1000\n")));
    // Unreadable or unparsable status: the --apply gate refuses
    // (not confirmed root) while find_binary keeps the root
    // restrictions instead of honouring an env-selected binary.
    for unknown in [None, Some(""), Some("Name:\toxpkg\n"), Some("Uid:\n")] {
        assert!(!is_root_from(unknown), "{unknown:?}");
        assert!(root_for_exec_from(unknown), "{unknown:?}");
    }
}
