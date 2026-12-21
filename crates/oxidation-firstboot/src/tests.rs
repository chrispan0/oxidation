use super::*;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

const KEY: &str = "ssh-ed25519 AAAA test@example";
const AUTHORIZED_KEYS: &str = "home/admin/.ssh/authorized_keys";

fn options(args: &[&str]) -> Result<Options, String> {
    parse(args.iter().map(|arg| (*arg).into()))
}

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "oxidation-firstboot-test-{}-{id}",
                std::process::id()
            ));
            match fs::create_dir(&root) {
                Ok(()) => return Self(root),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("cannot create test root: {error}"),
            }
        }
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.0.join(path)).unwrap()
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn rejects_invalid_configuration() {
    for (flag, value, hint) in [
        ("--hostname", "bad..host", HOST_HINT),
        ("--user", "root", USER_HINT),
        ("--user", "../escape", USER_HINT),
        ("--ssh-key", "ssh-ed25519 bad!data", KEY_HINT),
        ("--ssh-key", "ssh-ed25519 AAAA\nssh-rsa BBBB", KEY_HINT),
        ("--timezone", "America/../UTC", ZONE_HINT),
        ("--firewall-service", "ssh;reboot", SERVICE_HINT),
    ] {
        assert_eq!(
            options(&[flag, value]).err().unwrap(),
            format!("{flag}: {hint}")
        );
    }
}

#[test]
fn rejects_invalid_flag_combinations() {
    for (args, error) in [
        (&["--unknown"][..], "unknown flag --unknown"),
        (&["--apply"][..], "--apply requires --root DIR"),
        (
            &["--apply", "--root", "/tmp", "--dry-run"][..],
            "--apply conflicts with --dry-run",
        ),
    ] {
        assert_eq!(options(args).err().as_deref(), Some(error));
    }
}

#[test]
fn plan_lists_commands_and_counts_unique_keys() {
    let config = options(&[
        "--hostname",
        "node-01",
        "--timezone",
        "America/Toronto",
        "--ssh-key",
        KEY,
        "--ssh-key",
        "ssh-ed25519 AAAA other-comment",
        "--ssh-key",
        "ssh-rsa BBBB",
        "--firewall-service",
        "ssh",
    ])
    .unwrap()
    .config;
    let plan = config.plan();
    for line in [
        "hostnamectl set-hostname node-01",
        "timedatectl set-timezone America/Toronto",
        "useradd -m -G wheel -p '!' admin",
        "firewall-cmd --permanent --add-service=ssh",
        "sshd -t && systemctl reload sshd",
        "systemctl enable --now oxidation-bootc-check.timer",
        "Install 2 SSH public key(s)",
        "PasswordAuthentication no",
    ] {
        assert!(plan.contains(line), "missing {line:?}");
    }
    assert!(!plan.contains("add-service=cockpit"));
}

#[test]
fn apply_stages_files_and_repairs_ssh_permissions() {
    let root = TestRoot::new();
    let config = options(&["--hostname", "node-01", "--ssh-key", KEY])
        .unwrap()
        .config;
    let path = root.0.join(AUTHORIZED_KEYS);
    let ssh_dir = path.parent().unwrap();
    fs::create_dir_all(ssh_dir).unwrap();
    fs::write(&path, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(ssh_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let written = staging::apply(&root.0, &config).unwrap();
    assert_eq!(root.read("etc/hostname"), "node-01\n");
    assert_eq!(root.read(AUTHORIZED_KEYS), format!("{KEY}\n"));
    assert_eq!(
        root.read("etc/ssh/sshd_config.d/60-oxidation-firstboot.conf"),
        config.sshd()
    );
    assert_eq!(root.read(FIREWALL_PLAN), config.firewall());
    assert_eq!(
        root.read("etc/systemd/system/oxidation-bootc-check.timer"),
        TIMER
    );
    assert_eq!(
        root.read("etc/systemd/system/oxidation-bootc-check.service"),
        SERVICE
    );
    assert_eq!(root.read(STAMP), "configuration staged\n");
    assert_eq!(written.last().unwrap(), STAMP);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(ssh_dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
}

#[test]
fn apply_merges_keys_and_reapply_does_not_duplicate_them() {
    let root = TestRoot::new();
    let path = root.0.join(AUTHORIZED_KEYS);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let existing =
        b"# existing keys \xff\ncommand=\"echo with spaces\",restrict ssh-rsa BBBB original";
    fs::write(&path, existing).unwrap();
    let config = options(&[
        "--ssh-key",
        KEY,
        "--ssh-key",
        "ssh-ed25519 AAAA different",
        "--ssh-key",
        "ssh-rsa BBBB new-comment",
    ])
    .unwrap()
    .config;

    let expected = [existing.as_slice(), format!("\n{KEY}\n").as_bytes()].concat();
    for _ in 0..2 {
        staging::apply(&root.0, &config).unwrap();
        assert_eq!(fs::read(&path).unwrap(), expected);
    }
    staging::apply(&root.0, &Config::default()).unwrap();
    assert_eq!(fs::read(&path).unwrap(), expected);
}

#[test]
fn no_auto_updates_omits_timer_and_service() {
    let root = TestRoot::new();
    let config = options(&["--no-auto-updates"]).unwrap().config;
    staging::apply(&root.0, &config).unwrap();
    assert!(!root
        .0
        .join("etc/systemd/system/oxidation-bootc-check.timer")
        .exists());
    assert!(!root
        .0
        .join("etc/systemd/system/oxidation-bootc-check.service")
        .exists());
    assert!(!config.plan().contains("systemctl enable --now"));
}

#[test]
fn interactive_accepts_scripted_input_and_retries_invalid_values() {
    let mut config = Config::default();
    let input =
        format!("bad host\nnode-02\nAmerica/Toronto\noperator\n{KEY}\n{KEY}\n\nssh, ssh\nno\n");
    let mut output = Vec::new();
    interactive(&mut config, input.as_bytes(), &mut output).unwrap();
    assert_eq!(config.hostname, "node-02");
    assert_eq!(config.timezone, "America/Toronto");
    assert_eq!(config.username, "operator");
    assert_eq!(config.keys.len(), 1);
    assert_eq!(config.services, ["ssh"]);
    assert!(!config.auto_updates);
    assert!(String::from_utf8(output).unwrap().contains(HOST_HINT));
}

#[cfg(unix)]
#[test]
fn apply_refuses_directory_and_file_symlinks() {
    use std::os::unix::fs::symlink;

    let root = TestRoot::new();
    let outside = TestRoot::new();
    let etc = root.0.join("etc");
    let target = outside.0.join("hostname");
    fs::write(&target, "outside\n").unwrap();
    symlink(&outside.0, &etc).unwrap();
    assert!(staging::apply(&root.0, &Config::default()).is_err());
    fs::remove_file(&etc).unwrap();
    fs::create_dir(&etc).unwrap();
    symlink(&target, etc.join("hostname")).unwrap();
    assert!(staging::apply(&root.0, &Config::default()).is_err());
    assert_eq!(outside.read("hostname"), "outside\n");
    assert!(!root.0.join(STAMP).exists());
}

#[cfg(unix)]
#[test]
fn apply_replaces_hard_link_without_modifying_its_target() {
    let root = TestRoot::new();
    let outside = TestRoot::new();
    let target = outside.0.join("hostname");
    fs::write(&target, "outside\n").unwrap();
    fs::create_dir(root.0.join("etc")).unwrap();
    fs::hard_link(&target, root.0.join("etc/hostname")).unwrap();
    staging::apply(&root.0, &Config::default()).unwrap();
    assert_eq!(outside.read("hostname"), "outside\n");
    assert_eq!(root.read("etc/hostname"), "oxidation\n");
}
