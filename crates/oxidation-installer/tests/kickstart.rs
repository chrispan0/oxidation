//! Test both CLI streams as well as the file actually consumed by Anaconda.
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9G9SSxi7XNkEzhCLwHUwyRTFdtHV3o5M9InGQ24GaH";
const SECRET: &str = "privateMarker";

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ox-ks-{name}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }

    fn answers(&self, credential: &str) {
        let text = format!(
            "[disk]\ndevice = \"/dev/vda\"\nwipe = true\n[image]\nref = \"example/os:dev\"\n\
             [user]\nname = \"operator\"\nssh_authorized_keys = [\"{KEY}\"]\n{credential}\n"
        );
        fs::write(self.0.join("answers.toml"), text).unwrap();
    }

    fn run(&self, args: &[&str], expected: i32) -> (String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_oxidation-installer"))
            .current_dir(&self.0)
            .args(["--answer-file", "answers.toml"])
            .args(args)
            .output()
            .unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            !stdout.contains(SECRET) && !stderr.contains(SECRET),
            "credential disclosed by {args:?}"
        );
        assert_eq!(out.status.code(), Some(expected), "{args:?}");
        (stdout, stderr)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

const PRIVATE: &[&str] = &[
    "--kickstart",
    "--use-password-hash",
    "--output",
    "private.ks",
];

#[test]
fn invalid_utf8_in_arguments_cannot_leak_a_hash_in_a_panic() {
    let mut arg = format!("$6${SECRET}${}", ".".repeat(86)).into_bytes();
    arg.push(0xff);
    let out = Command::new(env!("CARGO_BIN_EXE_oxidation-installer"))
        .arg("--answer-file")
        .arg(std::ffi::OsStr::from_bytes(&arg))
        .arg("--dry-run")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains(SECRET));
}

#[test]
fn only_explicit_private_output_can_contain_the_admin_hash() {
    let f = Fixture::new("access");
    let hash = format!("$6$rounds=5000${SECRET}${}", ".".repeat(86));
    for credential in [String::new(), format!("password_hash = \"{hash}\"")] {
        f.answers(&credential);
        let (ks, warning) = f.run(&["--kickstart"], 0);
        assert!(ks.contains("NOPASSWD sudo") && warning.contains("NOPASSWD sudo"));
        assert!(ks.contains("rootpw --lock\nuser --name=operator --groups=wheel --lock\n"));
        assert!(!ks.contains("--password="));
        for args in [
            &["--dry-run"][..],
            &["--validate-only"],
            &["--validate-only", "--json"],
        ] {
            assert!(f.run(args, 0).0.contains("NOPASSWD sudo"));
        }
        // Missing disk pins block the non-destructive preflight, not the renderer.
        let report = f.run(&["--preflight"], 2).1;
        assert!(report.contains("[ok] kickstart renders") && report.contains("NOPASSWD sudo"));
    }

    f.run(&["--kickstart", "--output", "locked.ks"], 0);
    let locked = fs::read_to_string(f.0.join("locked.ks")).unwrap();
    assert!(!locked.contains(SECRET) && locked.contains("--groups=wheel --lock"));
    // Locked key-only admin gets a sudo path (NOPASSWD drop-in);
    // without it sudo could never authenticate.
    assert!(locked.contains("'operator' > /etc/sudoers.d/oxidation-admin"));
    assert!(locked.contains("NOPASSWD: ALL"));
    let (out, warning) = f.run(PRIVATE, 0);
    assert!(!out.contains("--password="));
    assert!(warning.contains("password hash") && warning.contains("ISO"));
    let ks = fs::read_to_string(f.0.join("private.ks")).unwrap();
    assert!(ks.starts_with("# Oxidation OS Anaconda Kickstart template."));
    assert!(ks.contains(&format!(
        "rootpw --lock\nuser --name=operator --groups=wheel --iscrypted --password={hash}\n"
    )));
    assert_eq!(ks.matches(SECRET).count(), 1);
    assert!(ks.contains(&format!("sshkey --username=operator \"{KEY}\"")));
    for forbidden in ["@@", "--plaintext", "--allow-ssh", "NOPASSWD"] {
        assert!(!ks.contains(forbidden));
    }
    // Exactly two %post blocks, both fixed text with no user input:
    // the etc-repair block (0-byte host keys/CA bundle Anaconda leaves
    // in ostreecontainer deployments) and the telemetry-answer block.
    // Default telemetry answer is no, so it must be disabled with no
    // endpoint recorded.
    assert_eq!(ks.matches("%post").count(), 2);
    assert!(ks.contains("%post --log=/root/oxidation-etc-repair.log"));
    assert!(ks.contains("update-ca-trust extract"));
    assert!(ks.contains("enabled=false\nendpoint=\n"));
    assert!(!ks.contains("telemetry.oxidation.me"));
    for file in ["locked.ks", "private.ks"] {
        assert_eq!(
            fs::metadata(f.0.join(file)).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn missing_or_hostile_credentials_never_create_a_kickstart() {
    let f = Fixture::new("hostile");
    let hash = format!("$6${SECRET}${}", ".".repeat(86));
    for credential in [
        format!("password_hash = \"$6${SECRET}$short\""),
        format!("password = \"{SECRET}\""),
        format!("password_hash = \"{SECRET}\""),
        format!("password_hash = {hash}"),
        format!("password_hash = \"{hash} --uid=0\""),
        format!("password_hash = \"{hash}\\n%post\""),
        format!("password_hash = \"{hash}\nrootpw --lock\""),
        format!("password_hash = \"{hash}\\t--lock\""),
        format!("password_hash = \"{hash}\\\" --groups=root\""),
        format!("password_hash = \"{hash}#comment\""),
    ] {
        f.answers(&credential);
        f.run(PRIVATE, 2);
        f.run(&["--validate-only", "--json"], 2);
        f.run(&["--dry-run"], 2);
        assert!(!f.0.join("private.ks").exists());
    }
    f.answers("");
    assert!(f.run(PRIVATE, 2).1.contains("user.password_hash"));
    assert!(!f.0.join("private.ks").exists());
}

#[test]
fn private_mode_requires_one_explicit_destination_and_never_clobbers() {
    let f = Fixture::new("destination");
    f.answers(&format!(
        "password_hash = \"$6${SECRET}${}\"",
        ".".repeat(86)
    ));
    for args in [
        &["--kickstart", "--use-password-hash"][..],
        &["--use-password-hash", "--output", "private.ks"],
        &["--kickstart", "--use-password-hash", "--output", "-"],
    ] {
        f.run(args, 2);
    }
    for extra in [
        "--dry-run",
        "--validate-only",
        "--json",
        "--preflight",
        "--use-password-hash",
        "--kickstart",
    ] {
        let mut args = PRIVATE.to_vec();
        args.push(extra);
        f.run(&args, 2);
    }
    for flag in ["--output", "--answer-file"] {
        let mut args = PRIVATE.to_vec();
        args.extend([flag, "other.ks"]);
        f.run(&args, 2);
    }
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 1);
    let path = f.0.join("private.ks");
    fs::write(&path, "keep").unwrap();
    assert!(f.run(PRIVATE, 2).1.contains("already exists"));
    assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
    fs::remove_file(&path).unwrap();
    symlink("target", &path).unwrap();
    f.run(PRIVATE, 2);
    assert!(!f.0.join("target").exists());
}
