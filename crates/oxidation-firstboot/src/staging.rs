use super::{
    key_identity, valid_username, Config, FIREWALL_PLAN, LOCALE_CONF, SERVICE, STAMP, TIMER,
    VCONSOLE_CONF,
};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

// Linux open(2) flags, which std does not export; values differ by architecture.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv64"))]
const O_DIRECTORY: i32 = 0o200000;
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv64"))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
const O_DIRECTORY: i32 = 0o40000;
#[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o100000;
const O_NONBLOCK: i32 = 0o4000;

pub(super) fn apply(root: &Path, config: &Config) -> Result<Vec<String>, String> {
    if !valid_username(&config.username) {
        return Err("unsafe staging username".into());
    }
    let authorized_keys = format!("home/{}/.ssh/authorized_keys", config.username);
    let mut summary = format!(
        "hostname = {:?}\ntimezone = {:?}\nlocale = {:?}\nusername = {:?}\nssh_key_count = {}\n\
         firewall_services = {:?}\nauto_updates = {}\n",
        config.hostname,
        config.timezone,
        config.locale,
        config.username,
        config.keys.len(),
        config.services,
        config.auto_updates
    );
    let mut files = vec![
        (
            "etc/hostname".into(),
            format!("{}\n", config.hostname),
            0o644,
        ),
        (
            LOCALE_CONF.into(),
            format!("LANG={}\n", config.locale),
            0o644,
        ),
    ];
    if let Some(keymap) = &config.keymap {
        files.push((VCONSOLE_CONF.into(), format!("KEYMAP={keymap}\n"), 0o644));
        summary += &format!("keymap = {keymap:?}\n");
    }
    files.extend([
        ("etc/oxidation/firstboot.toml".into(), summary, 0o644),
        (authorized_keys.clone(), String::new(), 0o600),
        (
            "etc/ssh/sshd_config.d/60-oxidation-firstboot.conf".into(),
            config.sshd().into(),
            0o644,
        ),
        (FIREWALL_PLAN.into(), config.firewall(), 0o644),
    ]);
    if config.auto_updates {
        files.extend([
            (
                "etc/systemd/system/oxidation-bootc-check.service".into(),
                SERVICE.into(),
                0o644,
            ),
            (
                "etc/systemd/system/oxidation-bootc-check.timer".into(),
                TIMER.into(),
                0o644,
            ),
        ]);
    }
    files.push((STAMP.into(), "configuration staged\n".into(), 0o644));

    // The stamp means completed staging, so a failed restage must not keep it.
    clear_stamp(root).map_err(|error| format!("cannot clear stamp: {error}"))?;
    for (relative, contents, mode) in &files {
        write_file(root, relative, *mode, |existing| {
            if *relative == authorized_keys {
                merge_keys(existing, config)
            } else {
                Ok(contents.as_bytes().to_vec())
            }
        })
        .map_err(|error| format!("cannot stage {relative}: {error}"))?;
    }
    Ok(files.into_iter().map(|(path, _, _)| path).collect())
}

// An options field can contain quoted spaces. Skip the whole field before
// looking for a key so we never append an unrestricted copy of a restricted key.
fn existing_key(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_start();
    if line.starts_with('#') {
        return None;
    }
    let mut quoted = false;
    let mut escaped = false;
    let options_end = line.find(|c: char| {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted && c.is_ascii_whitespace() {
            return true;
        }
        false
    });
    key_identity(line).or_else(|| key_identity(&line[options_end?..]))
}

fn merge_keys(existing: Option<Vec<u8>>, config: &Config) -> io::Result<Vec<u8>> {
    let mut contents = existing.unwrap_or_default();
    let existing: BTreeSet<_> = String::from_utf8_lossy(&contents)
        .lines()
        .filter_map(existing_key)
        .map(|(kind, data)| (kind.to_owned(), data.to_owned()))
        .collect();
    for (identity, key) in &config.keys {
        if !existing.contains(identity) {
            if !contents.is_empty() && !contents.ends_with(b"\n") {
                contents.push(b'\n');
            }
            contents.extend_from_slice(key.as_bytes());
            contents.push(b'\n');
        }
    }
    Ok(contents)
}

// `dir`/`name` resolved from the open directory itself (openat semantics), so
// renaming or symlinking an ancestor cannot redirect the operation. Needs /proc.
fn entry(dir: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()))
}

fn open_nofollow(path: &Path, flags: i32) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(flags | O_NOFOLLOW)
        .open(path)
}

// Walk `parent` one component at a time, never following a symlink.
fn open_dir(root: &Path, parent: &str, create: bool) -> io::Result<File> {
    let mut dir = open_nofollow(root, O_DIRECTORY)?;
    let mut logical = root.to_path_buf();
    for component in parent.split('/') {
        logical.push(component);
        let path = entry(&dir, component);
        if create {
            let mut builder = fs::DirBuilder::new();
            builder.mode(if component == ".ssh" { 0o700 } else { 0o755 });
            match builder.create(&path) {
                Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
                _ => {}
            }
        }
        dir = open_nofollow(&path, O_DIRECTORY).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "expected a directory without symlinks at {}: {error}",
                    logical.display()
                ),
            )
        })?;
        if create && component == ".ssh" {
            dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(dir)
}

fn clear_stamp(root: &Path) -> io::Result<()> {
    let (parent, name) = STAMP.rsplit_once('/').expect("stamp has a parent");
    match open_dir(root, parent, false).and_then(|dir| fs::remove_file(entry(&dir, name))) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

// O_NONBLOCK keeps a planted FIFO from hanging the open.
fn read_existing(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut file = match open_nofollow(path, O_NONBLOCK) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("destination must be a regular file"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

pub(super) fn write_file(
    root: &Path,
    relative: &str,
    mode: u32,
    contents: impl FnOnce(Option<Vec<u8>>) -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    let (parent, name) = relative
        .rsplit_once('/')
        .expect("staging paths have a parent");
    if !Path::new(relative)
        .components()
        .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        return Err(io::Error::other(
            "expected a relative staging path without traversal",
        ));
    }
    let dir = open_dir(root, parent, true)?;
    let path = entry(&dir, name);
    let contents = contents(read_existing(&path)?)?;

    // Create and write a new inode so existing hard links cannot redirect writes.
    static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    options.mode(0o600);
    let (mut file, temporary) = loop {
        let index = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let temp = entry(
            &dir,
            &format!(".oxidation-firstboot-{}-{index}.tmp", std::process::id()),
        );
        match options.open(&temp) {
            Ok(file) => break (file, TemporaryFile(temp)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    file.write_all(&contents)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    fs::rename(&temporary.0, path)
}

struct TemporaryFile(PathBuf);

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
