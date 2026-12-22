use super::{
    key_identity, valid_username, Config, FIREWALL_PLAN, LOCALE_CONF, SERVICE, STAMP, TIMER,
    VCONSOLE_CONF,
};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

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

fn merge_keys(path: Option<&Path>, config: &Config) -> io::Result<Vec<u8>> {
    let mut contents = path.map(fs::read).transpose()?.unwrap_or_default();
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

fn write_file(
    root: &Path,
    relative: &str,
    mode: u32,
    contents: impl FnOnce(Option<&Path>) -> io::Result<Vec<u8>>,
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
    let mut dir = root.to_path_buf();
    for component in parent.split('/') {
        dir.push(component);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(if component == ".ssh" { 0o700 } else { 0o755 });
        match builder.create(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if !fs::symlink_metadata(&dir)?.is_dir() {
                    return Err(io::Error::other(format!(
                        "expected a directory without symlinks at {}",
                        dir.display()
                    )));
                }
            }
            Err(error) => return Err(error),
        }
        #[cfg(unix)]
        if component == ".ssh" {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
    }

    let path = dir.join(name);
    let existing = match fs::symlink_metadata(&path) {
        Ok(meta) if !meta.is_file() => {
            return Err(io::Error::other("destination must be a regular file"))
        }
        Ok(_) => Some(path.as_path()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let contents = contents(existing)?;

    // Create and write a new inode so existing hard links cannot redirect writes.
    static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    #[cfg(not(unix))]
    let _ = mode;
    let (mut file, temporary) = loop {
        let index = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let temp = dir.join(format!(
            ".oxidation-firstboot-{}-{index}.tmp",
            std::process::id()
        ));
        match options.open(&temp) {
            Ok(file) => break (file, TemporaryFile(temp)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    file.write_all(&contents)?;
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    fs::rename(&temporary.0, path)
}

struct TemporaryFile(PathBuf);

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
