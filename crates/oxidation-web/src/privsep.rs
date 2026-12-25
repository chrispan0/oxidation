//! Drop privileges after bind (staging, opt-in `--drop-to-user`).
//!
//! The dashboard historically runs as whatever user the service
//! manager chose: `DynamicUser=yes` under systemd (already
//! unprivileged), but root under Oxidation Pure init, where it
//! binds loopback and reads a root/admin-owned 0600 token file.
//! With `--drop-to-user NAME` the process keeps root only long
//! enough to read the token and bind the listener, then drops to
//! the named account (setgroups([]) -> setgid -> setuid, verified,
//! plus `no_new_privs`) before serving a single request. A
//! compromised dashboard then holds no privilege the token file
//! or the host cares about, and cannot re-read the token file it
//! was started with.
//!
//! Token-file rule when dropping: regular file, not a symlink,
//! mode 0600 or stricter, and *not* owned by the drop uid (the
//! dropped process must not be able to rewrite its own credential
//! for the next restart). Root- or admin-owned both satisfy this;
//! group/world access never does. Without `--drop-to-user` the
//! historical warning-only behaviour is unchanged.
//!
//! Zero `unsafe` here: uid/gid/prctl go through `nix`'s safe
//! wrappers (pinned exactly, same version oxidation-net/guard/ssh
//! use; `nix` contains `unsafe` internally).

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropTarget {
    pub user: String,
    pub uid: u32,
    pub gid: u32,
}

/// Resolve a drop target from `/etc/passwd` text (injectable for
/// tests). Root is refused: dropping to root is not a drop.
pub fn resolve_drop_target(passwd: &str, user: &str) -> Result<DropTarget, String> {
    if user.is_empty() || user.len() > 32 || user.contains([':', '\n', '\0']) {
        return Err(format!("invalid drop user {user:?}"));
    }
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() == 7 && fields[0] == user {
            let uid: u32 = fields[2]
                .parse()
                .map_err(|_| "bad uid in /etc/passwd".to_string())?;
            let gid: u32 = fields[3]
                .parse()
                .map_err(|_| "bad gid in /etc/passwd".to_string())?;
            if uid == 0 {
                return Err(format!(
                    "--drop-to-user {user} is root; refusing a no-op drop"
                ));
            }
            return Ok(DropTarget {
                user: user.to_string(),
                uid,
                gid,
            });
        }
    }
    Err(format!("drop user {user:?} not found in /etc/passwd"))
}

pub fn load_drop_target(user: &str) -> Result<DropTarget, String> {
    let passwd = std::fs::read_to_string("/etc/passwd")
        .map_err(|error| format!("cannot read /etc/passwd: {error}"))?;
    resolve_drop_target(&passwd, user)
}

/// Effective uid from /proc/self/status (same approach as the SSH
/// daemon; no libc call in our code).
pub fn effective_uid() -> Result<u32, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("cannot read /proc/self/status: {error}"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real = fields.next();
            if let Some(effective) = fields.next().and_then(|v| v.parse::<u32>().ok()) {
                return Ok(effective);
            }
        }
    }
    Err("cannot determine effective uid".into())
}

/// Which token file will be read, mirroring `auth::load`
/// precedence, so the strict check runs on the same file.
pub fn token_file_path(
    flag: Option<&Path>,
    getenv: impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    if let Some(path) = flag {
        return Some(path.to_path_buf());
    }
    if let Some(path) = getenv("OXIDATION_WEB_TOKEN_FILE").filter(|v| !v.trim().is_empty()) {
        return Some(PathBuf::from(path));
    }
    if let Some(dir) = getenv("CREDENTIALS_DIRECTORY").filter(|v| !v.is_empty()) {
        let path = Path::new(&dir).join("oxidation-web-token");
        if path.exists() {
            return Some(path);
        }
    }
    None
}

/// Strict token-file ownership/mode check, enforced only when a
/// privilege drop is configured (see module docs for the rule).
pub fn check_token_file(path: &Path, drop_uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("token file {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "token file {} must be a regular file, not a symlink",
            path.display()
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "token file {} has mode {mode:04o}; with --drop-to-user it must be 0600 or stricter",
            path.display()
        ));
    }
    if metadata.uid() == drop_uid {
        return Err(format!(
            "token file {} is owned by the drop uid {drop_uid}; \
             the dropped process must not be able to rewrite its own credential \
             (chown it to root or the admin)",
            path.display()
        ));
    }
    Ok(())
}

/// Drop to `target` and verify. Order matters: supplementary
/// groups first, then gid, then uid (after setuid there is no way
/// back to fix the others). Fails closed: a non-root process that
/// is not already the target cannot drop and must not serve.
pub fn drop_privileges(target: &DropTarget) -> Result<(), String> {
    let euid = effective_uid()?;
    if euid != 0 && euid != target.uid {
        return Err(format!(
            "cannot drop to {} (uid {}): effective uid is {euid}, not root \
             (start as root, or run as the drop user directly)",
            target.user, target.uid
        ));
    }
    if euid == 0 {
        nix::unistd::setgroups(&[]).map_err(|error| format!("setgroups([]) failed: {error}"))?;
        nix::unistd::setgid(nix::unistd::Gid::from_raw(target.gid))
            .map_err(|error| format!("setgid({}) failed: {error}", target.gid))?;
        nix::unistd::setuid(nix::unistd::Uid::from_raw(target.uid))
            .map_err(|error| format!("setuid({}) failed: {error}", target.uid))?;
    }
    // Even when already the target uid, no setuid binary this
    // process might exec (systemctl/journalctl probes) may regain
    // privilege.
    nix::sys::prctl::set_no_new_privs()
        .map_err(|error| format!("prctl(no_new_privs) failed: {error}"))?;
    let after = effective_uid()?;
    if after != target.uid {
        return Err(format!(
            "privilege drop verification failed: euid is {after}, expected {}",
            target.uid
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                          oxidation:x:1000:1000:admin:/var/home/oxidation:/bin/oxsh\n\
                          nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";

    #[test]
    fn resolve_drop_target_rules() {
        let target = resolve_drop_target(PASSWD, "nobody").unwrap();
        assert_eq!((target.uid, target.gid), (65534, 65534));
        assert!(resolve_drop_target(PASSWD, "root").is_err());
        assert!(resolve_drop_target(PASSWD, "missing").is_err());
        assert!(resolve_drop_target(PASSWD, "").is_err());
        assert!(resolve_drop_target(PASSWD, "a:b").is_err());
    }

    fn temp_token(name: &str, mode: u32) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "oxidation-web-privsep-test-{}-{name}",
            std::process::id()
        ));
        std::fs::write(&path, "0123456789abcdef0123456789abcdef\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn token_file_mode_and_ownership_rules() {
        use std::os::unix::fs::MetadataExt;
        let me = effective_uid().unwrap();
        // 0600 owned by someone other than the drop uid: ok.
        let path = temp_token("ok", 0o600);
        assert!(check_token_file(&path, me.wrapping_add(1)).is_ok());
        // Owned by the drop uid: the dropped process could rewrite
        // its own credential. Refused.
        assert!(check_token_file(&path, me).is_err());
        let _ = std::fs::remove_file(&path);
        // Group/world access: refused even with the right owner.
        for mode in [0o640, 0o644, 0o604, 0o666] {
            let path = temp_token(&format!("mode{mode:o}"), mode);
            assert!(
                check_token_file(&path, me.wrapping_add(1)).is_err(),
                "mode {mode:04o}"
            );
            let _ = std::fs::remove_file(&path);
        }
        // Symlink: refused.
        let real = temp_token("real", 0o600);
        let link = std::env::temp_dir().join(format!(
            "oxidation-web-privsep-test-{}-link",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(check_token_file(&link, me.wrapping_add(1)).is_err());
        assert_eq!(
            std::fs::metadata(&real).unwrap().uid(),
            me,
            "test file owner sanity"
        );
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&real);
    }

    #[test]
    fn token_file_path_precedence() {
        let getenv = |name: &str| match name {
            "OXIDATION_WEB_TOKEN_FILE" => Some("/env/token".to_string()),
            _ => None,
        };
        assert_eq!(
            token_file_path(Some(Path::new("/flag/token")), getenv),
            Some(PathBuf::from("/flag/token"))
        );
        assert_eq!(
            token_file_path(None, getenv),
            Some(PathBuf::from("/env/token"))
        );
        assert_eq!(token_file_path(None, |_| None), None);
    }

    #[test]
    fn drop_to_self_is_verified_noop_and_drop_to_other_fails_closed() {
        let me = effective_uid().unwrap();
        if me == 0 {
            // Running the test suite as root: dropping would be
            // real and irreversible for the test process. The
            // user-namespace itest covers the real drop.
            return;
        }
        let target = DropTarget {
            user: "self".into(),
            uid: me,
            gid: me,
        };
        drop_privileges(&target).unwrap();
        assert_eq!(effective_uid().unwrap(), me);
        let other = DropTarget {
            user: "nobody".into(),
            uid: 65534,
            gid: 65534,
        };
        assert!(drop_privileges(&other).is_err());
        assert_eq!(effective_uid().unwrap(), me);
    }
}
