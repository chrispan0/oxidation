//! Strict `key=value` config for the russh beta daemon.
//!
//! Unknown keys, duplicates, relative paths and out-of-range limits are
//! hard errors: a config the daemon half-understands must stop it from
//! starting, not silently widen access. The listen address/port are
//! *not* configurable here — systemd owns port 2222 (socket unit), and
//! port 22 belongs to OpenSSH.

use std::path::PathBuf;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/oxidation/ssh-beta/config";
pub const DEFAULT_HOST_KEY_PATH: &str = "/etc/oxidation/ssh-beta/host_key";
pub const BETA_PORT: u16 = 2222;
pub const PURE_CONFIG_PATH: &str = "/etc/oxidation/ssh/config";
pub const PURE_HOST_KEY_PATH: &str = "/etc/oxidation/ssh/host_key";

/// Which product this daemon instance serves. `Beta` is the
/// appliance side-by-side soak on 2222; `Pure` is the default SSH
/// server of Oxidation Pure on port 22 (no OpenSSH exists there).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Beta,
    Pure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BetaConfig {
    /// The single account that may authenticate. The daemon must run
    /// *as* this user (systemd `User=` drop-in written at opt-in);
    /// it refuses root and refuses any other uid. There is no setuid
    /// path and no PAM session in the beta — see docs/ssh-russh-beta.md.
    pub admin_user: String,
    pub host_key: PathBuf,
    /// Defaults to `~admin/.ssh/authorized_keys` when unset.
    pub authorized_keys: Option<PathBuf>,
    /// Optional bare-Ed25519 CA keys for certificate auth. Unset means
    /// certificates are refused.
    pub trusted_user_ca_keys: Option<PathBuf>,
    pub allow_pty: bool,
    pub auth_timeout_secs: u64,
    pub max_auth_attempts: usize,
    pub idle_timeout_secs: u64,
    pub max_session_secs: u64,
    pub profile: Profile,
    /// Append-only hash-chained audit log path. Unset in beta
    /// (stderr/journal only); Pure installs set it.
    pub audit_log: Option<PathBuf>,
    /// Native SFTP subsystem (Pure default; replaces OpenSSH's
    /// sftp-server binary). Can be disabled per install.
    pub sftp_enabled: bool,
    pub penalty_threshold: u32,
    pub penalty_subnet_threshold: u32,
    pub penalty_base_ban_secs: u64,
    pub penalty_max_ban_secs: u64,
    /// Privsep pre-auth worker account (`serve --privsep` monitor
    /// mode). Empty means auto: `oxidation-ssh` when it exists in
    /// /etc/passwd, else `nobody`. Never root, never the admin.
    pub privsep_worker_user: String,
    /// Require RFC 4252 signature evidence in worker auth claims.
    /// russh 0.67.1 does not expose the raw signature/session id to
    /// handlers yet, so enabling this today fails closed for every
    /// login; it is the beta gate switch for the upstream hook.
    pub privsep_require_signature: bool,
}

impl Default for BetaConfig {
    fn default() -> Self {
        Self {
            admin_user: String::new(),
            host_key: PathBuf::from(DEFAULT_HOST_KEY_PATH),
            authorized_keys: None,
            trusted_user_ca_keys: None,
            allow_pty: true,
            auth_timeout_secs: 30,
            max_auth_attempts: 3,
            idle_timeout_secs: 600,
            max_session_secs: 86_400,
            profile: Profile::Beta,
            audit_log: None,
            sftp_enabled: true,
            penalty_threshold: 5,
            penalty_subnet_threshold: 25,
            penalty_base_ban_secs: 60,
            penalty_max_ban_secs: 3600,
            privsep_worker_user: String::new(),
            privsep_require_signature: false,
        }
    }
}

pub fn valid_admin_user(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name != "root"
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

fn absolute_path(value: &str, key: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    if !path.is_absolute()
        || value.contains('\0')
        || path
            .components()
            .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(format!(
            "{key} must be an absolute path without .. : {value:?}"
        ));
    }
    Ok(path)
}

fn bounded_u64(
    value: &str,
    key: &str,
    range: std::ops::RangeInclusive<u64>,
) -> Result<u64, String> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| format!("{key} must be a number, got {value:?}"))?;
    if !range.contains(&parsed) {
        return Err(format!(
            "{key} must be in {}..={}, got {parsed}",
            range.start(),
            range.end()
        ));
    }
    Ok(parsed)
}

impl BetaConfig {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut config = BetaConfig::default();
        let mut seen: Vec<&str> = Vec::new();
        for (index, raw_line) in text.lines().enumerate() {
            let line_number = index + 1;
            if raw_line.len() > 1024 {
                return Err(format!("config line {line_number} too long"));
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("config line {line_number}: expected key=value"))?;
            let (key, value) = (key.trim(), value.trim());
            if seen.contains(&key) {
                return Err(format!("config line {line_number}: duplicate key {key:?}"));
            }
            seen.push(key);
            match key {
                "admin_user" => config.admin_user = value.to_string(),
                "host_key" => config.host_key = absolute_path(value, key)?,
                "authorized_keys" => config.authorized_keys = Some(absolute_path(value, key)?),
                "trusted_user_ca_keys" => {
                    config.trusted_user_ca_keys = Some(absolute_path(value, key)?)
                }
                "allow_pty" => {
                    config.allow_pty = match value {
                        "yes" | "true" => true,
                        "no" | "false" => false,
                        _ => return Err(format!("allow_pty must be yes/no, got {value:?}")),
                    }
                }
                "auth_timeout_secs" => config.auth_timeout_secs = bounded_u64(value, key, 5..=120)?,
                "max_auth_attempts" => {
                    config.max_auth_attempts =
                        usize::try_from(bounded_u64(value, key, 1..=6)?).unwrap_or(3)
                }
                "idle_timeout_secs" => {
                    config.idle_timeout_secs = bounded_u64(value, key, 60..=86_400)?
                }
                "max_session_secs" => {
                    config.max_session_secs = bounded_u64(value, key, 60..=604_800)?
                }
                "profile" => {
                    config.profile = match value {
                        "beta" => Profile::Beta,
                        "pure" => Profile::Pure,
                        _ => return Err(format!("profile must be beta/pure, got {value:?}")),
                    }
                }
                "audit_log" => config.audit_log = Some(absolute_path(value, key)?),
                "sftp_enabled" => {
                    config.sftp_enabled = match value {
                        "yes" | "true" => true,
                        "no" | "false" => false,
                        _ => return Err(format!("sftp_enabled must be yes/no, got {value:?}")),
                    }
                }
                "penalty_threshold" => {
                    config.penalty_threshold =
                        u32::try_from(bounded_u64(value, key, 1..=100)?).unwrap_or(5)
                }
                "penalty_subnet_threshold" => {
                    config.penalty_subnet_threshold =
                        u32::try_from(bounded_u64(value, key, 1..=10_000)?).unwrap_or(25)
                }
                "penalty_base_ban_secs" => {
                    config.penalty_base_ban_secs = bounded_u64(value, key, 1..=86_400)?
                }
                "penalty_max_ban_secs" => {
                    config.penalty_max_ban_secs = bounded_u64(value, key, 1..=604_800)?
                }
                "privsep_worker_user" => {
                    if !valid_admin_user(value) {
                        return Err(format!(
                            "privsep_worker_user must be a non-root account name, got {value:?}"
                        ));
                    }
                    config.privsep_worker_user = value.to_string();
                }
                "privsep_require_signature" => {
                    config.privsep_require_signature = match value {
                        "yes" | "true" => true,
                        "no" | "false" => false,
                        _ => {
                            return Err(format!(
                                "privsep_require_signature must be yes/no, got {value:?}"
                            ))
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "config line {line_number}: unknown key {other:?} (refusing to start)"
                    ));
                }
            }
        }
        if config.penalty_subnet_threshold < config.penalty_threshold {
            return Err("penalty_subnet_threshold must be >= penalty_threshold".into());
        }
        if config.penalty_base_ban_secs > config.penalty_max_ban_secs {
            return Err("penalty_base_ban_secs must be <= penalty_max_ban_secs".into());
        }
        if !config.privsep_worker_user.is_empty() && config.privsep_worker_user == config.admin_user
        {
            return Err(
                "privsep_worker_user must differ from admin_user (worker is pre-auth,                  admin is post-auth; one account would erase the split)"
                    .into(),
            );
        }
        if !valid_admin_user(&config.admin_user) {
            return Err(
                "admin_user is required, must be a non-root account name ([a-z_][a-z0-9_-]*)"
                    .into(),
            );
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_config_uses_safe_defaults() {
        let config = BetaConfig::parse("admin_user=chris\n").unwrap();
        assert_eq!(config.host_key, PathBuf::from(DEFAULT_HOST_KEY_PATH));
        assert_eq!(config.max_auth_attempts, 3);
        assert_eq!(config.auth_timeout_secs, 30);
        assert!(config.trusted_user_ca_keys.is_none());
    }

    #[test]
    fn unknown_duplicate_and_root_are_refused() {
        assert!(BetaConfig::parse("admin_user=chris\npassword_auth=yes\n").is_err());
        assert!(BetaConfig::parse("admin_user=chris\nadmin_user=other\n").is_err());
        assert!(BetaConfig::parse("admin_user=root\n").is_err());
        assert!(BetaConfig::parse("host_key=/tmp/k\n").is_err());
        assert!(BetaConfig::parse("admin_user=chris\nhost_key=relative/key\n").is_err());
        assert!(BetaConfig::parse("admin_user=chris\nhost_key=/etc/../etc/key\n").is_err());
        assert!(BetaConfig::parse("admin_user=chris\nmax_auth_attempts=99\n").is_err());
        assert!(BetaConfig::parse("admin_user=chris\nauth_timeout_secs=0\n").is_err());
        assert!(BetaConfig::parse("admin_user=Chris\n").is_err());
    }

    #[test]
    fn mutated_configs_never_panic() {
        let seed = "admin_user=chris\nallow_pty=no\nauth_timeout_secs=45\n";
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        for _ in 0..2000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut bytes = seed.as_bytes().to_vec();
            let index = (state as usize) % bytes.len();
            bytes[index] = (state % 128) as u8;
            if let Ok(text) = String::from_utf8(bytes) {
                let _ = BetaConfig::parse(&text);
            }
        }
    }
}
