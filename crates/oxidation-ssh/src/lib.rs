//! Oxidation SSH daemon support library.
//!
//! Two profiles share this code. The appliance *beta* profile is the
//! opt-in russh daemon on port 2222 beside OpenSSH on 22
//! (docs/ssh-russh-beta.md). The *Pure* profile is the product:
//! Oxidation Pure is a fully Rust userspace with no OpenSSH, so this
//! daemon is the default (and only) SSH server on port 22, with
//! per-source penalties, a hash-chained audit log and native SFTP.
//! Both are single-admin, Ed25519 key/certificate-only, and refuse
//! password, keyboard-interactive, agent, X11 and all forwarding.
//! See docs/pure-network-ssh.md for Pure gates and gaps.

#![forbid(unsafe_code)]

use std::{error::Error, fmt};

pub mod audit;
pub mod authorized;
pub mod beta_config;
pub mod caps;
pub mod penalty;
pub mod privsep;
pub mod privsep_ipc;
pub mod sandbox;
pub mod sftp;
mod sshd_config;
pub use sshd_config::{audit_sshd_config, render_sshd_config, AuditFinding};

pub const BANNER: &str =
    "Oxidation OS russh beta on port 2222. OpenSSH on port 22 is the supported login path.";

/// Pure profile banner: this daemon *is* the SSH server.
pub const PURE_BANNER: &str = "Oxidation Pure SSH. Key authentication only.";

/// Pure profile default port. Port 22 is only bindable in the Pure
/// profile; the beta profile keeps refusing it so the appliance
/// rollback path can never be shadowed by accident.
pub const PURE_PORT: u16 = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthPolicy {
    pub key_only: bool,
    pub password_auth: bool,
    pub keyboard_interactive: bool,
    pub max_auth_attempts: u8,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            key_only: true,
            password_auth: false,
            keyboard_interactive: false,
            max_auth_attempts: 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub auth_timeout_secs: u64,
    pub max_channels_per_session: usize,
    pub max_concurrent_sessions: usize,
    pub max_packet_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            auth_timeout_secs: 30,
            max_channels_per_session: 8,
            max_concurrent_sessions: 32,
            max_packet_bytes: 64 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmPolicy {
    pub kex: &'static [&'static str],
    pub ciphers: &'static [&'static str],
    pub host_keys: &'static [&'static str],
    pub public_keys: &'static [&'static str],
}

impl AlgorithmPolicy {
    pub const KEX: &'static [&'static str] = &["mlkem768x25519-sha256", "curve25519-sha256"];
    pub const CIPHERS: &'static [&'static str] =
        &["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"];
    /// Ed25519 only in the beta: host key, user keys and CA keys. RSA /
    /// ECDSA code is not even compiled in (see Cargo.toml features).
    pub const KEYS: &'static [&'static str] = &["ssh-ed25519"];
}

impl Default for AlgorithmPolicy {
    fn default() -> Self {
        Self {
            kex: Self::KEX,
            ciphers: Self::CIPHERS,
            host_keys: Self::KEYS,
            public_keys: Self::KEYS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPrototypeConfig {
    /// Beta bind address for `--listen` test mode. Port 22 is refused:
    /// OpenSSH owns it. Production binds via the systemd socket unit.
    pub bind_addr: String,
    pub auth: AuthPolicy,
    pub limits: Limits,
    pub algorithms: AlgorithmPolicy,
}

impl Default for SshPrototypeConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:2222".into(),
            auth: AuthPolicy::default(),
            limits: Limits::default(),
            algorithms: AlgorithmPolicy::default(),
        }
    }
}

impl SshPrototypeConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.auth.password_auth {
            return Err(ConfigError::PasswordAuthEnabled);
        }
        if !self.auth.key_only || self.auth.keyboard_interactive {
            return Err(ConfigError::NonKeyAuthEnabled);
        }
        // Compare numerically: ":022" is port 22 to a socket parser,
        // even though it is not the string "22".
        let bind_port = self
            .bind_addr
            .rsplit(':')
            .next()
            .and_then(|port| port.parse::<u16>().ok());
        if bind_port == Some(22) {
            return Err(ConfigError::ReservedBindPort);
        }
        if !(1..=6).contains(&self.auth.max_auth_attempts) {
            return Err(ConfigError::InvalidAuthAttempts);
        }
        if !(1..=120).contains(&self.limits.auth_timeout_secs) {
            return Err(ConfigError::InvalidAuthTimeout);
        }
        for (name, limit) in [
            (
                "max_channels_per_session",
                self.limits.max_channels_per_session,
            ),
            (
                "max_concurrent_sessions",
                self.limits.max_concurrent_sessions,
            ),
            ("max_packet_bytes", self.limits.max_packet_bytes),
        ] {
            if limit == 0 {
                return Err(ConfigError::ZeroLimit(name));
            }
        }
        for (name, configured, allowed) in [
            ("key exchange", self.algorithms.kex, AlgorithmPolicy::KEX),
            ("cipher", self.algorithms.ciphers, AlgorithmPolicy::CIPHERS),
            ("host key", self.algorithms.host_keys, AlgorithmPolicy::KEYS),
            (
                "public key",
                self.algorithms.public_keys,
                AlgorithmPolicy::KEYS,
            ),
        ] {
            if configured.is_empty() {
                return Err(ConfigError::EmptyAllowlist(name));
            }
            // Accept only the beta profile, excluding SHA-1, CBC, and 3DES.
            for &algorithm in configured {
                if !allowed.contains(&algorithm) {
                    return Err(ConfigError::UnsupportedAlgorithm(name, algorithm));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    PasswordAuthEnabled,
    NonKeyAuthEnabled,
    ReservedBindPort,
    InvalidAuthAttempts,
    InvalidAuthTimeout,
    ZeroLimit(&'static str),
    EmptyAllowlist(&'static str),
    UnsupportedAlgorithm(&'static str, &'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PasswordAuthEnabled => f.write_str("password authentication is disabled"),
            Self::NonKeyAuthEnabled => f.write_str("only public-key authentication is enabled"),
            Self::ReservedBindPort => f.write_str("port 22 is reserved for OpenSSH"),
            Self::InvalidAuthAttempts => f.write_str("max_auth_attempts must be in 1..=6"),
            Self::InvalidAuthTimeout => f.write_str("auth_timeout_secs must be in 1..=120"),
            Self::ZeroLimit(name) => write!(f, "{name} must be greater than zero"),
            Self::EmptyAllowlist(kind) => write!(f, "{kind} allowlist is empty"),
            Self::UnsupportedAlgorithm(kind, name) => {
                write!(f, "unsupported {kind} algorithm {name}")
            }
        }
    }
}

impl Error for ConfigError {}

pub mod russh {
    use super::AlgorithmPolicy;

    /// The pinned upstream library the beta daemon is built on.
    pub use ::russh as upstream;

    pub const BACKEND: &str = "russh";
    /// Exact pin; see Cargo.toml. Never float this.
    pub const PINNED_VERSION: &str = "0.67.1";

    pub fn preferred_algorithms() -> AlgorithmPolicy {
        AlgorithmPolicy::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_key_only() {
        let config = SshPrototypeConfig::default();
        assert_eq!(config.bind_addr, "127.0.0.1:2222");
        assert!(config.auth.key_only);
        assert!(!config.auth.password_auth);
        assert!(!config.auth.keyboard_interactive);
        assert_eq!(config.auth.max_auth_attempts, 3);
        assert_eq!(config.limits.auth_timeout_secs, 30);
        assert_eq!(config.validate(), Ok(()));
    }

    #[test]
    fn rejects_password_auth() {
        let mut config = SshPrototypeConfig::default();
        config.auth.password_auth = true;
        assert_eq!(config.validate(), Err(ConfigError::PasswordAuthEnabled));
    }

    #[test]
    fn rejects_non_key_auth_and_port_22() {
        let mut config = SshPrototypeConfig::default();
        config.auth.keyboard_interactive = true;
        assert_eq!(config.validate(), Err(ConfigError::NonKeyAuthEnabled));
        config.auth = AuthPolicy::default();
        config.bind_addr = "0.0.0.0:22".into();
        assert_eq!(config.validate(), Err(ConfigError::ReservedBindPort));
        for bind_addr in ["127.0.0.1:022", "[::1]:0022", "127.0.0.1:+22"] {
            config.bind_addr = bind_addr.into();
            assert_eq!(
                config.validate(),
                Err(ConfigError::ReservedBindPort),
                "{bind_addr}"
            );
        }
        for bind_addr in ["127.0.0.1:2222", "127.0.0.1:220", "[::1]:2222"] {
            config.bind_addr = bind_addr.into();
            assert_eq!(config.validate(), Ok(()), "{bind_addr}");
        }
    }

    #[test]
    fn rejects_invalid_limits() {
        let mut config = SshPrototypeConfig::default();
        for attempts in [0, 7] {
            config.auth.max_auth_attempts = attempts;
            assert_eq!(config.validate(), Err(ConfigError::InvalidAuthAttempts));
        }
        config.auth = AuthPolicy::default();
        for timeout in [0, 121] {
            config.limits.auth_timeout_secs = timeout;
            assert_eq!(config.validate(), Err(ConfigError::InvalidAuthTimeout));
        }
        for (limits, name) in [
            (
                Limits {
                    max_channels_per_session: 0,
                    ..Limits::default()
                },
                "max_channels_per_session",
            ),
            (
                Limits {
                    max_concurrent_sessions: 0,
                    ..Limits::default()
                },
                "max_concurrent_sessions",
            ),
            (
                Limits {
                    max_packet_bytes: 0,
                    ..Limits::default()
                },
                "max_packet_bytes",
            ),
        ] {
            config.limits = limits;
            assert_eq!(config.validate(), Err(ConfigError::ZeroLimit(name)));
        }
    }

    #[test]
    fn rejects_empty_and_legacy_algorithm_lists() {
        let mut config = SshPrototypeConfig::default();
        config.algorithms.kex = &[];
        assert_eq!(
            config.validate(),
            Err(ConfigError::EmptyAllowlist("key exchange"))
        );
        config.algorithms.kex = &["diffie-hellman-group1-sha1"];
        assert_eq!(
            config.validate(),
            Err(ConfigError::UnsupportedAlgorithm(
                "key exchange",
                "diffie-hellman-group1-sha1"
            ))
        );
        config.algorithms.kex = AlgorithmPolicy::KEX;
        config.algorithms.ciphers = &["3des-cbc"];
        assert_eq!(
            config.validate(),
            Err(ConfigError::UnsupportedAlgorithm("cipher", "3des-cbc"))
        );
        config.algorithms.ciphers = AlgorithmPolicy::CIPHERS;
        config.algorithms.host_keys = &["rsa-sha2-512"];
        assert_eq!(
            config.validate(),
            Err(ConfigError::UnsupportedAlgorithm(
                "host key",
                "rsa-sha2-512"
            ))
        );
        config.algorithms.host_keys = AlgorithmPolicy::KEYS;
        config.algorithms.public_keys = &["ssh-rsa"];
        assert_eq!(
            config.validate(),
            Err(ConfigError::UnsupportedAlgorithm("public key", "ssh-rsa"))
        );
    }

    #[test]
    fn allowlists_exclude_legacy_algorithms() {
        let policy = AlgorithmPolicy::default();
        for algorithm in policy
            .kex
            .iter()
            .chain(policy.ciphers)
            .chain(policy.host_keys)
            .chain(policy.public_keys)
        {
            assert_ne!(*algorithm, "ssh-rsa");
            for legacy in ["sha1", "cbc", "3des"] {
                assert!(!algorithm.contains(legacy), "{algorithm}");
            }
        }
    }
}
