use std::{collections::BTreeMap, fmt::Write};

use crate::{AlgorithmPolicy, AuthPolicy, Limits};

fn algorithm_directives(policy: &AlgorithmPolicy) -> [(&'static str, &[&'static str]); 4] {
    [
        ("KexAlgorithms", policy.kex),
        ("Ciphers", policy.ciphers),
        ("HostKeyAlgorithms", policy.host_keys),
        ("PubkeyAcceptedAlgorithms", policy.public_keys),
    ]
}

/// Renders an OpenSSH reference snippet from the supplied policy values.
pub fn render_sshd_config(
    auth: &AuthPolicy,
    limits: &Limits,
    algorithms: &AlgorithmPolicy,
) -> String {
    let yes_no = |enabled| if enabled { "yes" } else { "no" };
    let mut snippet = format!(
        "# Generated reference for the Oxidation OS SSH evaluation. Not applied automatically.\n\
         PasswordAuthentication {}\n\
         KbdInteractiveAuthentication {}\n\
         PubkeyAuthentication yes\n\
         MaxAuthTries {}\n\
         LoginGraceTime {}\n\
         MaxSessions {}\n",
        yes_no(auth.password_auth),
        yes_no(auth.keyboard_interactive),
        auth.max_auth_attempts,
        limits.auth_timeout_secs,
        limits.max_channels_per_session,
    );
    for (directive, allowed) in algorithm_directives(algorithms) {
        writeln!(snippet, "{directive} {}", allowed.join(",")).expect("writing to a String");
    }
    snippet
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFinding {
    pub directive: &'static str,
    pub expected: String,
    pub actual: String,
}

/// Audits the first explicit global value of each supported OpenSSH directive.
///
/// Stops at the first Match block and does not expand Include directives or
/// resolve OpenSSH defaults. Algorithm lists must be explicit allowlist subsets.
pub fn audit_sshd_config(
    config: &str,
    auth: &AuthPolicy,
    algorithms: &AlgorithmPolicy,
) -> Vec<AuditFinding> {
    let values = global_values(config);
    let value = |directive: &str| values.get(&directive.to_ascii_lowercase()).copied();
    let mut findings = Vec::new();
    let mut report = |directive, expected, actual: &str| {
        findings.push(AuditFinding {
            directive,
            expected,
            actual: actual.into(),
        });
    };

    for (directive, allowed) in [
        ("PasswordAuthentication", auth.password_auth),
        ("KbdInteractiveAuthentication", auth.keyboard_interactive),
    ] {
        if let Some(actual) = value(directive).filter(|v| !allowed && v.eq_ignore_ascii_case("yes"))
        {
            report(directive, "no".into(), actual);
        }
    }
    if let Some(actual) = value("MaxAuthTries").filter(|v| {
        v.parse::<u64>()
            .is_ok_and(|attempts| attempts > u64::from(auth.max_auth_attempts))
    }) {
        report(
            "MaxAuthTries",
            format!("<= {}", auth.max_auth_attempts),
            actual,
        );
    }
    for (directive, allowed) in algorithm_directives(algorithms) {
        let actual = value(directive);
        if !actual.is_some_and(|list| {
            list.split(',')
                .all(|algorithm| !algorithm.is_empty() && allowed.contains(&algorithm))
        }) {
            report(directive, allowed.join(","), actual.unwrap_or("<missing>"));
        }
    }
    if let Some(actual) = value("PermitRootLogin").filter(|v| v.eq_ignore_ascii_case("yes")) {
        report("PermitRootLogin", "a value other than yes".into(), actual);
    }
    findings
}

fn global_values(config: &str) -> BTreeMap<String, &str> {
    let mut values = BTreeMap::new();
    for line in config.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let end = line.find(|c: char| c.is_ascii_whitespace() || c == '=');
        let (keyword, value) = line.split_at(end.unwrap_or(line.len()));
        // OpenSSH accepts a quoted keyword ("PasswordAuthentication" yes);
        // normalize it away so lookup and alias handling see the directive.
        let keyword = keyword
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(keyword);
        let mut keyword = keyword.to_ascii_lowercase();
        match keyword.as_str() {
            "match" => break,
            "challengeresponseauthentication" => keyword = "kbdinteractiveauthentication".into(),
            "pubkeyacceptedkeytypes" => keyword = "pubkeyacceptedalgorithms".into(),
            _ => {}
        }
        let value = value.trim_start();
        let value = value.strip_prefix('=').unwrap_or(value).trim();
        let value = value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(value);
        values.entry(keyword).or_insert(value);
    }
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_default_reference() {
        let snippet = render_sshd_config(
            &AuthPolicy::default(),
            &Limits::default(),
            &AlgorithmPolicy::default(),
        );
        assert_eq!(
            snippet,
            "# Generated reference for the Oxidation OS SSH evaluation. Not applied automatically.\n\
             PasswordAuthentication no\n\
             KbdInteractiveAuthentication no\n\
             PubkeyAuthentication yes\n\
             MaxAuthTries 3\n\
             LoginGraceTime 30\n\
             MaxSessions 8\n\
             KexAlgorithms curve25519-sha256,mlkem768x25519-sha256\n\
             Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n\
             HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256\n\
             PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256\n"
        );
    }

    #[test]
    fn renders_supplied_policy() {
        let auth = AuthPolicy {
            key_only: false,
            password_auth: true,
            keyboard_interactive: true,
            max_auth_attempts: 2,
        };
        let limits = Limits {
            auth_timeout_secs: 15,
            max_channels_per_session: 4,
            ..Limits::default()
        };
        let algorithms = AlgorithmPolicy {
            kex: &["curve25519-sha256"],
            ..AlgorithmPolicy::default()
        };
        let snippet = render_sshd_config(&auth, &limits, &algorithms);
        for line in [
            "PasswordAuthentication yes",
            "KbdInteractiveAuthentication yes",
            "PubkeyAuthentication yes",
            "MaxAuthTries 2",
            "LoginGraceTime 15",
            "MaxSessions 4",
            "KexAlgorithms curve25519-sha256",
        ] {
            assert!(snippet.lines().any(|actual| actual == line), "{line}");
        }
        assert!(audit_sshd_config(&snippet, &auth, &algorithms).is_empty());
    }

    #[test]
    fn audits_clean_global_values() {
        let config = r#"
            # PasswordAuthentication yes
            PASSWORDauthentication   = no   # trailing comment
            PasswordAuthentication yes
            ChallengeResponseAuthentication "no"
            KbdInteractiveAuthentication yes
            MaxAuthTries=2
            MaxAuthTries 9
            KexAlgorithms curve25519-sha256
            Ciphers   aes256-gcm@openssh.com
            HostKeyAlgorithms rsa-sha2-256,ssh-ed25519
            PubkeyAcceptedKeyTypes ssh-ed25519
            PubkeyAcceptedAlgorithms ssh-rsa
            PermitRootLogin prohibit-password
            Match User root
                PermitRootLogin yes
        "#;
        assert!(
            audit_sshd_config(config, &AuthPolicy::default(), &AlgorithmPolicy::default())
                .is_empty()
        );
    }

    #[test]
    fn audits_quoted_directive_names() {
        let config = "\"PasswordAuthentication\" yes\n\
                      \"ChallengeResponseAuthentication\"=yes\n\
                      \"PermitRootLogin\" yes\n";
        let findings =
            audit_sshd_config(config, &AuthPolicy::default(), &AlgorithmPolicy::default());
        let directives: Vec<_> = findings.iter().map(|f| f.directive).collect();
        assert!(
            directives.contains(&"PasswordAuthentication"),
            "{findings:?}"
        );
        assert!(
            directives.contains(&"KbdInteractiveAuthentication"),
            "{findings:?}"
        );
        assert!(directives.contains(&"PermitRootLogin"), "{findings:?}");
        // A quoted Match still ends the global section.
        let config = "\"Match\" User root\nPasswordAuthentication yes\n";
        let findings =
            audit_sshd_config(config, &AuthPolicy::default(), &AlgorithmPolicy::default());
        assert!(
            !findings
                .iter()
                .any(|f| f.directive == "PasswordAuthentication"),
            "{findings:?}"
        );
    }

    #[test]
    fn audits_dirty_and_missing_values() {
        let config = "
            PasswordAuthentication yes
            PasswordAuthentication no
            KbdInteractiveAuthentication yes
            MaxAuthTries 300
            KexAlgorithms +curve25519-sha256
            Ciphers aes256-gcm@openssh.com,3des-cbc
            HostKeyAlgorithms
            PermitRootLogin yes
        ";
        let findings =
            audit_sshd_config(config, &AuthPolicy::default(), &AlgorithmPolicy::default());
        assert_eq!(
            findings
                .iter()
                .map(|f| (f.directive, f.expected.as_str(), f.actual.as_str()))
                .collect::<Vec<_>>(),
            [
                ("PasswordAuthentication", "no", "yes"),
                ("KbdInteractiveAuthentication", "no", "yes"),
                ("MaxAuthTries", "<= 3", "300"),
                (
                    "KexAlgorithms",
                    "curve25519-sha256,mlkem768x25519-sha256",
                    "+curve25519-sha256"
                ),
                (
                    "Ciphers",
                    "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                    "aes256-gcm@openssh.com,3des-cbc"
                ),
                (
                    "HostKeyAlgorithms",
                    "ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
                    ""
                ),
                (
                    "PubkeyAcceptedAlgorithms",
                    "ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
                    "<missing>"
                ),
                ("PermitRootLogin", "a value other than yes", "yes"),
            ]
        );
    }
}
