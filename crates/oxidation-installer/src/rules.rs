//! Shared field rules. Every surface (answer file, `--interactive`, TUI,
//! GUI, Kickstart rendering, exec plan) reaches these through
//! `crate::validate`, so no surface can accept what another rejects.
//!
//! timezone/locale/ssh-key rules deliberately mirror
//! `oxidation-firstboot` (separate crate, no shared dependency): a value
//! the installer accepts must also be accepted at first boot.

pub(crate) const MAX_SSH_KEYS: usize = 16;
pub(crate) const MAX_SSH_KEY_LEN: usize = 2048;
pub(crate) const MAX_DNS: usize = 8;
/// The example answer file ships this blob; only the example may render.
pub(crate) const PLACEHOLDER_KEY_BLOB: &str = "AAAA...REPLACE-ME";

const KEY_KINDS: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
];

pub(crate) fn valid_timezone(v: &str) -> bool {
    v == "UTC"
        || (v.contains('/')
            && v.split('/').all(|part| {
                part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'+'))
            }))
}

pub(crate) fn valid_locale(v: &str) -> bool {
    matches!(v, "C.UTF-8" | "POSIX")
        || v.strip_suffix(".UTF-8").is_some_and(|name| {
            matches!(
                name.as_bytes(),
                [b'a'..=b'z', b'a'..=b'z', b'_', b'A'..=b'Z', b'A'..=b'Z']
            )
        })
}

/// `example = true` additionally lets the shipped placeholder blob through;
/// only the explicit example path (`--kickstart` alone, `--dry-run`,
/// `--tui-frame`) may pass it. Every real surface passes `false`.
pub(crate) fn valid_ssh_key(key: &str, example: bool) -> bool {
    if key.len() > MAX_SSH_KEY_LEN
        || key.chars().any(char::is_control)
        || key.contains(['"', '\\'])
        || key.contains("@@")
    {
        return false;
    }
    let mut fields = key.split_ascii_whitespace();
    let (Some(kind), Some(blob)) = (fields.next(), fields.next()) else {
        return false;
    };
    let unpadded = blob.trim_end_matches('=');
    KEY_KINDS.contains(&kind)
        && ((example && blob == PLACEHOLDER_KEY_BLOB)
            || (!unpadded.is_empty()
                && blob.len() - unpadded.len() <= 2
                && unpadded
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))))
}

pub(crate) fn is_placeholder_key(key: &str) -> bool {
    key.split_ascii_whitespace().nth(1) == Some(PLACEHOLDER_KEY_BLOB)
}

/// crypt(3) shape: `$id$[params$]salt$hash`. Rejects locked/empty markers,
/// plaintext, and anything with whitespace or shell/Kickstart metacharacters.
pub(crate) fn valid_password_hash(h: &str) -> bool {
    let Some(rest) = h.strip_prefix('$') else {
        return false;
    };
    let mut parts = rest.split('$');
    let id = parts.next().unwrap_or_default();
    let fields: Vec<&str> = parts.collect();
    matches!(id, "5" | "6" | "y" | "2b" | "2y")
        && fields.len() >= 2
        && fields.iter().all(|f| !f.is_empty())
        && (20..=256).contains(&h.len())
        && h.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'$' | b',' | b'=' | b'+' | b'-')
        })
}

fn token(value: &str, punctuation: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && !value.contains("@@")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || punctuation.contains(c))
}

/// Whole-disk node name after `/dev/`, restricted to what Kickstart,
/// the exec plan and the TUI all accept.
pub(crate) fn valid_disk_name(disk: &str) -> bool {
    disk.strip_prefix("/dev/")
        .is_some_and(|name| token(name, "_-") && !crate::is_partition_name(name))
}

pub(crate) fn valid_image_chars(image: &str) -> bool {
    token(image, "/._-:@")
}

/// A sha256 digest: exactly 64 lowercase hex digits (`sha256sum` output).
pub(crate) fn sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A tag (`name:tag`; a registry port alone does not count) or sha256 digest.
pub(crate) fn image_has_pin(image: &str) -> bool {
    if let Some((name, digest)) = image.split_once('@') {
        return !name.is_empty() && digest.strip_prefix("sha256:").is_some_and(sha256_hex);
    }
    image.rsplit('/').next().is_some_and(|name| {
        name.split_once(':')
            .is_some_and(|(name, tag)| !name.is_empty() && !tag.is_empty() && !tag.contains(':'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timezone_locale_match_firstboot_rules() {
        for ok in [
            "UTC",
            "America/Toronto",
            "America/Argentina/Buenos_Aires",
            "Etc/GMT+5",
        ] {
            assert!(valid_timezone(ok), "{ok}");
        }
        for bad in [
            "",
            "Mars",
            "../x/y",
            "/etc/x",
            "a/b c",
            "Area//City",
            "a/1b",
            "Europe/Paris\n",
        ] {
            assert!(!valid_timezone(bad), "{bad:?}");
        }
        // Edge cases pinned against oxidation-firstboot's identical validators.
        for ok in ["Etc/GMT+5", "A/B", "Etc/GMT-14"] {
            assert!(valid_timezone(ok), "{ok}");
        }
        for bad in ["A", "utc", "UTC/", "/UTC", "Etc/+5", "a/b/", "Etc/GMT 5"] {
            assert!(!valid_timezone(bad), "{bad:?}");
        }
        for bad in [
            "c.utf-8",
            "posix",
            "C",
            "C.UTF-8 ",
            "en_US.utf8",
            "eng_US.UTF-8",
            "en_USA.UTF-8",
            "en-US.UTF-8",
            ".UTF-8",
        ] {
            assert!(!valid_locale(bad), "{bad:?}");
        }
        for ok in ["en_US.UTF-8", "C.UTF-8", "POSIX"] {
            assert!(valid_locale(ok), "{ok}");
        }
        for bad in [
            "",
            "en_US",
            "en_US.UTF-8 x",
            "EN_us.UTF-8",
            "en_US.ISO-8859-1",
        ] {
            assert!(!valid_locale(bad), "{bad:?}");
        }
    }

    #[test]
    fn ssh_key_shape() {
        assert!(valid_ssh_key(
            "ssh-ed25519 AAAAC3Nza+/= admin@example",
            false
        ));
        let placeholder = "ssh-ed25519 AAAA...REPLACE-ME admin@example";
        assert!(!valid_ssh_key(placeholder, false) && valid_ssh_key(placeholder, true));
        assert!(is_placeholder_key(placeholder));
        for bad in [
            "ssh-ed25519",
            "ssh-dsa AAAA",
            "ssh-rsa not*base64",
            "ssh-rsa AAAA===",
            "ssh-rsa AAAA \"x",
            "ssh-rsa AAAA c\\",
            "ssh-rsa AAAA\n%post",
            "ssh-rsa AAAA @@X@@",
        ] {
            assert!(!valid_ssh_key(bad, false), "{bad:?}");
        }
        assert!(!valid_ssh_key(
            &format!("ssh-rsa {}", "A".repeat(MAX_SSH_KEY_LEN)),
            false
        ));
    }

    #[test]
    fn password_hash_shape() {
        for ok in [
            "$6$saltsalt$abcdefghijklmnopqrstuvwxyz0123456789",
            "$y$j9T$saltsalt$abcdefghijklmnopqrstuvwxyz",
            "$6$rounds=5000$saltsalt$abcdefghijklmnopqrstu",
        ] {
            assert!(valid_password_hash(ok), "{ok}");
        }
        for bad in [
            "",
            "$",
            "$6$",
            "$6$secret",
            "hunter2",
            "!",
            "*",
            "$1$saltsalt$abcdefghijklmnopqrst",
            "$6$salt salt$abcdefghijklmnopqrstuv",
            "$6$saltsalt$abcdefghijklmnop\n$x",
            "$6$$abcdefghijklmnopqrstuvwxyz",
        ] {
            assert!(!valid_password_hash(bad), "{bad:?}");
        }
    }

    #[test]
    fn disk_and_image_shape() {
        assert!(valid_disk_name("/dev/vda") && valid_disk_name("/dev/nvme0n1"));
        for bad in [
            "/dev/",
            "/dev/vda1",
            "/dev/vda;x",
            "/dev/a b",
            "/dev/../x",
            "vda",
            "/dev/a/b",
            "/dev/vda\n",
        ] {
            assert!(!valid_disk_name(bad), "{bad:?}");
        }
        assert!(
            image_has_pin("reg.example:5000/os:1")
                && image_has_pin(&format!("a/b@sha256:{}", "ab".repeat(32)))
        );
        let digest = |hex: &str| format!("a/b@sha256:{hex}");
        for bad in [
            "os".to_string(),
            "reg.example:5000/os".into(),
            "a:".into(),
            "a@sha256:".into(),
            "a:b:c".into(),
            digest("ab12"),
            digest(&"a".repeat(63)),
            digest(&"a".repeat(65)),
            digest(&"A".repeat(64)),
            digest(&"g".repeat(64)),
            format!("@sha256:{}", "a".repeat(64)),
        ] {
            assert!(!image_has_pin(&bad), "{bad:?}");
        }
        assert!(valid_image_chars("ghcr.io/x/y:1") && !valid_image_chars("a b:1"));
    }
}
