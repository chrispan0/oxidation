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
        || contains_crypt_prefix(key)
    {
        return false;
    }
    let mut fields = key.split_ascii_whitespace();
    let (Some(kind), Some(blob)) = (fields.next(), fields.next()) else {
        return false;
    };
    KEY_KINDS.contains(&kind)
        && ((example && blob == PLACEHOLDER_KEY_BLOB) || key_blob_ok(kind, blob))
}

/// EL crypto policies (DEFAULT) make sshd refuse shorter RSA keys. SSH
/// remains key-only even when the admin gets a password for sudo.
pub(crate) const MIN_RSA_BITS: usize = 2048;

/// Standard base64 (OpenSSH key data), padding optional but never more
/// than the encoding needs.
fn base64_decode(data: &str) -> Option<Vec<u8>> {
    let unpadded = data.trim_end_matches('=');
    let padded = data.len() != unpadded.len();
    if unpadded.is_empty()
        || data.len() - unpadded.len() > 2
        || (padded && !data.len().is_multiple_of(4))
        || unpadded.len() % 4 == 1
    {
        return None;
    }
    let mut out = Vec::with_capacity(unpadded.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for byte in unpadded.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// One SSH wire-format string (u32 big-endian length + bytes).
fn take_string<'a>(blob: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = blob.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    if rest.len() < len {
        return None;
    }
    let (field, rest) = rest.split_at(len);
    *blob = rest;
    Some(field)
}

/// Significant bits of a non-negative SSH mpint; `None` if empty/negative/zero.
fn mpint_bits(value: &[u8]) -> Option<usize> {
    if value.first().is_none_or(|&b| b & 0x80 != 0) {
        return None;
    }
    let first = value.iter().position(|&b| b != 0)?;
    let significant = &value[first..];
    Some(significant.len() * 8 - significant[0].leading_zeros() as usize)
}

/// Decoded key data must carry the declared type, exactly the algorithm's
/// fields and nothing after them: sshd silently ignores a key whose blob
/// does not match its type, which would be an unusable login.
fn key_blob_ok(kind: &str, blob: &str) -> bool {
    let Some(data) = base64_decode(blob) else {
        return false;
    };
    let mut rest = data.as_slice();
    if take_string(&mut rest) != Some(kind.as_bytes()) {
        return false;
    }
    let fields_ok = match kind {
        "ssh-ed25519" => take_string(&mut rest).is_some_and(|pk| pk.len() == 32),
        "sk-ssh-ed25519@openssh.com" => {
            take_string(&mut rest).is_some_and(|pk| pk.len() == 32)
                && take_string(&mut rest).is_some_and(|application| !application.is_empty())
        }
        "ssh-rsa" => {
            take_string(&mut rest).and_then(mpint_bits).is_some()
                && take_string(&mut rest)
                    .and_then(mpint_bits)
                    .is_some_and(|bits| bits >= MIN_RSA_BITS)
        }
        _ => [
            ("ecdsa-sha2-nistp256", "nistp256", 65),
            ("ecdsa-sha2-nistp384", "nistp384", 97),
            ("ecdsa-sha2-nistp521", "nistp521", 133),
        ]
        .iter()
        .find(|(name, ..)| *name == kind)
        .is_some_and(|(_, curve, point_len)| {
            take_string(&mut rest) == Some(curve.as_bytes())
                // Uncompressed point: 0x04 || X || Y.
                && take_string(&mut rest)
                    .is_some_and(|q| q.len() == *point_len && q[0] == 0x04)
        }),
    };
    fields_ok && rest.is_empty()
}

pub(crate) fn is_placeholder_key(key: &str) -> bool {
    key.split_ascii_whitespace().nth(1) == Some(PLACEHOLDER_KEY_BLOB)
}

/// A pasted hash must not be echoed as a different field (e.g. a key comment).
/// This is a disclosure guard, not a substitute for valid_password_hash.
pub(crate) fn contains_crypt_prefix(value: &str) -> bool {
    ["$5$", "$6$", "$y$", "$2b$", "$2y$"]
        .iter()
        .any(|prefix| value.contains(prefix))
}

/// Exact crypt(3) output shape per scheme: sha256crypt `$5$` and
/// sha512crypt `$6$` (optional `rounds=N`, salt up to 16, 43/86-char
/// digest), yescrypt `$y$params$salt$` + 43, bcrypt `$2b$`/`$2y$` cost
/// 04..=31 + 53. A truncated or shell-mangled hash (`"$6$..."` expanded
/// in double quotes) can never match a password, so it is refused rather
/// than installed as a silent lockout. Locked/empty markers, plaintext,
/// weak schemes ($1$, DES) and any metacharacter are refused too.
pub(crate) fn valid_password_hash(h: &str) -> bool {
    let crypt64 = |s: &str, len: std::ops::RangeInclusive<usize>| {
        len.contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/'))
    };
    let Some(rest) = h.strip_prefix('$') else {
        return false;
    };
    // At most four fields. A fifth always fails, even on a long run of '$'.
    let fields: Vec<&str> = rest.splitn(5, '$').collect();
    match fields.as_slice() {
        [id @ ("5" | "6"), rest @ ..] => {
            let (salt, digest) = match rest {
                [rounds, salt, digest]
                    if rounds.strip_prefix("rounds=").is_some_and(|n| {
                        // crypt(5): 1000..=999999999, no leading zero or sign.
                        (4..=9).contains(&n.len())
                            && !n.starts_with('0')
                            && n.bytes().all(|b| b.is_ascii_digit())
                    }) =>
                {
                    (salt, digest)
                }
                [salt, digest] => (salt, digest),
                _ => return false,
            };
            let digest_len = if *id == "5" { 43 } else { 86 };
            crypt64(salt, 1..=16) && crypt64(digest, digest_len..=digest_len)
        }
        ["y", params, salt, digest] => {
            crypt64(params, 1..=64) && crypt64(salt, 1..=86) && crypt64(digest, 43..=43)
        }
        ["2b" | "2y", cost, digest] => {
            cost.len() == 2
                && cost.bytes().all(|b| b.is_ascii_digit())
                && cost.parse::<u8>().is_ok_and(|c| (4..=31).contains(&c))
                && crypt64(digest, 53..=53)
        }
        _ => false,
    }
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

/// Throwaway public keys (generated locally with `ssh-keygen`, private
/// halves discarded) and a real `mkpasswd -m sha-512` hash of "test", so
/// tests exercise real wire formats instead of hand-made shapes.
#[cfg(test)]
pub(crate) mod fixtures {
    pub(crate) const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9G9SSxi7XNkEzhCLwHUwyRTFdtHV3o5M9InGQ24GaH test@example";
    pub(crate) const RSA_2048: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDYTx5JNCafVw5/q7gw/291mn0+en3IyzJPZOvInHAHeI+4SvS9jGwC6FJ2pZTf1mSFn0vDg1IBNBdQCXjEWf4dltVNUql8L9uWgoZSjAas6MWCZoIvFUO69L4P3K1591nyNwuBrhQYpePYy46IxhWQiu5/TZKowPfhv6D1HikIVXvJv+S3tWxlv/ORXfJg1KLVEisENPsXQSxcK7SJCVoB6a4xWDeunPubVf3O1Qc4EV5VAqP6+DZqlRRigA1C6gQR1pDdBhQf+Kc29777gGNUWscV7EMYU7RXWYqgDVOCuv+net89BvoripsPywI0Xhw0OPrTGxo0/lZA3PCkvny7 test@example";
    pub(crate) const RSA_1024: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCsLS03F0zV44HuGqxeGbBghdFubaYiCG9DbqzDIA54VtpfDmHIHlZUebif6iKNFg4F9FsDiDsCamKOK8fGxP0cGnsicJrcz9W1JFY6U/kx3p2n8/OH0Vuqgg01WSAbpud2QzVue6b4Anh8YHodqp5lbuQRlDWUFqLKXFGwBPX0Mw== test@example";
    pub(crate) const ECDSA_256: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPATMCUH6JG96jyhTyV/qFeqKTVaeX0Ir6Ypug5T3OqxHL+J4BhtK9xQbj7FX2UFV46Uy8tL4ZrrKxMIUqhf7ys= test@example";
    pub(crate) const ECDSA_384: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBEMobpD1P5kZ6YofPO69egK76AM7exvd7mj9RvyRqE3W1xg8UGxjHsFFl2GmMvPNAxnwkDg1m/x2slwz9IqdDLuFePPx36UqUMt9XMXf783AO9PKOIL+uGuSv+Tkxe831w== test@example";
    pub(crate) const ECDSA_521: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAENMXOq6UDylw+NYqUKHY0y1hswwWir4wa5Ys5ijsdtMqQs/WGBqmp/9WZvOIc1kqrm60wYc5ovTB79k/fxwSgjegDqJz6W2FPsYtgLW95piopoVCctjwEulUfRu9xYOcIoQIDNHb39mtUu1YP+8HSBzqj5jNA9qgWT1tnSkv4VdaVddA== test@example";
    pub(crate) const HASH: &str = "$6$saltsalt$JcVDtuB6d1BHhCd5RPBh8g8xX/1CbY8EU2PN0MTaj2/Mypw4P./C6dN4j0HALhzBDTocyW1Jm.gYaTPjFGCV40";
    /// Base64 key data of `ED25519` alone (no type, no comment).
    pub(crate) const ED25519_BLOB: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIH9G9SSxi7XNkEzhCLwHUwyRTFdtHV3o5M9InGQ24GaH";
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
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
        for ok in [ED25519, RSA_2048, ECDSA_256, ECDSA_384, ECDSA_521] {
            assert!(valid_ssh_key(ok, false), "{ok}");
            // The comment is optional; the key data alone is enough.
            let bare: Vec<&str> = ok.split_ascii_whitespace().take(2).collect();
            assert!(valid_ssh_key(&bare.join(" "), false), "{ok}");
        }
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
            // Base64-shaped but not a key: what earlier waves accepted.
            "ssh-ed25519 AAAA admin",
            "ssh-ed25519 AAAAC3Nza+/= admin@example",
        ] {
            assert!(!valid_ssh_key(bad, false), "{bad:?}");
        }
        assert!(!valid_ssh_key(
            &format!("ssh-rsa {}", "A".repeat(MAX_SSH_KEY_LEN)),
            false
        ));
    }

    #[test]
    fn ssh_key_data_must_match_type_and_strength() {
        // RSA below 2048 bits is refused (EL crypto policy would reject it).
        assert!(!valid_ssh_key(RSA_1024, false));
        // Declared type must match the type inside the key data.
        let relabelled = format!("ssh-rsa {ED25519_BLOB} x");
        assert!(!valid_ssh_key(&relabelled, false));
        let relabelled = ECDSA_256.replacen("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", 1);
        assert!(!valid_ssh_key(&relabelled, false));
        // Truncated, extended, over-padded or mis-padded data is refused.
        let truncated = &ED25519_BLOB[..ED25519_BLOB.len() - 4];
        let extended = format!("{}AAAA", ED25519_BLOB);
        for blob in [truncated, &extended, &format!("{ED25519_BLOB}=")] {
            assert!(
                !valid_ssh_key(&format!("ssh-ed25519 {blob}"), false),
                "{blob}"
            );
        }
        let unpadded = ECDSA_256.replacen("ys= ", "ys ", 1);
        assert!(valid_ssh_key(&unpadded, false), "padding is optional");
        assert!(base64_decode("A").is_none() && base64_decode("QQ=").is_none());
        assert_eq!(base64_decode("QUJD").as_deref(), Some(&b"ABC"[..]));
        assert_eq!(base64_decode("QQ==").as_deref(), Some(&b"A"[..]));
        assert_eq!(mpint_bits(&[0x00, 0x80, 0x00]), Some(16));
        assert_eq!(mpint_bits(&[0x01]), Some(1));
        for bad in [&[][..], &[0x80], &[0x00, 0x00]] {
            assert_eq!(mpint_bits(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn password_hash_shape() {
        for ok in [
            HASH,
            // Real mkpasswd output for each supported scheme.
            "$6$rounds=5000$saltsalt$JcVDtuB6d1BHhCd5RPBh8g8xX/1CbY8EU2PN0MTaj2/Mypw4P./C6dN4j0HALhzBDTocyW1Jm.gYaTPjFGCV40",
            "$5$saltsalt$q6kNPzk9GPb3dpYKO2TUS45z2kiVxsUVz7eWVJcih.0",
            "$5$rounds=5000$saltsalt$q6kNPzk9GPb3dpYKO2TUS45z2kiVxsUVz7eWVJcih.0",
            "$y$j9T$S30iGSesLzNvUARcq7Z5i0$Si53VGtx1ri3prW4cqDmbA4JRuMN9WJZUkuu30A8Oq7",
            "$2b$05$K6JGadLmjyXxc3TSqKqTKes7Mq4C3ls.PWbWmvo3pCGABdgMM2G06",
        ] {
            assert!(valid_password_hash(ok), "{ok}");
        }
        let truncated = &HASH[..HASH.len() - 1];
        // What `echo "$6$saltsalt$..."` leaves after shell expansion.
        let mangled = HASH.replacen("$6$saltsalt", "", 1);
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
            "$6$saltsalt$abcdefghijklmnopqrstuvwxyz",
            truncated,
            &mangled,
            &format!("{HASH}x"),
            &HASH.replacen("saltsalt", "saltsaltsaltsalts", 1),
            &HASH.replacen("$6$", "$6$rounds=$", 1),
            "$2b$03$K6JGadLmjyXxc3TSqKqTKes7Mq4C3ls.PWbWmvo3pCGABdgMM2G06",
            "$2a$05$K6JGadLmjyXxc3TSqKqTKes7Mq4C3ls.PWbWmvo3pCGABdgMM2G06",
            "$y$j9T$S30iGSesLzNvUARcq7Z5i0$Si53VGtx1ri3prW4cqDmbA4JRuMN9WJZUkuu30A8Oq",
        ] {
            assert!(!valid_password_hash(bad), "{bad:?}");
        }
    }

    #[test]
    fn crypt_parameters_are_canonical_decimal() {
        for rounds in ["1000", "999999999"] {
            assert!(valid_password_hash(&HASH.replacen(
                "$6$",
                &format!("$6$rounds={rounds}$"),
                1
            )));
        }
        for rounds in ["0", "999", "01000", "+1000", "1000000000", "1000 --lock"] {
            assert!(!valid_password_hash(&HASH.replacen(
                "$6$",
                &format!("$6$rounds={rounds}$"),
                1
            )));
        }
        let bcrypt = "$2y$05$K6JGadLmjyXxc3TSqKqTKes7Mq4C3ls.PWbWmvo3pCGABdgMM2G06";
        assert!(valid_password_hash(bcrypt));
        assert!(!valid_password_hash(&bcrypt.replace("$05$", "$+5$")));
    }

    #[test]
    fn crypt_fields_cannot_carry_kickstart_syntax() {
        // Keep a real digest and legal field lengths so only the alphabet can reject these.
        for salt in [
            "x --lock",
            "x\t--uid=0",
            "x\n%post",
            "x\rrootpw",
            "x\0",
            "x\"",
            "x'",
            "x\\",
            "x#",
            "x;",
            "x:",
            "x$",
            "x@@DISK@@",
            "x\u{2028}",
            "x\u{a0}",
            "x$(id)",
        ] {
            assert!(!valid_password_hash(&HASH.replace("saltsalt", salt)));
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
