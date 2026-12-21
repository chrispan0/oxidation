//! Bearer-token authentication for oxidation-web.
//!
//! The token comes from `--token-file`, `$OXIDATION_WEB_TOKEN_FILE`,
//! `$OXIDATION_WEB_TOKEN`, or a systemd credential named
//! `oxidation-web-token` in `$CREDENTIALS_DIRECTORY`, in that order.
//! It is never logged, never echoed in errors, and its `Debug` output
//! is redacted. Comparisons are constant-time over the longer input.
//!
//! Clients send `Authorization: Bearer <token>` (or the equivalent
//! `X-Oxidation-Token` header). Browsers use the login page: it POSTs
//! the token once to `/api/login`, which sets an HttpOnly,
//! SameSite=Strict cookie carrying the same secret, so the dashboard
//! and its fetches work without putting the token in a URL.

use std::fmt;
use std::path::Path;

pub const MIN_TOKEN_LEN: usize = 16;
pub const MAX_TOKEN_LEN: usize = 512;
pub const COOKIE_NAME: &str = "oxidation_token";

/// A validated bearer token. The value is deliberately hard to print.
#[derive(Clone)]
pub struct Token(String);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

impl Token {
    pub fn new(raw: &str) -> Result<Self, String> {
        let token = raw.trim();
        if token.len() < MIN_TOKEN_LEN {
            return Err(format!(
                "token is too short: need at least {MIN_TOKEN_LEN} characters \
                 (generate one with: oxidation-web --generate-token)"
            ));
        }
        if token.len() > MAX_TOKEN_LEN {
            return Err(format!(
                "token is too long: at most {MAX_TOKEN_LEN} characters"
            ));
        }
        if token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("token must not contain whitespace or control characters".into());
        }
        Ok(Self(token.to_string()))
    }

    /// Constant-time equality against a candidate credential. The loop
    /// always runs over the longer input and folds the length
    /// difference into the accumulator, so neither the position of the
    /// first mismatch nor a length mismatch short-circuits.
    pub fn matches(&self, candidate: &str) -> bool {
        let expected = self.0.as_bytes();
        let given = candidate.as_bytes();
        let mut diff = (expected.len() ^ given.len()) as u32;
        for i in 0..expected.len().max(given.len()) {
            let a = expected.get(i).copied().unwrap_or(0);
            let b = given.get(i).copied().unwrap_or(0);
            diff |= u32::from(a ^ b);
        }
        std::hint::black_box(diff) == 0
    }
}

/// Result of loading token configuration: the token if one is
/// configured, plus non-fatal warnings for the operator.
#[derive(Debug, Default)]
pub struct Loaded {
    pub token: Option<Token>,
    pub warnings: Vec<String>,
}

fn read_token_file(path: &Path) -> Result<Loaded, String> {
    let mut warnings = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                warnings.push(format!(
                    "token file {} is group/world accessible (mode {:o}); chmod 600 it",
                    path.display(),
                    mode & 0o777
                ));
            }
        }
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read token file {}: {e}", path.display()))?;
    // Only the first line is the token, so files written with a
    // trailing newline (echo, editors, LoadCredential) work as-is.
    let first = text.lines().next().unwrap_or("");
    Ok(Loaded {
        token: Some(Token::new(first)?),
        warnings,
    })
}

/// Resolve token configuration. `token_file` is the `--token-file`
/// argument when given. Environment is read through `getenv` so tests
/// can inject it.
pub fn load(
    token_file: Option<&Path>,
    getenv: impl Fn(&str) -> Option<String>,
) -> Result<Loaded, String> {
    if let Some(path) = token_file {
        return read_token_file(path);
    }
    if let Some(path) = getenv("OXIDATION_WEB_TOKEN_FILE").filter(|v| !v.is_empty()) {
        return read_token_file(Path::new(&path));
    }
    if let Some(raw) = getenv("OXIDATION_WEB_TOKEN").filter(|v| !v.is_empty()) {
        return Ok(Loaded {
            token: Some(Token::new(&raw)?),
            warnings: vec![
                "token supplied via OXIDATION_WEB_TOKEN is visible in the process \
                 environment; prefer --token-file or a systemd credential"
                    .into(),
            ],
        });
    }
    if let Some(dir) = getenv("CREDENTIALS_DIRECTORY").filter(|v| !v.is_empty()) {
        let path = Path::new(&dir).join("oxidation-web-token");
        if path.exists() {
            return read_token_file(&path);
        }
    }
    Ok(Loaded::default())
}

/// 32 random bytes from the OS as hex, for `--generate-token`.
pub fn generate() -> std::io::Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Extract every credential a request presents: bearer header,
/// `X-Oxidation-Token` header, and the login cookie. Names are
/// matched case-insensitively; header values must already be trimmed.
/// How a request authenticated. Cookie credentials are ambient
/// (the browser attaches them), so mutations additionally require
/// CSRF defences for them; bearer credentials are explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    Bearer,
    Cookie,
}

fn presented(headers: &[(String, String)]) -> Vec<(CredentialKind, &str)> {
    let mut out = Vec::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("authorization") {
            if let Some((scheme, credential)) = value.split_once(char::is_whitespace) {
                if scheme.eq_ignore_ascii_case("bearer") {
                    out.push((CredentialKind::Bearer, credential.trim()));
                }
            }
        } else if name.eq_ignore_ascii_case("x-oxidation-token") {
            out.push((CredentialKind::Bearer, value.trim()));
        } else if name.eq_ignore_ascii_case("cookie") {
            for pair in value.split(';') {
                if let Some((key, credential)) = pair.trim().split_once('=') {
                    if key.trim() == COOKIE_NAME {
                        out.push((CredentialKind::Cookie, credential.trim()));
                    }
                }
            }
        }
    }
    out
}

/// True only when the request presents exactly one credential and it
/// matches. Multiple credentials (even identical ones) are rejected:
/// ambiguity about which credential a proxy forwarded is a classic
/// smuggling vector, and legitimate clients send exactly one.
pub fn authorized(token: &Token, headers: &[(String, String)]) -> bool {
    authorized_kind(token, headers).is_some()
}

/// Like [`authorized`], but reports how the request authenticated.
pub fn authorized_kind(token: &Token, headers: &[(String, String)]) -> Option<CredentialKind> {
    let candidates = presented(headers);
    if candidates.len() == 1 && token.matches(candidates[0].1) {
        Some(candidates[0].0)
    } else {
        None
    }
}

/// `Set-Cookie` value issued by `/api/login`. `secure` adds the
/// Secure attribute for deployments behind a TLS reverse proxy; it is
/// off by default because the direct server is plain HTTP on loopback
/// and a Secure cookie would never be sent back over it.
pub fn login_cookie(token: &Token, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400{secure}",
        token.0
    )
}

pub fn logout_cookie(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}")
}

/// Minimal login page served for unauthenticated browser requests to
/// `/`. Contains no host data. The script POSTs the typed token to
/// `/api/login` as a bearer header (never in a URL) and reloads.
pub fn login_page() -> String {
    r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Oxidation — sign in</title>
<style>
body{background:#0E1514;color:#F4E9DC;font-family:system-ui,sans-serif;
display:grid;place-items:center;min-height:100vh;margin:0}
main{border:1px solid #2E8B7A;padding:2rem;max-width:22rem;width:90%}
h1{font-size:1.2rem;margin-top:0}label{display:block;margin-bottom:.5rem}
input{width:100%;box-sizing:border-box;padding:.6rem;background:#0E1514;
color:#F4E9DC;border:1px solid #F4E9DC}
button{margin-top:1rem;padding:.6rem 1.2rem;background:#C75124;color:#F4E9DC;
border:0;cursor:pointer}#note{min-height:1.2em}
</style></head><body><main>
<h1>Oxidation dashboard</h1>
<p>This host dashboard requires its access token.</p>
<form id="login"><label for="token">Access token</label>
<input id="token" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button><p id="note" role="status"></p></form>
<script>
"use strict";
document.getElementById("login").addEventListener("submit", async event => {
  event.preventDefault();
  const note = document.getElementById("note");
  const token = document.getElementById("token").value.trim();
  try {
    const response = await fetch("/api/login", {method: "POST",
      headers: {Authorization: "Bearer " + token}});
    if (!response.ok) throw new Error("token rejected");
    location.reload();
  } catch (error) {
    note.textContent = "Sign-in failed — " + error.message + ".";
  }
});
</script></main></body></html>
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "0123456789abcdef0123456789abcdef";

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn token_validation_and_redaction() {
        assert!(Token::new(GOOD).is_ok());
        assert!(Token::new(&format!("  {GOOD}\n")).is_ok());
        assert!(Token::new("short").is_err());
        assert!(Token::new(&"x".repeat(MAX_TOKEN_LEN + 1)).is_err());
        assert!(Token::new("0123456789 abcdef0123456789").is_err());
        let debug = format!("{:?}", Token::new(GOOD).unwrap());
        assert_eq!(debug, "Token(<redacted>)");
        assert!(!debug.contains(GOOD));
    }

    #[test]
    fn constant_time_match_accepts_only_exact() {
        let token = Token::new(GOOD).unwrap();
        assert!(token.matches(GOOD));
        assert!(!token.matches("1123456789abcdef0123456789abcdef"));
        assert!(!token.matches("0123456789abcdef0123456789abcde0"));
        assert!(!token.matches(&GOOD[..31]));
        assert!(!token.matches(&format!("{GOOD}0")));
        assert!(!token.matches(""));
    }

    #[test]
    fn authorized_accepts_bearer_header_and_cookie() {
        let token = Token::new(GOOD).unwrap();
        assert!(authorized(
            &token,
            &headers(&[("Authorization", &format!("Bearer {GOOD}"))])
        ));
        assert!(authorized(
            &token,
            &headers(&[("authorization", &format!("bearer {GOOD}"))])
        ));
        assert!(authorized(&token, &headers(&[("X-Oxidation-Token", GOOD)])));
        assert!(authorized(
            &token,
            &headers(&[("Cookie", &format!("other=1; {COOKIE_NAME}={GOOD}"))])
        ));
    }

    #[test]
    fn authorized_rejects_missing_wrong_and_ambiguous() {
        let token = Token::new(GOOD).unwrap();
        assert!(!authorized(&token, &headers(&[])));
        assert!(!authorized(
            &token,
            &headers(&[("Authorization", "Bearer wrong-token-value-1234")])
        ));
        assert!(!authorized(
            &token,
            &headers(&[("Authorization", &format!("Basic {GOOD}"))])
        ));
        assert!(!authorized(&token, &headers(&[("Authorization", GOOD)])));
        // Two credentials, even both correct, are ambiguous: reject.
        assert!(!authorized(
            &token,
            &headers(&[
                ("Authorization", &format!("Bearer {GOOD}")),
                ("Cookie", &format!("{COOKIE_NAME}={GOOD}")),
            ])
        ));
        assert!(!authorized(
            &token,
            &headers(&[("X-Oxidation-Token", GOOD), ("X-Oxidation-Token", GOOD),])
        ));
    }

    #[test]
    fn load_precedence_and_env_warning() {
        let dir = std::env::temp_dir().join(format!("oxweb-auth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        std::fs::write(&file, format!("{GOOD}\n")).unwrap();

        // Explicit file wins over env.
        let loaded = load(Some(&file), |_| Some("env-token-value-123456".into())).unwrap();
        assert!(loaded.token.unwrap().matches(GOOD));

        // Env token works but warns.
        let loaded = load(None, |k| match k {
            "OXIDATION_WEB_TOKEN" => Some(GOOD.into()),
            _ => None,
        })
        .unwrap();
        assert!(loaded.token.unwrap().matches(GOOD));
        assert_eq!(loaded.warnings.len(), 1);

        // Token file via env.
        let path = file.to_string_lossy().into_owned();
        let loaded = load(None, |k| match k {
            "OXIDATION_WEB_TOKEN_FILE" => Some(path.clone()),
            _ => None,
        })
        .unwrap();
        assert!(loaded.token.unwrap().matches(GOOD));

        // Systemd credential directory.
        let cred = dir.join("oxidation-web-token");
        std::fs::write(&cred, GOOD).unwrap();
        let dir_s = dir.to_string_lossy().into_owned();
        let loaded = load(None, |k| match k {
            "CREDENTIALS_DIRECTORY" => Some(dir_s.clone()),
            _ => None,
        })
        .unwrap();
        assert!(loaded.token.unwrap().matches(GOOD));

        // Nothing configured: no token, no error.
        let loaded = load(None, |_| None).unwrap();
        assert!(loaded.token.is_none());

        // Missing explicit file is a hard error, not a silent fallback
        // to unauthenticated.
        assert!(load(Some(&dir.join("missing")), |_| None).is_err());
        // Short env token is a hard error too.
        assert!(load(None, |k| match k {
            "OXIDATION_WEB_TOKEN" => Some("short".into()),
            _ => None,
        })
        .is_err());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cookies_and_login_page_carry_no_host_data() {
        let token = Token::new(GOOD).unwrap();
        let cookie = login_cookie(&token, false);
        assert!(cookie.starts_with(&format!("{COOKIE_NAME}={GOOD};")));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(!cookie.contains("Secure"));
        assert!(login_cookie(&token, true).contains("; Secure"));
        assert!(logout_cookie(false).contains("Max-Age=0"));
        let page = login_page();
        assert!(page.contains("/api/login"));
        assert!(!page.contains(GOOD));
        assert!(!page.contains("gradient"), "brand rule: no gradients");
    }

    #[test]
    fn generated_tokens_are_long_hex_and_unique() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert!(Token::new(&a).is_ok());
    }
}
