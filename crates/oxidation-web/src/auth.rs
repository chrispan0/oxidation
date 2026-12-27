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
//! SameSite=Strict cookie carrying an expiring HMAC-SHA256 session
//! value derived from the token -- never the token itself -- so a
//! leaked cookie is not a permanent bearer credential and the server
//! enforces the expiry even if a client ignores `Max-Age`.

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub const MIN_TOKEN_LEN: usize = 16;
pub const MAX_TOKEN_LEN: usize = 512;
pub const COOKIE_NAME: &str = "oxidation_token";
/// Browser session lifetime, enforced server-side from the signed
/// expiry inside the cookie value (and mirrored in `Max-Age`).
pub const SESSION_TTL_SECS: u64 = 86_400;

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
        ct_eq(self.0.as_bytes(), candidate.as_bytes())
    }

    /// Session cookie value issued at login: `v1.<expiry>.<hmac>`,
    /// where the HMAC-SHA256 key is the token and the message binds
    /// the format version and expiry. The token never appears in it.
    pub fn session_value(&self, now_unix: u64) -> String {
        let expiry = now_unix.saturating_add(SESSION_TTL_SECS);
        format!("v1.{expiry}.{}", self.session_signature(expiry))
    }

    fn session_signature(&self, expiry: u64) -> String {
        let message = format!("oxidation-web-session-v1\n{expiry}");
        hex(&hmac_sha256(self.0.as_bytes(), message.as_bytes()))
    }

    /// True only for a well-formed, correctly signed session value
    /// whose expiry is in the future but no further than one TTL
    /// ahead (a longer horizon cannot have been issued by login, so
    /// it is rejected even if signed -- e.g. after a clock jump).
    /// Raw-token cookies from older versions are rejected: log in
    /// again to get a session cookie.
    pub fn verify_session(&self, candidate: &str, now_unix: u64) -> bool {
        let mut parts = candidate.split('.');
        let (Some("v1"), Some(expiry), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if expiry.is_empty() || !expiry.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(expiry) = expiry.parse::<u64>() else {
            return false;
        };
        if expiry <= now_unix
            || expiry > now_unix.saturating_add(SESSION_TTL_SECS)
            || signature.len() != 64
            || !signature
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return false;
        }
        ct_eq(
            self.session_signature(expiry).as_bytes(),
            signature.as_bytes(),
        )
    }
}

/// Constant-time equality: the loop always runs over the longer
/// input and folds the length difference into the accumulator, so
/// neither the first mismatch nor a length mismatch short-circuits.
fn ct_eq(expected: &[u8], given: &[u8]) -> bool {
    let mut diff = (expected.len() ^ given.len()) as u32;
    for i in 0..expected.len().max(given.len()) {
        let a = expected.get(i).copied().unwrap_or(0);
        let b = given.get(i).copied().unwrap_or(0);
        diff |= u32::from(a ^ b);
    }
    std::hint::black_box(diff) == 0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// HMAC-SHA256 (RFC 2104) over the std-only SHA-256 below. This
/// crate takes no dependencies; the implementation is pinned by
/// FIPS 180-4 and RFC 4231 test vectors in the unit tests, the
/// same approach the installer crate already uses for SHA-256.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = block
        .iter()
        .map(|b| b ^ 0x36)
        .chain(message.iter().copied())
        .collect();
    let outer: Vec<u8> = block
        .iter()
        .map(|b| b ^ 0x5c)
        .chain(sha256(&inner))
        .collect();
    sha256(&outer)
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// One-shot SHA-256 (FIPS 180-4). Inputs here are tiny (a token,
/// an expiry, HMAC pads), so no streaming state is needed.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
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
    // Set-but-empty is a broken template or unset secret, not "no
    // auth": silently falling through would start unauthenticated.
    for name in ["OXIDATION_WEB_TOKEN_FILE", "OXIDATION_WEB_TOKEN"] {
        if getenv(name).is_some_and(|v| v.trim().is_empty()) {
            return Err(format!(
                "{name} is set but empty; unset it or give it a value \
                 (refusing to fall back to running without a token)"
            ));
        }
    }
    if let Some(path) = getenv("OXIDATION_WEB_TOKEN_FILE") {
        return read_token_file(Path::new(&path));
    }
    if let Some(raw) = getenv("OXIDATION_WEB_TOKEN") {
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
/// is valid at `now_unix`: a bearer header carrying the token, or a
/// session cookie carrying an unexpired signed session value.
/// Multiple credentials (even identical ones) are rejected:
/// ambiguity about which credential a proxy forwarded is a classic
/// smuggling vector, and legitimate clients send exactly one.
pub fn authorized_at(token: &Token, headers: &[(String, String)], now_unix: u64) -> bool {
    authorized_kind_at(token, headers, now_unix).is_some()
}

/// Like [`authorized_at`], but reports how the request authenticated.
pub fn authorized_kind_at(
    token: &Token,
    headers: &[(String, String)],
    now_unix: u64,
) -> Option<CredentialKind> {
    let candidates = presented(headers);
    if candidates.len() != 1 {
        return None;
    }
    let (kind, credential) = candidates[0];
    let valid = match kind {
        CredentialKind::Bearer => token.matches(credential),
        CredentialKind::Cookie => token.verify_session(credential, now_unix),
    };
    valid.then_some(kind)
}

/// Login check: exactly one bearer credential, matching the token.
/// Any session cookie the browser also sends is ignored here -- it
/// is ambient, may be stale or from a rotated token, and must not
/// lock the operator out of signing in again with the fresh token.
/// (Everywhere else, header-plus-cookie stays ambiguous and is
/// rejected by [`authorized_kind_at`].) A session cookie alone can
/// never log in or extend itself; only the token mints sessions.
pub fn bearer_authorized(token: &Token, headers: &[(String, String)]) -> bool {
    let bearers: Vec<&str> = presented(headers)
        .into_iter()
        .filter(|(kind, _)| *kind == CredentialKind::Bearer)
        .map(|(_, credential)| credential)
        .collect();
    bearers.len() == 1 && token.matches(bearers[0])
}

/// Server-side logout/restart invalidation for stateless sessions.
/// Sessions carry only a signed expiry, so the issue time is
/// `expiry - SESSION_TTL_SECS`; every session issued at or before
/// the revocation mark is rejected even though its HMAC and expiry
/// still verify. Logout moves the mark to "now" (so it ends every
/// session, the right scope for a single shared token), and startup
/// sets it just before the process start so sessions from a previous
/// run do not silently outlive a restart.
/// shortcut: second granularity, so a login in the same second as a
/// logout is also revoked; the operator just signs in again.
#[derive(Debug, Default)]
pub struct SessionRevocations(AtomicU64);

impl SessionRevocations {
    pub fn revoke_through(&self, unix: u64) {
        self.0.fetch_max(unix, Ordering::SeqCst);
    }

    pub fn is_revoked(&self, issued_at: u64) -> bool {
        let mark = self.0.load(Ordering::SeqCst);
        mark != 0 && issued_at <= mark
    }
}

/// Issue time of the session cookie in `headers`, from its expiry
/// field. Unverified: only meaningful once [`authorized_kind_at`]
/// has accepted the same headers as a cookie credential.
pub fn session_issued_at(headers: &[(String, String)]) -> Option<u64> {
    let (_, cookie) = presented(headers)
        .into_iter()
        .find(|(kind, _)| *kind == CredentialKind::Cookie)?;
    let expiry: u64 = cookie.split('.').nth(1)?.parse().ok()?;
    Some(expiry.saturating_sub(SESSION_TTL_SECS))
}

/// True when the request presents any bearer-style credential (the
/// only kind an attacker can guess). Drives the brute-force lockout.
pub fn presents_bearer(headers: &[(String, String)]) -> bool {
    presented(headers)
        .iter()
        .any(|(kind, _)| *kind == CredentialKind::Bearer)
}

/// `Set-Cookie` value issued by `/api/login`. `secure` adds the
/// Secure attribute for deployments behind a TLS reverse proxy; it is
/// off by default because the direct server is plain HTTP on loopback
/// and a Secure cookie would never be sent back over it.
pub fn login_cookie(token: &Token, secure: bool, now_unix: u64) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SECS}{secure}",
        token.session_value(now_unix)
    )
}

pub fn logout_cookie(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}")
}

/// The login page's only script, inlined verbatim between `<script>`
/// and `</script>`; the CSP pins it by hash.
pub(crate) const LOGIN_SCRIPT: &str = r#"
"use strict";
document.getElementById("login").addEventListener("submit", async event => {
  event.preventDefault();
  const note = document.getElementById("note");
  const button = document.getElementById("signin");
  const token = document.getElementById("token").value.trim();
  button.disabled = true;
  note.textContent = "Signing in…";
  let response;
  try {
    response = await fetch("/api/login", {method: "POST",
      headers: {Authorization: "Bearer " + token}});
  } catch (error) {
    // No answer at all: the token was never checked, so do not
    // blame it. The usual causes are the host being down or the
    // browser being on the wrong network/address.
    note.textContent = "Could not reach the dashboard, so your token " +
      "was not checked. Check the host is up and this browser is on " +
      "the right network, then try again.";
    button.disabled = false;
    return;
  }
  if (response.ok) { location.reload(); return; }
  button.disabled = false;
  if (response.status === 429) {
    // Lockout: even the correct token is refused until it ends
    // (see throttle.rs). Blaming the token here sends the
    // operator re-copying a token that was never the problem.
    const wait = parseInt(response.headers.get("Retry-After"), 10);
    note.textContent = "Too many failed sign-in attempts from this " +
      "address, so sign-in is locked" +
      (wait > 0 ? " for about " + wait + " more seconds" : "") +
      ". Even the correct token is refused until the lockout ends; " +
      "wait, then try once with the token re-copied from the host.";
  } else if (response.status === 401) {
    note.textContent = "That token was not accepted. Re-copy the whole " +
      "token from the host — on Oxidation Pure it is in " +
      "/var/lib/oxidation/web-token, read as the admin on the console " +
      "or over SSH. Careful: 5 failed attempts within a minute lock " +
      "sign-in from this address for 5 minutes.";
  } else {
    note.textContent = "Sign-in failed (HTTP " + response.status + "). " +
      "The dashboard answered but did not sign you in; your token may " +
      "not have been checked. Try once more, and if it repeats check " +
      "the web service on the host console.";
  }
});
"#;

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
<button id="signin" type="submit">Sign in</button><p id="note" role="status"></p></form>
<script>@@script@@</script></main></body></html>
"#
    .replace("@@script@@", LOGIN_SCRIPT)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_800_000_000;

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
    fn authorized_accepts_bearer_header_and_session_cookie() {
        let token = Token::new(GOOD).unwrap();
        assert!(authorized_at(
            &token,
            &headers(&[("Authorization", &format!("Bearer {GOOD}"))]),
            NOW
        ));
        assert!(authorized_at(
            &token,
            &headers(&[("authorization", &format!("bearer {GOOD}"))]),
            NOW
        ));
        assert!(authorized_at(
            &token,
            &headers(&[("X-Oxidation-Token", GOOD)]),
            NOW
        ));
        let session = token.session_value(NOW);
        assert!(authorized_at(
            &token,
            &headers(&[("Cookie", &format!("other=1; {COOKIE_NAME}={session}"))]),
            NOW
        ));
        assert_eq!(
            authorized_kind_at(
                &token,
                &headers(&[("Cookie", &format!("{COOKIE_NAME}={session}"))]),
                NOW
            ),
            Some(CredentialKind::Cookie)
        );
    }

    #[test]
    fn authorized_rejects_missing_wrong_and_ambiguous() {
        let token = Token::new(GOOD).unwrap();
        let session = token.session_value(NOW);
        assert!(!authorized_at(&token, &headers(&[]), NOW));
        assert!(!authorized_at(
            &token,
            &headers(&[("Authorization", "Bearer wrong-token-value-123456")]),
            NOW
        ));
        assert!(!authorized_at(
            &token,
            &headers(&[("Authorization", &format!("Basic {GOOD}"))]),
            NOW
        ));
        assert!(!authorized_at(
            &token,
            &headers(&[("Authorization", GOOD)]),
            NOW
        ));
        // The raw token is not a cookie credential any more.
        assert!(!authorized_at(
            &token,
            &headers(&[("Cookie", &format!("{COOKIE_NAME}={GOOD}"))]),
            NOW
        ));
        // Two credentials, even both correct, are ambiguous: reject.
        assert!(!authorized_at(
            &token,
            &headers(&[
                ("Authorization", &format!("Bearer {GOOD}")),
                ("Cookie", &format!("{COOKIE_NAME}={session}")),
            ]),
            NOW
        ));
        assert!(!authorized_at(
            &token,
            &headers(&[("X-Oxidation-Token", GOOD), ("X-Oxidation-Token", GOOD),]),
            NOW
        ));
    }

    #[test]
    fn revocation_marks_sessions_by_issue_time() {
        let token = Token::new(GOOD).unwrap();
        let session = token.session_value(NOW);
        let cookie = format!("{COOKIE_NAME}={session}");
        let hdrs = headers(&[("Cookie", &cookie)]);
        assert_eq!(session_issued_at(&hdrs), Some(NOW));
        assert_eq!(
            session_issued_at(&headers(&[("Authorization", "Bearer x")])),
            None
        );
        assert_eq!(
            session_issued_at(&headers(&[("Cookie", &format!("{COOKIE_NAME}=v1.bad.x"))])),
            None
        );
        let revocations = SessionRevocations::default();
        assert!(!revocations.is_revoked(NOW), "nothing revoked initially");
        assert!(!revocations.is_revoked(0));
        revocations.revoke_through(NOW);
        assert!(revocations.is_revoked(NOW));
        assert!(revocations.is_revoked(NOW - 1));
        assert!(!revocations.is_revoked(NOW + 1));
        // The mark only moves forward.
        revocations.revoke_through(NOW - 100);
        assert!(revocations.is_revoked(NOW));
    }

    #[test]
    fn presents_bearer_ignores_cookies() {
        let token = Token::new(GOOD).unwrap();
        let cookie = format!("{COOKIE_NAME}={}", token.session_value(NOW));
        assert!(presents_bearer(&headers(&[("Authorization", "Bearer x")])));
        assert!(presents_bearer(&headers(&[("x-oxidation-token", "x")])));
        assert!(!presents_bearer(&headers(&[("Cookie", &cookie)])));
        assert!(!presents_bearer(&headers(&[("Authorization", "Basic x")])));
        assert!(!presents_bearer(&headers(&[])));
    }

    #[test]
    fn session_cookie_expires_and_cannot_be_tampered() {
        let token = Token::new(GOOD).unwrap();
        let session = token.session_value(NOW);
        assert!(!session.contains(GOOD), "cookie must not carry the token");
        assert!(session.starts_with(&format!("v1.{}.", NOW + SESSION_TTL_SECS)));
        assert!(token.verify_session(&session, NOW));
        assert!(token.verify_session(&session, NOW + SESSION_TTL_SECS - 1));
        // Server-enforced expiry, whatever Max-Age the client kept.
        assert!(!token.verify_session(&session, NOW + SESSION_TTL_SECS));
        assert!(!token.verify_session(&session, NOW + SESSION_TTL_SECS + 86_400));
        // Tampered expiry or signature, wrong version, junk shapes.
        let extended = session.replacen(
            &(NOW + SESSION_TTL_SECS).to_string(),
            &(NOW + SESSION_TTL_SECS + 3_600).to_string(),
            1,
        );
        assert!(!token.verify_session(&extended, NOW));
        let mut flipped = session.clone();
        flipped.replace_range(
            flipped.len() - 1..,
            if session.ends_with('0') { "1" } else { "0" },
        );
        assert!(!token.verify_session(&flipped, NOW));
        assert!(!token.verify_session(&session.replacen("v1.", "v2.", 1), NOW));
        for junk in ["", "v1", "v1..", "v1.abc.def", "v1.123.zzz", GOOD] {
            assert!(!token.verify_session(junk, NOW), "{junk:?}");
        }
        // A session minted far in the future (clock jump / replay
        // after rotation back) exceeds one TTL of horizon: reject.
        let future = token.session_value(NOW + SESSION_TTL_SECS);
        assert!(!token.verify_session(&future, NOW));
        // Rotating the token invalidates outstanding sessions.
        let rotated = Token::new("fedcba9876543210fedcba9876543210").unwrap();
        assert!(!rotated.verify_session(&session, NOW));
    }

    #[test]
    fn bearer_authorized_ignores_stale_cookie_but_needs_one_bearer() {
        let token = Token::new(GOOD).unwrap();
        let stale = format!("{COOKIE_NAME}=v1.1.{}", "0".repeat(64));
        // Re-login after rotation: browser still sends the old
        // cookie alongside the fresh bearer token. Must succeed.
        assert!(bearer_authorized(
            &token,
            &headers(&[
                ("Authorization", &format!("Bearer {GOOD}")),
                ("Cookie", &stale),
            ])
        ));
        // A session cookie alone never mints a new session.
        let session = token.session_value(NOW);
        assert!(!bearer_authorized(
            &token,
            &headers(&[("Cookie", &format!("{COOKIE_NAME}={session}"))])
        ));
        assert!(!bearer_authorized(&token, &headers(&[])));
        assert!(!bearer_authorized(
            &token,
            &headers(&[
                ("Authorization", &format!("Bearer {GOOD}")),
                ("X-Oxidation-Token", GOOD),
            ])
        ));
    }

    #[test]
    fn sha256_and_hmac_match_published_vectors() {
        // FIPS 180-4 examples.
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // RFC 4231 HMAC-SHA-256 cases 1, 2, and 6 (long key).
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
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
        // Regression: set-but-empty used to be skipped, so the server
        // started with no token at all. Now it is a hard error, even
        // when a credential directory would otherwise supply one.
        for name in ["OXIDATION_WEB_TOKEN", "OXIDATION_WEB_TOKEN_FILE"] {
            for empty in ["", "  "] {
                let error = load(None, |k| match k {
                    k if k == name => Some(empty.into()),
                    "CREDENTIALS_DIRECTORY" => Some(dir_s.clone()),
                    _ => None,
                })
                .unwrap_err();
                assert!(error.contains(name) && error.contains("empty"), "{error}");
                assert!(!error.contains(GOOD));
            }
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cookies_and_login_page_carry_no_host_data() {
        let token = Token::new(GOOD).unwrap();
        let cookie = login_cookie(&token, false, NOW);
        assert!(cookie.starts_with(&format!("{COOKIE_NAME}=v1.")));
        assert!(!cookie.contains(GOOD), "cookie must not carry the token");
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains(&format!("Max-Age={SESSION_TTL_SECS}")));
        assert!(!cookie.contains("Secure"));
        assert!(login_cookie(&token, true, NOW).contains("; Secure"));
        assert!(logout_cookie(false).contains("Max-Age=0"));
        let page = login_page();
        assert!(page.contains("/api/login"));
        assert!(!page.contains(GOOD));
        assert!(!page.contains("gradient"), "brand rule: no gradients");
        // Failure wording must match what the server actually did:
        // a 429 lockout refuses even the correct token, so the page
        // must never report it as a rejected token, and a network
        // failure must not blame the token either.
        assert!(
            !page.contains("token rejected"),
            "generic rejection wording hides lockouts"
        );
        for needle in [
            "response.status === 429",
            "Retry-After",
            "Even the correct token is refused",
            "response.status === 401",
            "/var/lib/oxidation/web-token",
            "5 failed attempts within a minute lock",
            "was not checked. Check the host is up",
        ] {
            assert!(page.contains(needle), "login page missing: {needle}");
        }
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
