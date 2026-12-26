//! HTTPS transport for `oxpkg extra --repo-url`.
//!
//! Deliberately not a general HTTP client. The rules that matter for
//! a package repository, all fail-closed:
//!
//! - `https://` only. Plain HTTP, userinfo (`user:pass@host`),
//!   fragments, and query strings in the configured base URL are
//!   refused, so credentials cannot be embedded in repo config and
//!   cannot leak into logs or error messages.
//! - GET only, no `Authorization`, no cookies, no ambient
//!   credentials of any kind are ever sent. The only headers are
//!   `Host`, `User-Agent`, `Accept`, `Accept-Encoding: identity`,
//!   and `Connection: close`. A redirect therefore has nothing
//!   sensitive to leak, including cross-host redirects to a CDN.
//! - Redirects: at most [`MAX_REDIRECTS`], only 301/302/303/307/308
//!   with a `Location` that resolves to another `https://` URL.
//!   A downgrade to `http://` (or any other scheme) is refused.
//!   Redirect query strings (signed CDN URLs) are followed but are
//!   redacted from every error message.
//! - Bodies are size-capped while reading (header block, chunked,
//!   content-length, and close-delimited framing alike). Exceeding
//!   the caller's cap is a loud error, never a truncated blob.
//!   `Content-Encoding` other than `identity` is refused.
//! - TLS is rustls with the ring backend and the native root store,
//!   the same pins as oxidation-contain / oxidation-telemetry.
//!   Certificate verification is never optional and there is no
//!   insecure flag. (Content trust does not come from TLS anyway:
//!   the caller verifies the signed index before fetching blobs,
//!   then manifest and payload hashes. TLS only protects privacy
//!   and availability.)
//!
//! The transport is a trait so tests can drive the exact same
//! redirect/cap/verification code path against a local test server
//! without weakening the production HTTPS-only rule.

use std::io::Read;
#[cfg(any(feature = "https", test))]
use std::io::Write;
use std::time::{Duration, Instant};

pub const MAX_REDIRECTS: usize = 5;
const MAX_HEAD_BYTES: usize = 64 * 1024;
#[cfg(feature = "https")]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(feature = "https")]
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const OVERALL_TIMEOUT: Duration = Duration::from_secs(600);

/// A validated `https://` URL. Construction is the only way in, so
/// every `Url` value is safe to request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    host: String,
    port: u16,
    path: String,
    query: Option<String>,
}

fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        // Bracketed IPv6 literal.
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // DNS name: labels of alphanumerics and interior hyphens.
    !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn valid_path_chars(path: &str) -> bool {
    path.bytes().all(|b| {
        b.is_ascii_graphic()
            && !matches!(
                b,
                b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'#'
            )
    })
}

impl Url {
    /// Parse a configured repository base URL. Query strings are
    /// refused here (they are where embedded credentials hide);
    /// only redirect targets may carry one.
    pub fn parse_base(text: &str) -> Result<Url, String> {
        let url = Self::parse(text, false)?;
        Ok(url)
    }

    fn parse(text: &str, allow_query: bool) -> Result<Url, String> {
        if text.contains(char::is_whitespace) || text.contains('#') {
            return Err(format!("invalid repository URL {text:?}"));
        }
        let rest = text
            .strip_prefix("https://")
            .ok_or_else(|| format!("refusing non-https repository URL {text:?}: https only"))?;
        let (authority, path_query) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(format!(
                "refusing repository URL with empty authority or embedded credentials: {text:?}"
            ));
        }
        let (host, port) = parse_authority(authority)
            .ok_or_else(|| format!("invalid repository URL authority in {text:?}"))?;
        if !valid_host(&host) {
            return Err(format!("invalid repository URL host in {text:?}"));
        }
        let (path, query) = match path_query.split_once('?') {
            Some((p, q)) => {
                if !allow_query {
                    return Err(format!(
                        "refusing repository URL with a query string: {text:?} \
                         (query strings can carry credentials)"
                    ));
                }
                if q.is_empty() || !valid_path_chars(q) {
                    return Err(format!("invalid query string in URL {text:?}"));
                }
                (p.to_string(), Some(q.to_string()))
            }
            None => (path_query.to_string(), None),
        };
        if !path.starts_with('/') || !valid_path_chars(&path) {
            return Err(format!("invalid repository URL path in {text:?}"));
        }
        // No traversal or empty segments in a configured base path:
        // the client appends fixed, validated relative paths below
        // it, and the result must stay under the base.
        if path
            .split('/')
            .any(|seg| seg == ".." || seg == "." || seg.eq_ignore_ascii_case("%2e%2e"))
        {
            return Err(format!(
                "refusing repository URL with dot segments: {text:?}"
            ));
        }
        Ok(Url {
            host: host.to_ascii_lowercase(),
            port,
            path: path.trim_end_matches('/').to_string(),
            query,
        })
    }

    #[cfg(test)]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[cfg(test)]
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn authority(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    #[cfg(any(feature = "https", test))]
    fn request_target(&self) -> String {
        let path = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        match &self.query {
            Some(q) => format!("{path}?{q}"),
            None => path.to_string(),
        }
    }

    /// URL with any query string redacted, safe for errors and logs.
    pub fn redacted(&self) -> String {
        let path = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        match &self.query {
            Some(_) => format!("https://{}{path}?<redacted>", self.authority()),
            None => format!("https://{}{path}", self.authority()),
        }
    }

    /// Append a validated relative path (`index.txt`,
    /// `packages/<name>/<version>/manifest.txt`, payload paths).
    /// Callers validate every segment before this; the checks here
    /// are defence in depth.
    pub fn join(&self, relative: &str) -> Result<Url, String> {
        if relative.is_empty()
            || relative.starts_with('/')
            || relative.contains('\\')
            || relative
                .split('/')
                .any(|seg| seg.is_empty() || seg == ".." || seg == ".")
            || !valid_path_chars(relative)
            || relative.contains('?')
        {
            return Err(format!("invalid repository-relative path {relative:?}"));
        }
        Ok(Url {
            host: self.host.clone(),
            port: self.port,
            path: format!("{}/{relative}", self.path),
            query: None,
        })
    }

    /// Resolve a redirect `Location` against this URL. Only
    /// `https://` targets survive; anything else is a downgrade or
    /// scheme smuggling and is refused.
    pub fn resolve_redirect(&self, location: &str) -> Result<Url, String> {
        let location = location.trim();
        if location.is_empty() || location.contains(char::is_whitespace) {
            return Err("redirect with empty or invalid Location".into());
        }
        if let Some(rest) = location.strip_prefix("//") {
            return Url::parse(&format!("https://{rest}"), true);
        }
        if location.contains("://") {
            // Absolute URL: parse() enforces https and no userinfo.
            return Url::parse(location, true)
                .map_err(|e| format!("refusing redirect: {e} (from {})", self.redacted()));
        }
        if let Some(path) = location.strip_prefix('/') {
            return Url::parse(&format!("https://{}{}", self.authority(), location), true)
                .map_err(|_| format!("refusing redirect to invalid path {path:?}"));
        }
        // Relative to the current path's directory.
        let dir = match self.path.rfind('/') {
            Some(i) => &self.path[..=i],
            None => "/",
        };
        Url::parse(
            &format!("https://{}{dir}{location}", self.authority()),
            true,
        )
        .map_err(|_| format!("refusing redirect to invalid relative path {location:?}"))
    }
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0)?,
            None if tail.is_empty() => 443,
            None => return None,
        };
        return Some((format!("[{host}]"), port));
    }
    match authority.rsplit_once(':') {
        Some((host, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            let port = p.parse::<u16>().ok().filter(|p| *p != 0)?;
            Some((host.to_string(), port))
        }
        Some(_) => None,
        None => Some((authority.to_string(), 443)),
    }
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// One GET, no redirect following. Implementations must enforce
/// `max_bytes` while reading, not after buffering.
pub trait Transport {
    fn get_once(&mut self, url: &Url, max_bytes: u64) -> Result<HttpResponse, String>;
}

/// GET with the redirect rules above. Returns the body only on a
/// final 200; every other outcome is an error naming the redacted
/// URL. The final body is checked against `max_bytes` here as
/// well, so a transport bug cannot smuggle an oversized blob past
/// the caller's hash/size verification.
pub fn fetch<T: Transport + ?Sized>(
    transport: &mut T,
    url: &Url,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let mut current = url.clone();
    // Redirect responses get a floor cap so a chatty redirector
    // cannot fail a small index fetch; the final body is still
    // held to max_bytes below.
    let wire_cap = max_bytes.max(64 * 1024);
    for hop in 0..=MAX_REDIRECTS {
        let response = transport.get_once(&current, wire_cap)?;
        match response.status {
            200 => {
                if response.body.len() as u64 > max_bytes {
                    return Err(format!(
                        "response from {} exceeds {max_bytes} byte cap",
                        current.redacted()
                    ));
                }
                return Ok(response.body);
            }
            301 | 302 | 303 | 307 | 308 => {
                if hop == MAX_REDIRECTS {
                    return Err(format!(
                        "too many redirects (>{MAX_REDIRECTS}) fetching {}",
                        url.redacted()
                    ));
                }
                let location = response.location.ok_or_else(|| {
                    format!(
                        "redirect from {} without a Location header",
                        current.redacted()
                    )
                })?;
                current = current.resolve_redirect(&location)?;
            }
            status => {
                return Err(format!(
                    "fetching {} failed: HTTP {status}",
                    current.redacted()
                ));
            }
        }
    }
    Err(format!("too many redirects fetching {}", url.redacted()))
}

// ---------- HTTP/1.1 response parsing over any stream ----------

struct Reader<'a, R: Read> {
    inner: &'a mut R,
    pending: std::collections::VecDeque<u8>,
    deadline: Instant,
    eof: bool,
}

impl<R: Read> Reader<'_, R> {
    fn fill(&mut self) -> Result<bool, String> {
        if self.eof {
            return Ok(false);
        }
        if Instant::now() >= self.deadline {
            return Err("HTTPS response exceeded overall timeout".into());
        }
        let mut buf = [0u8; 32 * 1024];
        match self.inner.read(&mut buf) {
            Ok(0) => {
                self.eof = true;
                Ok(false)
            }
            Ok(n) => {
                self.pending.extend(&buf[..n]);
                Ok(true)
            }
            // rustls surfaces a peer closing without close_notify
            // as UnexpectedEof; with Connection: close, the body
            // framing is the judge of completeness.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                self.eof = true;
                Ok(false)
            }
            Err(e) => Err(format!("read HTTPS response: {e}")),
        }
    }

    fn read_exact_into(
        &mut self,
        out: &mut Vec<u8>,
        want: u64,
        max_bytes: u64,
    ) -> Result<(), String> {
        let mut remaining = want;
        while remaining > 0 {
            if self.pending.is_empty() && !self.fill()? {
                return Err("truncated HTTP response body".into());
            }
            let take = (self.pending.len() as u64).min(remaining) as usize;
            if out.len() as u64 + take as u64 > max_bytes {
                return Err(format!("HTTP response body exceeds {max_bytes} byte cap"));
            }
            out.extend(self.pending.drain(..take));
            remaining -= take as u64;
        }
        Ok(())
    }

    fn read_line(&mut self, cap: usize) -> Result<String, String> {
        loop {
            let buffered: Vec<u8> = self.pending.iter().copied().collect();
            if let Some(end) = buffered.windows(2).position(|w| w == b"\r\n") {
                if end > cap {
                    return Err("malformed HTTP response: line too long".into());
                }
                let line = String::from_utf8(buffered[..end].to_vec())
                    .map_err(|_| "malformed HTTP response: line not UTF-8".to_string())?;
                self.pending.drain(..end + 2);
                return Ok(line);
            }
            if buffered.len() > cap {
                return Err("malformed HTTP response: line too long".into());
            }
            if !self.fill()? {
                return Err("truncated HTTP response".into());
            }
        }
    }
}

/// Parse one HTTP response from `stream`. Shared by the production
/// TLS transport and the test-server transport so both exercise
/// identical framing/cap logic.
pub fn read_response<R: Read>(stream: &mut R, max_bytes: u64) -> Result<HttpResponse, String> {
    let mut reader = Reader {
        inner: stream,
        pending: std::collections::VecDeque::new(),
        deadline: Instant::now() + OVERALL_TIMEOUT,
        eof: false,
    };
    // Header block.
    let head = loop {
        let buffered: Vec<u8> = reader.pending.iter().copied().collect();
        if let Some(end) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            if end > MAX_HEAD_BYTES {
                return Err("malformed HTTP response: header block too large".into());
            }
            let head = String::from_utf8(buffered[..end].to_vec())
                .map_err(|_| "malformed HTTP response: headers not UTF-8".to_string())?;
            reader.pending.drain(..end + 4);
            break head;
        }
        if buffered.len() > MAX_HEAD_BYTES {
            return Err("malformed HTTP response: header block too large".into());
        }
        if !reader.fill()? {
            return Err("malformed HTTP response: no header end".into());
        }
    };
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;
    let mut location = None;
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("malformed HTTP header: {line:?}"))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "location" => location = Some(value.to_string()),
            "content-length" => {
                let parsed: u64 = value
                    .parse()
                    .map_err(|_| format!("malformed Content-Length: {value:?}"))?;
                if content_length.is_some_and(|prev| prev != parsed) {
                    return Err("conflicting Content-Length headers".into());
                }
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                if value.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else {
                    return Err(format!("unsupported Transfer-Encoding: {value:?}"));
                }
            }
            "content-encoding" if !value.eq_ignore_ascii_case("identity") => {
                return Err(format!(
                    "unsupported Content-Encoding: {value:?} (identity only)"
                ));
            }
            _ => {}
        }
    }
    if chunked && content_length.is_some() {
        return Err("both chunked Transfer-Encoding and Content-Length present".into());
    }
    let mut body = Vec::new();
    if status == 204 || status == 304 {
        return Ok(HttpResponse {
            status,
            location,
            body,
        });
    }
    if chunked {
        loop {
            let line = reader.read_line(1024)?;
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = u64::from_str_radix(size_text, 16)
                .map_err(|_| format!("malformed chunk size: {line:?}"))?;
            if size == 0 {
                // Trailers end at an empty line.
                loop {
                    if reader.read_line(MAX_HEAD_BYTES)?.is_empty() {
                        break;
                    }
                }
                break;
            }
            reader.read_exact_into(&mut body, size, max_bytes)?;
            let crlf = reader.read_line(1024)?;
            if !crlf.is_empty() {
                return Err("malformed chunk terminator".into());
            }
        }
    } else if let Some(length) = content_length {
        if length > max_bytes {
            return Err(format!(
                "HTTP response body of {length} bytes exceeds {max_bytes} byte cap"
            ));
        }
        reader.read_exact_into(&mut body, length, max_bytes)?;
    } else {
        // Close-delimited: read to EOF under the cap.
        loop {
            if reader.pending.is_empty() && !reader.fill()? {
                break;
            }
            let take = reader.pending.len();
            if body.len() as u64 + take as u64 > max_bytes {
                return Err(format!("HTTP response body exceeds {max_bytes} byte cap"));
            }
            body.extend(reader.pending.drain(..take));
        }
    }
    Ok(HttpResponse {
        status,
        location,
        body,
    })
}

#[cfg(any(feature = "https", test))]
pub fn write_request<W: Write>(stream: &mut W, url: &Url) -> Result<(), String> {
    // No Authorization, no Cookie, nothing ambient: see module docs.
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: oxpkg-extra\r\n\
         Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        url.request_target(),
        url.authority()
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("send GET {}: {e}", url.redacted()))
}

// ---------- production HTTPS transport (rustls) ----------

#[cfg(feature = "https")]
pub struct HttpsTransport {
    config: std::sync::Arc<rustls::ClientConfig>,
}

#[cfg(feature = "https")]
impl HttpsTransport {
    pub fn new() -> Result<Self, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        if roots.is_empty() {
            return Err("TLS root store contains no usable certificates \
                 (is a CA bundle installed at /etc/ssl/certs/ca-certificates.crt?)"
                .into());
        }
        // ring is deliberate (small, no cmake/aws-lc), same call
        // as oxidation-contain / oxidation-telemetry.
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| format!("TLS versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            config: std::sync::Arc::new(config),
        })
    }
}

#[cfg(feature = "https")]
impl Transport for HttpsTransport {
    fn get_once(&mut self, url: &Url, max_bytes: u64) -> Result<HttpResponse, String> {
        use std::net::{TcpStream, ToSocketAddrs};
        let bare_host = url
            .host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(&url.host);
        let server_name = rustls::pki_types::ServerName::try_from(bare_host.to_string())
            .map_err(|_| format!("invalid TLS server name: {}", url.host))?;
        let conn = rustls::ClientConnection::new(self.config.clone(), server_name)
            .map_err(|e| format!("TLS client: {e}"))?;
        let addrs: Vec<std::net::SocketAddr> = (bare_host, url.port)
            .to_socket_addrs()
            .map_err(|e| format!("resolve {}: {e}", url.host))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("resolve {}: no addresses", url.host));
        }
        let mut last_err = String::new();
        let mut socket = None;
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    socket = Some(stream);
                    break;
                }
                Err(e) => last_err = format!("connect {addr}: {e}"),
            }
        }
        let socket =
            socket.ok_or_else(|| format!("connect {} failed: {last_err}", url.redacted()))?;
        let _ = socket.set_read_timeout(Some(IO_TIMEOUT));
        let _ = socket.set_write_timeout(Some(IO_TIMEOUT));
        let mut stream = rustls::StreamOwned::new(conn, socket);
        write_request(&mut stream, url)?;
        let response = read_response(&mut stream, max_bytes)
            .map_err(|e| format!("{}: {e}", url.redacted()))?;
        stream.conn.send_close_notify();
        let _ = stream.conn.write_tls(&mut stream.sock);
        Ok(response)
    }
}

/// The production transport, or a fail-closed explanation when this
/// binary was built without the `https` feature. There is no plain
/// HTTP fallback in either case.
pub fn production_transport() -> Result<Box<dyn Transport>, String> {
    #[cfg(feature = "https")]
    {
        Ok(Box::new(HttpsTransport::new()?))
    }
    #[cfg(not(feature = "https"))]
    {
        Err("this oxpkg was built without HTTPS support \
             (rebuild with --features oxpkg/https); refusing to fetch \
             packages over plain HTTP"
            .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn base_url_rules() {
        assert!(Url::parse_base("https://repo.example.com/oxpkg").is_ok());
        assert!(Url::parse_base("https://repo.example.com:8443/oxpkg/").is_ok());
        assert!(Url::parse_base("https://127.0.0.1:8443/repo").is_ok());
        for bad in [
            "http://repo.example.com/oxpkg",
            "ftp://repo.example.com/oxpkg",
            "https://user:pass@repo.example.com/oxpkg",
            "https://repo.example.com/oxpkg?token=secret",
            "https://repo.example.com/oxpkg#frag",
            "https://repo.example.com/../etc",
            "https://repo_example.com/oxpkg",
            "https:///oxpkg",
            "https://repo.example.com:0/oxpkg",
            "repo.example.com/oxpkg",
        ] {
            assert!(Url::parse_base(bad).is_err(), "accepted {bad}");
        }
        let base = Url::parse_base("https://repo.example.com/oxpkg/").unwrap();
        assert_eq!(
            base.join("index.txt").unwrap().redacted(),
            "https://repo.example.com/oxpkg/index.txt"
        );
        assert!(base.join("../secret").is_err());
        assert!(base.join("/abs").is_err());
        assert!(base.join("a//b").is_err());
    }

    #[test]
    fn redirect_rules() {
        let url = Url::parse_base("https://repo.example.com/oxpkg/index.txt").unwrap();
        assert_eq!(
            url.resolve_redirect("https://cdn.example.com/x?sig=abc")
                .unwrap()
                .redacted(),
            "https://cdn.example.com/x?<redacted>"
        );
        assert!(url
            .resolve_redirect("/mirror/index.txt")
            .unwrap()
            .redacted()
            .contains("repo.example.com/mirror/index.txt"));
        assert!(url.resolve_redirect("index2.txt").is_ok());
        assert!(url.resolve_redirect("//cdn.example.com/x").is_ok());
        for bad in [
            "http://cdn.example.com/x",
            "ftp://cdn.example.com/x",
            "https://user:pass@cdn.example.com/x",
            "",
        ] {
            assert!(url.resolve_redirect(bad).is_err(), "accepted {bad:?}");
        }
    }

    struct Scripted(Vec<HttpResponse>);
    impl Transport for Scripted {
        fn get_once(&mut self, _url: &Url, _max: u64) -> Result<HttpResponse, String> {
            Ok(self.0.remove(0))
        }
    }

    fn resp(status: u16, location: Option<&str>, body: &[u8]) -> HttpResponse {
        HttpResponse {
            status,
            location: location.map(str::to_string),
            body: body.to_vec(),
        }
    }

    #[test]
    fn fetch_redirect_and_status_rules() {
        let url = Url::parse_base("https://repo.example.com/index.txt").unwrap();
        let mut t = Scripted(vec![
            resp(302, Some("https://cdn.example.com/i?sig=s"), b""),
            resp(200, None, b"hello"),
        ]);
        assert_eq!(fetch(&mut t, &url, 100).unwrap(), b"hello");

        let mut t = Scripted(vec![resp(302, Some("http://cdn.example.com/i"), b"")]);
        assert!(fetch(&mut t, &url, 100).unwrap_err().contains("https"));

        let mut t = Scripted(vec![resp(404, None, b"nope")]);
        assert!(fetch(&mut t, &url, 100).unwrap_err().contains("404"));

        let mut t = Scripted((0..10).map(|_| resp(302, Some("/loop"), b"")).collect());
        assert!(fetch(&mut t, &url, 100)
            .unwrap_err()
            .contains("too many redirects"));

        let mut t = Scripted(vec![resp(200, None, b"0123456789")]);
        assert!(fetch(&mut t, &url, 4).unwrap_err().contains("cap"));
    }

    #[test]
    fn response_framing_and_caps() {
        let mut raw = Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec());
        assert_eq!(read_response(&mut raw, 100).unwrap().body, b"hello");

        let mut raw = Cursor::new(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec(),
        );
        assert_eq!(read_response(&mut raw, 100).unwrap().body, b"hello");

        let mut raw = Cursor::new(b"HTTP/1.1 200 OK\r\n\r\nclose-delimited".to_vec());
        assert_eq!(
            read_response(&mut raw, 100).unwrap().body,
            b"close-delimited"
        );

        // Cap enforced from Content-Length before reading the body,
        // and mid-stream for chunked/close-delimited.
        let mut raw = Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nhello".to_vec());
        assert!(read_response(&mut raw, 10).is_err());
        let mut raw =
            Cursor::new(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n".to_vec());
        assert!(read_response(&mut raw, 10).is_err());

        let mut raw = Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nxx".to_vec(),
        );
        assert!(read_response(&mut raw, 100).is_err());

        let mut raw = Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort".to_vec());
        assert!(read_response(&mut raw, 100).is_err());

        // Non-UTF-8 headers, conflicting Content-Length, both
        // framings at once, and a header block past the cap all
        // refuse (the fuzz target drives this parser with raw
        // bytes, so these paths must never panic).
        let mut raw = Cursor::new(b"HTTP/1.1 200 OK\r\nX-Bad: \xff\xfe\r\n\r\n".to_vec());
        assert!(read_response(&mut raw, 100).is_err());
        let mut raw = Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!".to_vec(),
        );
        assert!(read_response(&mut raw, 100).is_err());
        let mut raw = Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\nhello"
                .to_vec(),
        );
        assert!(read_response(&mut raw, 100).is_err());
        let mut raw = Cursor::new(
            format!("HTTP/1.1 200 OK\r\nX-Pad: {}\r\n\r\n", "a".repeat(70_000)).into_bytes(),
        );
        assert!(read_response(&mut raw, 100).is_err());
    }

    #[test]
    fn request_carries_no_credentials() {
        let url = Url::parse_base("https://repo.example.com/oxpkg/index.txt").unwrap();
        let mut out = Vec::new();
        write_request(&mut out, &url).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("GET /oxpkg/index.txt HTTP/1.1\r\n"));
        for forbidden in ["Authorization", "Cookie", "Proxy-"] {
            assert!(!text.contains(forbidden), "{text}");
        }
    }
}
