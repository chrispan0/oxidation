//! Real HTTPS transport for registry pulls: rustls (ring
//! backend, TLS 1.2+1.3, native root store) with a minimal
//! HTTP/1.1 GET client. Same rustls pins as oxidation-telemetry.
//! Behind the `https` feature so the pull core stays
//! zero-dependency and offline-testable.
//!
//! Deliberately not a general HTTP client: GET only, https only,
//! no compression (`Accept-Encoding: identity`), redirects and
//! auth are the puller's job. `get` buffers with a hard cap
//! (manifests, tokens); `get_streaming` writes the body to a
//! sink as it arrives with the caller's byte cap enforced
//! before each write, so layers stream to disk and a hostile
//! or broken registry cannot fill memory or disk past the
//! descriptor size. Exceeding a cap is a loud error, never a
//! truncated blob.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::pull::{HttpRequest, HttpResponse, HttpTransport, StreamResponse};

/// In-memory body cap. Busybox-class layers are far below this;
/// multi-GB images need the streaming follow-up.
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const OVERALL_TIMEOUT: Duration = Duration::from_secs(600);

pub struct HttpsTransport {
    config: Arc<rustls::ClientConfig>,
}

impl HttpsTransport {
    pub fn new() -> Result<Self, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        if roots.is_empty() {
            return Err("TLS root store contains no usable certificates".into());
        }
        // ring is deliberate (small, no cmake/aws-lc), same call
        // as oxidation-telemetry.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| format!("TLS versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            config: Arc::new(config),
        })
    }
}

struct ParsedUrl {
    host: String,
    port: u16,
    authority: String,
    path: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("refusing non-https URL: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid URL authority in {url}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            let port: u16 = p.parse().map_err(|_| format!("invalid port in {url}"))?;
            (h.to_string(), port)
        }
        _ => (authority.to_string(), 443),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(format!("invalid URL host in {url}"));
    }
    Ok(ParsedUrl {
        host,
        port,
        authority: authority.to_string(),
        path: path.to_string(),
    })
}

impl HttpsTransport {
    fn open(
        &self,
        request: &HttpRequest,
    ) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
        let url = parse_url(&request.url)?;
        for (name, value) in &request.headers {
            if name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
                return Err(format!("refusing header with CRLF: {name}"));
            }
        }
        let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
            .map_err(|_| format!("invalid TLS server name: {}", url.host))?;
        let conn = rustls::ClientConnection::new(self.config.clone(), server_name)
            .map_err(|e| format!("TLS client: {e}"))?;
        let socket = connect(&url)?;
        let mut stream = rustls::StreamOwned::new(conn, socket);
        let mut req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            url.path, url.authority
        );
        for (name, value) in &request.headers {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| format!("send GET {}: {e}", request.url))?;
        Ok(stream)
    }
}

impl HttpTransport for HttpsTransport {
    fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, String> {
        let mut body: Vec<u8> = Vec::new();
        let head = self.get_streaming(request, &mut body, MAX_BODY_BYTES as u64)?;
        Ok(HttpResponse {
            status: head.status,
            headers: head.headers,
            body,
        })
    }

    fn get_streaming(
        &mut self,
        request: &HttpRequest,
        sink: &mut dyn Write,
        max_bytes: u64,
    ) -> Result<StreamResponse, String> {
        let mut stream = self.open(request)?;
        let deadline = Instant::now() + OVERALL_TIMEOUT;
        let mut reader = BufferedReader::new(&mut stream, deadline);
        let (status, headers) = reader.read_head()?;
        let bytes_written = reader.stream_body(&headers, sink, max_bytes)?;
        stream.conn.send_close_notify();
        let _ = stream.conn.write_tls(&mut stream.sock);
        Ok(StreamResponse {
            status,
            headers,
            bytes_written,
        })
    }
}

/// Incremental HTTP response reader over a TLS stream: header
/// block first (capped), then body framing (chunked /
/// content-length / close-delimited) streamed to a sink.
struct BufferedReader<'a, R: Read> {
    inner: &'a mut R,
    pending: std::collections::VecDeque<u8>,
    deadline: Instant,
    eof: bool,
}

impl<'a, R: Read> BufferedReader<'a, R> {
    fn new(inner: &'a mut R, deadline: Instant) -> Self {
        Self {
            inner,
            pending: std::collections::VecDeque::new(),
            deadline,
            eof: false,
        }
    }

    fn fill(&mut self) -> Result<bool, String> {
        if self.eof {
            return Ok(false);
        }
        if Instant::now() >= self.deadline {
            return Err("HTTPS response exceeded overall timeout".into());
        }
        let mut buf = [0u8; 64 * 1024];
        match self.inner.read(&mut buf) {
            Ok(0) => {
                self.eof = true;
                Ok(false)
            }
            Ok(n) => {
                self.pending.extend(&buf[..n]);
                Ok(true)
            }
            // rustls surfaces a peer that closes without
            // close_notify as UnexpectedEof; with Connection:
            // close, body framing is the judge of completeness.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                self.eof = true;
                Ok(false)
            }
            Err(e) => Err(format!("read HTTPS response: {e}")),
        }
    }

    fn read_head(&mut self) -> Result<(u16, Vec<(String, String)>), String> {
        loop {
            let buffered: Vec<u8> = self.pending.iter().copied().collect();
            if let Some(end) = find(&buffered, b"\r\n\r\n") {
                let head = std::str::from_utf8(&buffered[..end])
                    .map_err(|_| "malformed HTTP response: headers not UTF-8".to_string())?;
                let mut lines = head.split("\r\n");
                let status_line = lines.next().unwrap_or("");
                let status: u16 = status_line
                    .strip_prefix("HTTP/1.1 ")
                    .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
                    .and_then(|rest| rest.get(..3))
                    .and_then(|code| code.parse().ok())
                    .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;
                let mut headers = Vec::new();
                for line in lines {
                    if line.is_empty() {
                        continue;
                    }
                    let (name, value) = line
                        .split_once(':')
                        .ok_or_else(|| format!("malformed HTTP header: {line:?}"))?;
                    headers.push((name.trim().to_string(), value.trim().to_string()));
                }
                self.pending.drain(..end + 4);
                return Ok((status, headers));
            }
            if buffered.len() > 64 * 1024 {
                return Err("malformed HTTP response: header block too large".into());
            }
            if !self.fill()? {
                return Err("malformed HTTP response: no header end".into());
            }
        }
    }

    /// Write up to `want` body bytes to sink; returns bytes
    /// written (0 only at clean EOF).
    fn pump(
        &mut self,
        sink: &mut dyn Write,
        want: u64,
        written: &mut u64,
        max_bytes: u64,
    ) -> Result<u64, String> {
        let mut moved = 0u64;
        while moved < want {
            if self.pending.is_empty() && !self.fill()? {
                break;
            }
            let take = (want - moved).min(self.pending.len() as u64) as usize;
            if *written + take as u64 > max_bytes {
                return Err(format!(
                    "HTTPS response body exceeds cap ({max_bytes} bytes); refusing"
                ));
            }
            let chunk: Vec<u8> = self.pending.drain(..take).collect();
            sink.write_all(&chunk)
                .map_err(|e| format!("write streamed body: {e}"))?;
            *written += take as u64;
            moved += take as u64;
        }
        Ok(moved)
    }

    fn read_line(&mut self) -> Result<Option<String>, String> {
        loop {
            let buffered: Vec<u8> = self.pending.iter().copied().collect();
            if let Some(end) = find(&buffered, b"\r\n") {
                let line = std::str::from_utf8(&buffered[..end])
                    .map_err(|_| "chunked body: line not UTF-8".to_string())?
                    .to_string();
                self.pending.drain(..end + 2);
                return Ok(Some(line));
            }
            if buffered.len() > 8192 {
                return Err("chunked body: line too long".into());
            }
            if !self.fill()? {
                return Ok(None);
            }
        }
    }

    fn stream_body(
        &mut self,
        headers: &[(String, String)],
        sink: &mut dyn Write,
        max_bytes: u64,
    ) -> Result<u64, String> {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let mut written = 0u64;
        if header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
            loop {
                let line = self
                    .read_line()?
                    .ok_or("chunked body: missing chunk size line")?;
                let size = u64::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                    .map_err(|_| format!("chunked body: bad chunk size {line:?}"))?;
                if size == 0 {
                    // Trailer lines until an empty line.
                    loop {
                        match self.read_line()? {
                            Some(line) if !line.is_empty() => {}
                            _ => break,
                        }
                    }
                    return Ok(written);
                }
                let moved = self.pump(sink, size, &mut written, max_bytes)?;
                if moved != size {
                    return Err("chunked body: truncated chunk".into());
                }
                match self.read_line()? {
                    Some(line) if line.is_empty() => {}
                    _ => return Err("chunked body: missing CRLF after chunk".into()),
                }
            }
        }
        if let Some(len) = header("content-length") {
            let len: u64 = len
                .parse()
                .map_err(|_| format!("invalid Content-Length: {len}"))?;
            let moved = self.pump(sink, len, &mut written, max_bytes)?;
            if moved != len {
                return Err(format!(
                    "truncated HTTP body: Content-Length {len}, got {moved}"
                ));
            }
            return Ok(written);
        }
        // Close-delimited body.
        loop {
            let moved = self.pump(sink, u64::MAX, &mut written, max_bytes)?;
            if moved == 0 {
                return Ok(written);
            }
        }
    }
}

fn connect(url: &ParsedUrl) -> Result<TcpStream, String> {
    let addresses = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}: {e}", url.host))?;
    let mut last_error = None;
    for addr in addresses.take(4) {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(socket) => {
                socket
                    .set_read_timeout(Some(IO_TIMEOUT))
                    .map_err(|e| format!("socket timeout: {e}"))?;
                socket
                    .set_write_timeout(Some(IO_TIMEOUT))
                    .map_err(|e| format!("socket timeout: {e}"))?;
                return Ok(socket);
            }
            Err(e) => last_error = Some(e),
        }
    }
    Err(format!(
        "connect {}:{}: {}",
        url.host,
        url.port,
        last_error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no addresses".into())
    ))
}

#[cfg(test)]
fn parse_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let header_end = find(raw, b"\r\n\r\n").ok_or("malformed HTTP response: no header end")?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "malformed HTTP response: headers not UTF-8".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("malformed HTTP header: {line:?}"))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let body_raw = &raw[header_end + 4..];
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let body = if header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(body_raw)?
    } else if let Some(len) = header("content-length") {
        let len: usize = len
            .parse()
            .map_err(|_| format!("invalid Content-Length: {len}"))?;
        if body_raw.len() < len {
            return Err(format!(
                "truncated HTTP body: Content-Length {len}, got {}",
                body_raw.len()
            ));
        }
        body_raw[..len].to_vec()
    } else {
        body_raw.to_vec()
    };
    if body.len() > MAX_BODY_BYTES {
        return Err("HTTP body exceeds in-memory cap".into());
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = find(&raw[pos..], b"\r\n")
            .map(|i| pos + i)
            .ok_or("chunked body: missing chunk size line")?;
        let size_text = std::str::from_utf8(&raw[pos..line_end])
            .map_err(|_| "chunked body: size not UTF-8".to_string())?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| format!("chunked body: bad chunk size {size_text:?}"))?;
        pos = line_end + 2;
        if size == 0 {
            return Ok(out);
        }
        // size > remaining, not pos + size: the sum can overflow
        // usize for a hostile near-usize::MAX chunk size after a
        // valid first chunk (pos > 0). pos <= raw.len() here:
        // it sits just past a CRLF found inside raw.
        let remaining = raw.len() - pos;
        if size > remaining || remaining - size < 2 {
            return Err("chunked body: truncated chunk".into());
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        if out.len() > MAX_BODY_BYTES {
            return Err("chunked body exceeds in-memory cap".into());
        }
        pos += size;
        if &raw[pos..pos + 2] != b"\r\n" {
            return Err("chunked body: missing CRLF after chunk".into());
        }
        pos += 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello");
        assert_eq!(r.header("content-type"), Some("application/json"));
    }

    #[test]
    fn parses_chunked_response() {
        let raw = b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://storage.example.net/x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 307);
        assert_eq!(r.body, b"hello world");
    }

    #[test]
    fn rejects_truncated_and_malformed() {
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort").is_err());
        assert!(parse_response(b"nonsense").is_err());
        // Regression: a near-usize::MAX chunk size after a valid
        // first chunk overflowed `pos + size + 2`.
        let hostile = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n{:x}\r\nx",
            usize::MAX
        );
        assert!(parse_response(hostile.as_bytes()).is_err());
        assert!(parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n"
        )
        .is_err());
    }

    #[test]
    fn streaming_body_framings_and_cap() {
        let run = |raw: &[u8], cap: u64| -> Result<(u16, Vec<u8>), String> {
            let mut cursor = std::io::Cursor::new(raw.to_vec());
            let mut reader =
                BufferedReader::new(&mut cursor, Instant::now() + Duration::from_secs(5));
            let (status, headers) = reader.read_head()?;
            let mut sink: Vec<u8> = Vec::new();
            reader.stream_body(&headers, &mut sink, cap)?;
            Ok((status, sink))
        };
        let (status, body) = run(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA",
            100,
        )
        .unwrap();
        assert_eq!((status, body.as_slice()), (200, b"hello".as_slice()));
        let (_, body) = run(
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://storage.example.net/x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n",
            100,
        )
        .unwrap();
        assert_eq!(body, b"hello world");
        let (_, body) = run(b"HTTP/1.1 200 OK\r\n\r\nclose-delimited", 100).unwrap();
        assert_eq!(body, b"close-delimited");
        // Cap enforced mid-stream, truncation named.
        assert!(run(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789",
            4
        )
        .is_err());
        assert!(run(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", 100).is_err());
        assert!(run(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n",
            100
        )
        .is_err());
    }

    #[test]
    fn url_parsing_is_https_only() {
        let u =
            parse_url("https://registry-1.docker.io/v2/library/busybox/manifests/latest").unwrap();
        assert_eq!(u.host, "registry-1.docker.io");
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/v2/library/busybox/manifests/latest");
        assert!(parse_url("http://registry-1.docker.io/v2/").is_err());
        assert!(parse_url("https://user@host.example/v2/").is_err());
        let u = parse_url("https://localhost:5000/v2/").unwrap();
        assert_eq!(u.port, 5000);
    }
}
