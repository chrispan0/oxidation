//! Real HTTPS transport for registry pulls: rustls (ring
//! backend, TLS 1.2+1.3, native root store) with a minimal
//! HTTP/1.1 GET client. Same rustls pins as oxidation-telemetry.
//! Behind the `https` feature so the pull core stays
//! zero-dependency and offline-testable.
//!
//! Deliberately not a general HTTP client: GET only, https only,
//! no compression (`Accept-Encoding: identity`), redirects and
//! auth are the puller's job. Bodies are held in memory with a
//! hard cap; streaming large layers to disk is a recorded gap
//! (docs/pure-containers.md), and exceeding the cap is a loud
//! error, never a truncated blob (digest check would catch it
//! anyway, but failing early is cheaper).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::pull::{HttpRequest, HttpResponse, HttpTransport};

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

impl HttpTransport for HttpsTransport {
    fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, String> {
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

        let raw = read_capped(&mut stream, MAX_BODY_BYTES + 64 * 1024)?;
        stream.conn.send_close_notify();
        let _ = stream.conn.write_tls(&mut stream.sock);
        parse_response(&raw)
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

fn read_capped(stream: &mut impl Read, cap: usize) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + OVERALL_TIMEOUT;
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err("HTTPS response exceeded overall timeout".into());
        }
        match stream.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len() + n > cap {
                    return Err(format!(
                        "HTTPS response exceeds in-memory cap ({cap} bytes); \
                         streaming pull is not implemented yet"
                    ));
                }
                out.extend_from_slice(&buf[..n]);
            }
            // rustls surfaces a peer that closes without
            // close_notify as UnexpectedEof; with Connection:
            // close and a complete Content-Length/chunked body
            // already buffered, parse_response is the judge.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => {
                return Ok(out);
            }
            Err(e) => return Err(format!("read HTTPS response: {e}")),
        }
    }
}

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
        if pos + size + 2 > raw.len() {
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
        assert!(parse_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n"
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
