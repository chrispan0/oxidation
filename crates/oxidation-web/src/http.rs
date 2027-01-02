use crate::auth::{self, CredentialKind, SessionRevocations, Token};
use crate::mutations::{
    parse_mutation_body, Action, Executor, MutationConfig, SystemExecutor, MAX_BODY,
};
use crate::probes::*;
use crate::throttle::{AuthThrottle, Failure, LOCKOUT_SECS};
use crate::{json_escape, status_json, ui, Interface, Mount};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub code: u16,
    pub content_type: &'static str,
    pub body: String,
    pub allow: Option<&'static str>,
    /// Emit `WWW-Authenticate: Bearer` (401 responses).
    pub challenge: bool,
    pub set_cookie: Option<String>,
    /// Emit `Retry-After: <secs>` (429 lockout responses).
    pub retry_after: Option<u64>,
}

impl Response {
    fn new(code: u16, content_type: &'static str, body: String) -> Self {
        Self {
            code,
            content_type,
            body,
            allow: None,
            challenge: false,
            set_cookie: None,
            retry_after: None,
        }
    }

    fn json(code: u16, body: String) -> Self {
        Self::new(code, "application/json", body)
    }

    fn error(code: u16, error: &str) -> Self {
        Self::json(code, format!(r#"{{"error":{}}}"#, quote(error)))
    }

    fn reason(&self) -> &'static str {
        match self.code {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            403 => "Forbidden",
            405 => "Method Not Allowed",
            409 => "Conflict",
            411 => "Length Required",
            413 => "Content Too Large",
            415 => "Unsupported Media Type",
            429 => "Too Many Requests",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            _ => "Error",
        }
    }
}

fn quote(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

fn array(values: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", values.into_iter().collect::<Vec<_>>().join(","))
}

fn optional_string(value: Option<&str>) -> String {
    value.map_or_else(|| "null".into(), quote)
}

fn number<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "null".into(), |n| n.to_string())
}

fn unavailable(error: &str) -> String {
    format!(r#""available":false,"error":{}"#, quote(error))
}

fn probe<T>(result: Probe<T>, fields: impl FnOnce(T) -> String) -> String {
    match result {
        Ok(value) => format!(r#""available":true,{}"#, fields(value)),
        Err(error) => unavailable(&error),
    }
}

fn service_fields(list: ServiceList) -> String {
    let units = array(list.units.iter().map(|s| {
        format!(
            r#"{{"unit":{},"load":{},"active":{},"sub":{},"description":{}}}"#,
            quote(&s.unit),
            quote(&s.load),
            quote(&s.active),
            quote(&s.sub),
            quote(&s.description)
        )
    }));
    let c = list.counts;
    format!(
        r#""units":{units},"summary":{{"total":{},"active":{},"failed":{},"inactive":{},"other":{}}},"truncated":{},"counts_partial":{}"#,
        c.total, c.active, c.failed, c.inactive, c.other, list.truncated, list.counts_partial
    )
}

fn line_fields(lines: &Lines) -> String {
    format!(
        r#""lines":{},"truncated":{}"#,
        array(lines.lines.iter().map(|line| quote(line))),
        lines.truncated
    )
}

fn storage_fields(mounts: Vec<Mount>) -> String {
    let mounts = array(mounts.iter().map(|mount| {
        let usage = mount.usage.as_ref();
        format!(
            r#"{{"source":{},"mountpoint":{},"filesystem":{},"size":{},"used":{},"avail":{},"use_percent":{}}}"#,
            quote(&mount.source),
            quote(&mount.mountpoint),
            quote(&mount.filesystem),
            optional_string(usage.map(|u| u.size.as_str())),
            optional_string(usage.map(|u| u.used.as_str())),
            optional_string(usage.map(|u| u.avail.as_str())),
            optional_string(usage.map(|u| u.use_percent.as_str())),
        )
    }));
    format!(r#""mounts":{mounts}"#)
}

fn net_fields(interfaces: Vec<Interface>) -> String {
    let interfaces = array(interfaces.iter().map(|interface| {
        let counters = interface.counters.as_ref();
        format!(
            concat!(
                r#"{{"name":{},"operstate":{},"mac_address":{},"mtu":{},"speed_mbps":{},"loopback":{},"#,
                r#""rx_bytes":{},"rx_packets":{},"tx_bytes":{},"tx_packets":{}}}"#,
            ),
            quote(&interface.name),
            optional_string(interface.operstate.as_deref()),
            optional_string(interface.mac_address.as_deref()),
            number(interface.mtu),
            number(interface.speed_mbps),
            interface.loopback,
            number(counters.map(|c| c.rx_bytes)),
            number(counters.map(|c| c.rx_packets)),
            number(counters.map(|c| c.tx_bytes)),
            number(counters.map(|c| c.tx_packets)),
        )
    }));
    format!(r#""interfaces":{interfaces}"#)
}

fn update_json(update: Update) -> String {
    let status = probe(update.status, |s| {
        format!(
            r#""booted":{},"staged":{},"rollback":{},{}"#,
            optional_string(s.booted.as_deref()),
            optional_string(s.staged.as_deref()),
            optional_string(s.rollback.as_deref()),
            line_fields(&s.summary)
        )
    });
    format!(
        r#"{{{status},"bootc_present":{},"ostree_booted":{},"mutations_note":{}}}"#,
        update.bootc_present,
        update.ostree_booted,
        quote(MUTATIONS_NOTE)
    )
}

fn health_json(health: Health) -> String {
    let checks = array(health.checks.iter().map(|c| {
        format!(
            r#"{{"name":{},"level":{},"detail":{}}}"#,
            quote(c.name),
            quote(c.level.label()),
            quote(&c.detail)
        )
    }));
    let mem = health.inputs.memory.as_ref();
    format!(
        r#"{{"level":{},"checks":{checks},"memory_total_kib":{},"memory_available_kib":{},"memory_available_percent":{},"load1":{},"cpus":{},"load_per_cpu":{}}}"#,
        quote(health.level.label()),
        number(mem.map(|m| m.total_kib)),
        number(mem.map(|m| m.available_kib)),
        number(health.memory_available_percent),
        number(health.inputs.load1),
        number(health.inputs.cpus),
        number(health.load_per_cpu)
    )
}

fn decode(text: &str, query: bool) -> Result<String, &'static str> {
    let hex = |byte: u8| (byte as char).to_digit(16).map(|n| n as u8);
    let mut bytes = text.bytes();
    let mut decoded = Vec::with_capacity(text.len());
    while let Some(byte) = bytes.next() {
        decoded.push(match byte {
            b'%' => {
                let hi = bytes
                    .next()
                    .and_then(hex)
                    .ok_or("invalid percent encoding")?;
                let lo = bytes
                    .next()
                    .and_then(hex)
                    .ok_or("invalid percent encoding")?;
                hi * 16 + lo
            }
            b'+' if query => b' ',
            _ => byte,
        });
    }
    String::from_utf8(decoded).map_err(|_| "invalid UTF-8 encoding")
}

fn query_params(query: &str, known: &[&str]) -> Result<BTreeMap<String, String>, &'static str> {
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        // Unknown parameters do not influence routing or validation.
        if let Ok(key) = decode(key, true) {
            if known.contains(&key.as_str()) {
                params.insert(key, decode(value, true)?);
            }
        }
    }
    Ok(params)
}

fn service_state(query: &str) -> Result<Option<String>, &'static str> {
    let mut params = query_params(query, &["state"])?;
    match params.get("state").map(String::as_str) {
        None | Some("failed" | "active" | "inactive") => Ok(params.remove("state")),
        _ => Err("state must be failed, active, or inactive"),
    }
}

fn log_options(query: &str) -> Result<LogOptions, &'static str> {
    let mut params = query_params(query, &["lines", "unit", "priority"])?;
    let lines = match params.remove("lines") {
        None => 100,
        Some(raw) => {
            let (negative, digits) = raw
                .strip_prefix('-')
                .map_or((false, raw.as_str()), |s| (true, s));
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err("lines must be an integer");
            }
            if negative {
                1
            } else {
                digits.parse::<usize>().unwrap_or(500).clamp(1, 500)
            }
        }
    };
    let unit = params.remove("unit");
    if unit.as_deref().is_some_and(|s| !valid_unit(s)) {
        return Err("invalid service unit");
    }
    let priority = params.remove("priority");
    if priority.as_deref().is_some_and(|s| !valid_priority(s)) {
        return Err(
            "priority must be emerg, alert, crit, err, warning, notice, info, debug, or 0–7",
        );
    }
    Ok(LogOptions {
        lines,
        unit,
        priority,
    })
}

/// Route using injected read-only probes, independent of sockets.
pub fn route(method: &str, target: &str, probes: &dyn Probes) -> Response {
    if !matches!(method, "GET" | "HEAD") {
        return Response {
            allow: Some("GET, HEAD"),
            ..Response::error(405, MUTATIONS_NOTE)
        };
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let json = match path {
        "/" | "/index.html" => {
            let status = probes.status();
            let services = probes.services(None);
            let health = health(&services, probes.health_inputs());
            return Response::new(
                200,
                "text/html; charset=utf-8",
                ui::index(&status, &services, &health, &probes.update()),
            );
        }
        "/healthz" => return Response::new(200, "text/plain; charset=utf-8", "ok\n".into()),
        "/api/status" => status_json(&probes.status()),
        "/api/services" => {
            let state = match service_state(query) {
                Ok(state) => state,
                Err(error) => return Response::error(400, error),
            };
            format!(
                "{{{}}}",
                probe(probes.services(state.as_deref()), service_fields)
            )
        }
        "/api/logs" => {
            let options = match log_options(query) {
                Ok(options) => options,
                Err(error) => return Response::error(400, error),
            };
            let result = probe(probes.logs(&options), |lines| line_fields(&lines));
            format!(r#"{{{result},"note":{}}}"#, quote(JOURNAL_NOTE))
        }
        "/api/update" => update_json(probes.update()),
        "/api/deployments" => {
            let fields = probe(probes.deployments(), |s| {
                format!(
                    r#""bootc_booted":true,"booted":{},"staged":{},"rollback":{}"#,
                    quote(&s.booted),
                    optional_string(s.staged.as_deref()),
                    optional_string(s.rollback.as_deref()),
                )
            });
            format!("{{{fields}}}")
        }
        "/api/storage" => format!("{{{}}}", probe(probes.storage(), storage_fields)),
        "/api/net" => format!("{{{}}}", probe(probes.net(), net_fields)),
        "/api/update/check" if method == "HEAD" => {
            return Response::json(
                200,
                r#"{"available":null,"note":"HEAD skips the registry check; use GET"}"#.into(),
            )
        }
        "/api/update/check" => {
            let checked = probes.update_check();
            let result = probe(checked.result, |lines| line_fields(&lines));
            format!(
                r#"{{{result},"checked_at_unix":{},"cached":{},"update_available":{},"mutations_note":{}}}"#,
                checked.checked_at_unix,
                checked.cached,
                number(checked.update_available),
                quote(MUTATIONS_NOTE)
            )
        }
        "/api/health" => health_json(health(&probes.services(None), probes.health_inputs())),
        path if path.starts_with("/api/services/") => {
            let Ok(unit) = decode(&path["/api/services/".len()..], false) else {
                return Response::error(400, "invalid service unit encoding");
            };
            if !valid_unit(&unit) {
                return Response::error(400, "invalid service unit");
            }
            let result = probe(probes.service_detail(&unit), |properties| {
                let pairs = properties
                    .iter()
                    .map(|(key, value)| format!("{}:{}", quote(key), quote(value)))
                    .collect::<Vec<_>>();
                format!(r#""properties":{{{}}}"#, pairs.join(","))
            });
            format!("{{{result}}}")
        }
        _ => return Response::error(404, "not found"),
    };
    Response::json(200, json)
}

const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_CAP: usize = 8192;
/// Whole request head (line + headers) cap. Headers carry the auth
/// token, so this stays small; oversized heads are rejected, and no
/// header value is ever logged.
const HEAD_CAP: usize = 16_384;
/// Delay before answering a failed authentication, to slow guessing.
const AUTH_FAILURE_DELAY: Duration = Duration::from_millis(250);

struct RequestHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    content_length: Option<usize>,
    /// TCP peer address (never a forwarded header); keys the lockout.
    peer: Option<IpAddr>,
}

fn framing_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Split a buffered request into head bytes and any body bytes that
/// arrived in the same read. Discarding the tail (the old behaviour)
/// would lose mutation bodies and invite request smuggling.
fn split_head(buffer: &[u8]) -> Option<(&[u8], &[u8])> {
    // Earliest terminator wins, so a CRLF blank line inside a JSON
    // body cannot be mistaken for the head terminator of an
    // LF-terminated request (or vice versa) depending on how TCP
    // chunked the reads.
    let crlf = buffer.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = buffer.windows(2).position(|w| w == b"\n\n");
    match (crlf, lf) {
        (Some(c), Some(l)) if l < c => Some((&buffer[..l + 2], &buffer[l + 2..])),
        (Some(c), _) => Some((&buffer[..c + 4], &buffer[c + 4..])),
        (None, Some(l)) => Some((&buffer[..l + 2], &buffer[l + 2..])),
        (None, None) => None,
    }
}

/// Validate body framing: exactly the declared Content-Length is
/// read. Duplicate lengths, Transfer-Encoding, and Expect are
/// rejected outright rather than interpreted, and POST requires an
/// explicit length (possibly 0).
fn content_length(method: &str, headers: &[(String, String)]) -> io::Result<Option<usize>> {
    let mut length = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("transfer-encoding") || name.eq_ignore_ascii_case("expect") {
            return Err(framing_error("unsupported request framing"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(framing_error("duplicate content-length"));
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(framing_error("invalid content-length"));
            }
            let parsed: usize = value
                .parse()
                .map_err(|_| framing_error("invalid content-length"))?;
            if parsed > MAX_BODY {
                return Err(framing_error("request body too large"));
            }
            length = Some(parsed);
        }
    }
    if method == "POST" && length.is_none() {
        return Err(framing_error("content-length required"));
    }
    Ok(length)
}

/// Read and parse one request (head + exact body) with hard size
/// caps and a single deadline. Header values are returned for auth
/// checks only; callers must never log them.
fn request_head(stream: &TcpStream) -> io::Result<RequestHead> {
    let deadline = Instant::now() + SOCKET_TIMEOUT;
    let mut reader = BufReader::with_capacity(HEAD_CAP, stream);
    let mut buffer = Vec::new();
    let (head_bytes, mut body) = loop {
        if let Some((head, rest)) = split_head(&buffer) {
            break (head.to_vec(), rest.to_vec());
        }
        if buffer.len() >= HEAD_CAP {
            return Err(framing_error("oversized request head"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            // EOF before a complete head is an error, not a request.
            return Err(framing_error("incomplete request head"));
        }
        let take = chunk.len().min(HEAD_CAP - buffer.len());
        buffer.extend_from_slice(&chunk[..take]);
        reader.consume(take);
    };
    let mut head = parse_head(&head_bytes)?;
    head.peer = stream.peer_addr().ok().map(|addr| addr.ip());
    let expected = head.content_length.unwrap_or(0);
    if body.len() > expected {
        return Err(framing_error("bytes beyond declared content-length"));
    }
    while body.len() < expected {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let mut chunk = vec![0u8; expected - body.len()];
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Err(framing_error("incomplete request body"));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    head.body = body;
    Ok(head)
}

fn parse_head(head: &[u8]) -> io::Result<RequestHead> {
    let invalid = || framing_error("invalid request head");
    let text = std::str::from_utf8(head).map_err(|_| invalid())?;
    let mut lines = text.lines();
    let request_line = lines.next().ok_or_else(invalid)?;
    if request_line.len() >= REQUEST_CAP {
        return Err(invalid());
    }
    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3
        || parts[0].is_empty()
        || !parts[0]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-')
        || !parts[1].starts_with('/')
        || parts[1].bytes().any(|b| b.is_ascii_control())
        || !matches!(parts[2], "HTTP/1.0" | "HTTP/1.1")
    {
        return Err(invalid());
    }
    let (method, target) = (parts[0].to_string(), parts[1].to_string());
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        // Reject obs-fold and control characters outright.
        if line.starts_with([' ', '\t']) || line.bytes().any(|b| b.is_ascii_control()) {
            return Err(invalid());
        }
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        let name = name.trim();
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(invalid());
        }
        headers.push((name.to_string(), value.trim().to_string()));
        if headers.len() > 64 {
            return Err(invalid());
        }
    }
    let content_length = content_length(&method, &headers)?;
    Ok(RequestHead {
        method,
        target,
        headers,
        body: Vec::new(),
        content_length,
        peer: None,
    })
}

fn write_response(
    mut stream: TcpStream,
    response: Response,
    head_only: bool,
    timeout: Duration,
    hsts: bool,
) {
    let mut bytes = Vec::with_capacity(response.body.len() + 1024);
    if write_message(&mut bytes, &response, head_only, hsts).is_ok() {
        // Broken pipes, resets and slow readers all end here: the
        // connection is closed either way and there is nobody to tell.
        let _ = write_by_deadline(&mut stream, &bytes, Instant::now() + timeout);
    }
}

/// Write all of `bytes` before `deadline`. A per-call write timeout
/// alone lets a reader that drains a few bytes per interval hold a
/// worker (and a connection slot) indefinitely.
fn write_by_deadline(
    stream: &mut TcpStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_write_timeout(Some(remaining))?;
        match stream.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Standard base64 (RFC 4648, padded), for CSP hash sources.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63])
            } else {
                '='
            });
        }
    }
    out
}

/// CSP sent on every response. The two inline scripts (dashboard and
/// login page) are compile-time constants pinned by SHA-256, so script
/// execution needs no 'unsafe-inline' and injected markup cannot run
/// script. Inline styles stay allowed (style attributes and <style>).
fn content_security_policy() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        let hash = |script: &str| format!("'sha256-{}'", base64(&auth::sha256(script.as_bytes())));
        format!(
            "default-src 'self'; style-src 'unsafe-inline'; script-src {} {}; \
             base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
            hash(ui::SCRIPT),
            hash(auth::LOGIN_SCRIPT)
        )
    })
}

fn write_message(
    mut writer: impl Write,
    response: &Response,
    head_only: bool,
    hsts: bool,
) -> io::Result<()> {
    let allow = response
        .allow
        .map_or_else(String::new, |value| format!("Allow: {value}\r\n"));
    let challenge = if response.challenge {
        "WWW-Authenticate: Bearer\r\n"
    } else {
        ""
    };
    let cookie = response
        .set_cookie
        .as_ref()
        .map_or_else(String::new, |value| format!("Set-Cookie: {value}\r\n"));
    let hsts = if hsts {
        "Strict-Transport-Security: max-age=31536000\r\n"
    } else {
        ""
    };
    let retry = response
        .retry_after
        .map_or_else(String::new, |secs| format!("Retry-After: {secs}\r\n"));
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         X-Frame-Options: DENY\r\nCross-Origin-Opener-Policy: same-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()\r\n\
         Content-Security-Policy: {}\r\n\
         {hsts}{allow}{challenge}{retry}{cookie}Connection: close\r\n\r\n",
        response.code,
        response.reason(),
        response.content_type,
        response.body.len(),
        content_security_policy(),
    );
    writer.write_all(head.as_bytes())?;
    if !head_only {
        writer.write_all(response.body.as_bytes())?;
    }
    Ok(())
}

/// Server configuration beyond the bind address.
#[derive(Clone, Default)]
pub struct ServeConfig {
    /// When set, every route except `GET /healthz` requires this token.
    pub token: Option<Token>,
    /// Permit a non-loopback bind with no token. Off by default: the
    /// server refuses to expose an unauthenticated dashboard. Only for
    /// deployments where an authenticating proxy is the sole client.
    pub allow_unauthenticated_nonloopback: bool,
    /// Explicit opt-in to serving on a non-loopback (LAN) address.
    /// Off by default: even with a token, a non-loopback bind is
    /// refused until the operator passes --allow-lan, so changing
    /// --bind alone can never quietly expose the dashboard. The
    /// token stays mandatory; this flag never replaces it.
    pub allow_lan: bool,
    /// Add `Secure` to the login cookie (TLS reverse-proxy deployments).
    pub cookie_secure: bool,
    /// Opt-in authenticated mutations. Disabled by default; see
    /// `crate::mutations` for the fail-closed policy.
    pub mutations: MutationConfig,
    /// Mutation executor override (tests). `None` runs the real
    /// absolute-path systemctl/bootc executor.
    pub executor: Option<Arc<dyn Executor>>,
    /// Brute-force lockout state for bearer-token guessing.
    pub throttle: Arc<AuthThrottle>,
    /// Server-side session revocation (logout, restart).
    pub sessions: Arc<SessionRevocations>,
}

fn unauthorized(browser_page: bool) -> Response {
    if browser_page {
        Response {
            challenge: true,
            ..Response::new(401, "text/html; charset=utf-8", auth::login_page())
        }
    } else {
        Response {
            challenge: true,
            ..Response::error(401, "authentication required")
        }
    }
}

/// A recognised mutation route: POST /api/update/check or
/// POST /api/services/{unit}/{start|stop|restart}. The error arm
/// carries the action so invalid-unit denials can be audit-logged.
type MutationRoute = Result<(Action, Option<String>), (Action, Response)>;

fn mutation_route(path: &str) -> Option<MutationRoute> {
    if path == "/api/update/check" {
        return Some(Ok((Action::UpdateCheck, None)));
    }
    let rest = path.strip_prefix("/api/services/")?;
    let (unit, action) = rest.rsplit_once('/')?;
    let action = Action::parse(action)?;
    let unit = match decode(unit, false) {
        Ok(unit) if valid_unit(&unit) => unit,
        _ => return Some(Err((action, Response::error(400, "invalid service unit")))),
    };
    Some(Ok((action, Some(unit))))
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// CSRF defence for mutations, on top of token auth and the
/// SameSite=Strict cookie: a custom header a cross-site form cannot
/// set, a same-origin fetch check, and Origin pinned to the Host
/// header. Cookie-authenticated requests must present Origin
/// (browsers always do on POST); explicit bearer <redacted> may omit it.
fn csrf_check(headers: &[(String, String)], kind: CredentialKind) -> Result<(), String> {
    if header_values(headers, "x-oxidation-csrf") != ["1"] {
        return Err("mutations require header X-Oxidation-CSRF: 1".into());
    }
    let fetch_site = header_values(headers, "sec-fetch-site");
    if fetch_site.len() > 1 || fetch_site.first().is_some_and(|v| *v != "same-origin") {
        return Err("cross-site mutation requests are refused".into());
    }
    let origins = header_values(headers, "origin");
    let hosts = header_values(headers, "host");
    if origins.len() > 1 || hosts.len() > 1 {
        return Err("duplicate Origin or Host header".into());
    }
    match origins.first() {
        None if kind == CredentialKind::Cookie => {
            Err("cookie-authenticated mutations require an Origin header".into())
        }
        None => Ok(()),
        Some(origin) => {
            let host = hosts.first().copied().unwrap_or("");
            let host_ok = !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b));
            if !host_ok
                || (*origin != format!("http://{host}") && *origin != format!("https://{host}"))
            {
                return Err("Origin does not match Host".into());
            }
            Ok(())
        }
    }
}

/// DNS-rebinding guard for the unauthenticated loopback mode: a hostile
/// page can point its own name at 127.0.0.1 and then read responses as
/// same-origin, but it cannot make a browser send a loopback Host. A
/// request with no Host at all is not from a browser and is allowed.
fn loopback_host(headers: &[(String, String)]) -> bool {
    match header_values(headers, "host").as_slice() {
        [] => true,
        [host] => host_is_loopback(host),
        _ => false,
    }
}

fn host_is_loopback(host: &str) -> bool {
    let port_ok = |port: &str| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = host.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            return false;
        };
        let tail_ok = tail.is_empty() || tail.strip_prefix(':').is_some_and(port_ok);
        return tail_ok && addr.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
    }
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port_ok(port) => name,
        Some(_) => return false,
        None => host,
    };
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

fn mutations_json(config: &ServeConfig) -> String {
    let mutations = &config.mutations;
    let effective = mutations.enabled && config.token.is_some() && mutations.validate(true).is_ok();
    let units = if effective {
        array(mutations.allowlist.iter().map(|u| quote(u)))
    } else {
        "[]".into()
    };
    format!(
        r#"{{"enabled":{effective},"dry_run_only":{},"allow_update_check":{},"units":{units},"actions":["start","stop","restart"],"note":{}}}"#,
        mutations.dry_run_only,
        effective && mutations.allow_update_check,
        quote(MUTATIONS_NOTE),
    )
}

fn mutation_response(
    code: u16,
    action: Action,
    unit: Option<&str>,
    dry_run: bool,
    executed: bool,
    extra: &str,
) -> Response {
    let command = array(
        action
            .command_preview(unit)
            .into_iter()
            .map(|part| quote(&part)),
    );
    Response::json(
        code,
        format!(
            r#"{{"ok":{},"action":{},"unit":{},"dry_run":{dry_run},"executed":{executed},"command":{command},"confirm_required":{}{extra}}}"#,
            code == 200,
            quote(action.label()),
            optional_string(unit),
            quote(&action.confirm_phrase(unit)),
        ),
    )
}

/// Handle one authenticated mutation request. Every denial and
/// every execution is audit-logged; the intent record must be
/// written before the executor runs, and a failed outcome record
/// poisons further executes until restart.
fn handle_mutation(
    head: &RequestHead,
    config: &ServeConfig,
    kind: CredentialKind,
    action: Action,
    unit: Option<String>,
) -> Response {
    let mutations = &config.mutations;
    let unit_ref = unit.as_deref();
    let peer = head.peer;
    let deny = |code: u16, error: &str| {
        let _ = mutations.audit("denied", peer, action, unit_ref, "denied", error);
        Response::error(code, error)
    };
    if let Err(error) = mutations.validate(config.token.is_some()) {
        // The detail can name filesystem paths: audit it, do not echo it.
        let _ = mutations.audit("denied", peer, action, unit_ref, "denied", &error);
        return Response::error(503, "mutation configuration is invalid; see the server log");
    }
    if !mutations.enabled {
        return deny(
            403,
            "mutations are disabled; enable them explicitly with an allowlist (see docs/web-ui-mutations.md)",
        );
    }
    match (action, unit_ref) {
        (Action::UpdateCheck, _) if !mutations.allow_update_check => {
            return deny(403, "update-check mutation is not enabled");
        }
        (_, Some(unit)) if !mutations.unit_allowed(unit) => {
            return deny(403, "unit is not in the mutation allowlist");
        }
        _ => {}
    }
    if let Err(error) = csrf_check(&head.headers, kind) {
        return deny(403, &error);
    }
    if !head.body.is_empty() {
        let content_types = header_values(&head.headers, "content-type");
        let json = content_types.len() == 1
            && matches!(
                content_types[0].to_ascii_lowercase().as_str(),
                "application/json" | "application/json; charset=utf-8"
            );
        if !json {
            return deny(415, "mutation body must be application/json");
        }
    }
    let request = match parse_mutation_body(&head.body) {
        Ok(request) => request,
        Err(error) => return deny(400, &error),
    };
    if request.dry_run {
        if let Err(error) =
            mutations.audit("preview", peer, action, unit_ref, "dry-run", "no execution")
        {
            return audit_unavailable(&error, "audit log unavailable; see the server log");
        }
        return mutation_response(200, action, unit_ref, true, false, "");
    }
    if mutations.dry_run_only {
        return deny(403, "mutations are in dry-run-only mode");
    }
    if request.confirm.as_deref() != Some(action.confirm_phrase(unit_ref).as_str()) {
        return deny(
            400,
            "execute requires confirm to exactly match the confirm_required phrase",
        );
    }
    let _permit = match mutations.begin_execute() {
        Ok(permit) => permit,
        Err((code, error)) => return deny(code, &error),
    };
    if let Err(error) = mutations.audit("intent", peer, action, unit_ref, "executing", "") {
        return audit_unavailable(
            &error,
            "audit log unavailable; refusing to execute (see the server log)",
        );
    }
    let executor: Arc<dyn Executor> = config
        .executor
        .clone()
        .unwrap_or_else(|| Arc::new(SystemExecutor));
    let result = match (action, unit_ref) {
        (Action::UpdateCheck, _) => executor.update_check(),
        (_, Some(unit)) => executor.service(action, unit),
        _ => Err("missing unit".into()),
    };
    match result {
        Ok(output) => {
            if let Err(error) = mutations.audit("outcome", peer, action, unit_ref, "ok", &output) {
                mutations.poison();
                crate::stderr_line(&format!("oxidation-web: audit write failed: {error}"));
                return mutation_response(
                    503,
                    action,
                    unit_ref,
                    false,
                    true,
                    // audit_recorded:false lets the browser tell
                    // executed-but-unrecorded from a refusal without
                    // matching on the error text.
                    &format!(
                        r#","audit_recorded":false,"error":{}"#,
                        quote(
                            "executed but the audit outcome could not be recorded; \
                             mutations suspended until restart (see the server log)"
                        )
                    ),
                );
            }
            let lines = array(
                output
                    .lines()
                    .take(80)
                    .map(|line| quote(line.chars().take(500).collect::<String>().as_str())),
            );
            mutation_response(
                200,
                action,
                unit_ref,
                false,
                true,
                &format!(r#","output":{lines}"#),
            )
        }
        Err(error) => {
            let outcome = if error.contains("timed out") {
                "unknown"
            } else {
                "failed"
            };
            if let Err(audit_error) =
                mutations.audit("outcome", peer, action, unit_ref, outcome, &error)
            {
                mutations.poison();
                crate::stderr_line(&format!("oxidation-web: audit write failed: {audit_error}"));
                return mutation_response(
                    503,
                    action,
                    unit_ref,
                    false,
                    true,
                    &format!(
                        r#","outcome":"unknown","audit_recorded":false,"error":{}"#,
                        quote(
                            "execution outcome could not be audit-logged; \
                             mutations suspended until restart (see the server log)"
                        )
                    ),
                );
            }
            mutation_response(
                502,
                action,
                unit_ref,
                false,
                true,
                &format!(r#","outcome":{},"error":{}"#, quote(outcome), quote(&error)),
            )
        }
    }
}

/// Audit-write failure: the detail names the audit file's path, so it
/// goes to the server log and the client gets `client` only.
fn audit_unavailable(error: &str, client: &str) -> Response {
    crate::stderr_line(&format!("oxidation-web: audit write failed: {error}"));
    Response::error(503, client)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Count a failed bearer credential and audit it. `via` is a static
/// label, never request data; the lockout trip is logged exactly once.
fn note_bearer_failure(config: &ServeConfig, peer: IpAddr, now_unix: u64, via: &str) {
    match config.throttle.record_failure(peer, now_unix) {
        Failure::LockedNow => config.mutations.audit_auth_failure(
            now_unix,
            "lockout",
            Some(peer),
            &format!("locked for {LOCKOUT_SECS}s after repeated failed bearer attempts ({via})"),
        ),
        Failure::Counted => config.mutations.audit_auth_failure(
            now_unix,
            "bearer-fail",
            Some(peer),
            &format!("invalid bearer credential ({via})"),
        ),
    }
}

/// Decide the response for one parsed request. Split from the socket
/// code so auth behaviour is unit-testable without a listener.
fn dispatch(head: &RequestHead, probes: &dyn Probes, config: &ServeConfig) -> (Response, bool) {
    dispatch_at(head, probes, config, now_unix())
}

fn dispatch_at(
    head: &RequestHead,
    probes: &dyn Probes,
    config: &ServeConfig,
    now_unix: u64,
) -> (Response, bool) {
    let path = head.target.split('?').next().unwrap_or("");
    let mutation = if head.method == "POST" {
        mutation_route(path)
    } else {
        None
    };
    let Some(token) = &config.token else {
        if !config.allow_unauthenticated_nonloopback && !loopback_host(&head.headers) {
            return (
                Response::error(
                    403,
                    "without a token only loopback Host names (localhost, 127.0.0.1, [::1]) \
                     are served; configure a token to use another name",
                ),
                false,
            );
        }
        // No token: mutations can never run. Report the disabled
        // state honestly instead of falling through to a bare 405.
        if let Some(route) = mutation {
            return (
                match route {
                    Ok((action, unit)) => {
                        config.mutations.audit_preauth_denied(
                            now_unix,
                            head.peer,
                            action,
                            unit.as_deref(),
                            "no auth token configured",
                        );
                        Response::error(
                            403,
                            "mutations require a configured auth token and explicit enablement",
                        )
                    }
                    Err((action, response)) => {
                        config.mutations.audit_preauth_denied(
                            now_unix,
                            head.peer,
                            action,
                            None,
                            "invalid service unit",
                        );
                        response
                    }
                },
                false,
            );
        }
        if head.method == "GET" && path == "/api/mutations" {
            return (Response::json(200, mutations_json(config)), false);
        }
        return (route(&head.method, &head.target, probes), false);
    };
    // Liveness stays open so supervisors can probe without the secret;
    // it reveals nothing but "ok".
    if path == "/healthz" && matches!(head.method.as_str(), "GET" | "HEAD") {
        return (route(&head.method, &head.target, probes), false);
    }
    // Login mints a session and therefore requires the token itself
    // as a bearer credential. A session cookie the browser also
    // sends (stale, expired, or from a rotated token) is ignored
    // here so it cannot lock the operator out of signing in again;
    // a cookie alone can never mint or extend a session.
    let peer = head.peer.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let guessing = auth::presents_bearer(&head.headers);
    // A locked-out peer is refused before any credential is checked,
    // so a correct guess during lockout reveals nothing. No delay:
    // the refusal is cheap and must not tie up a worker.
    if guessing {
        if let Some(wait) = config.throttle.locked_for(peer, now_unix) {
            return (
                Response {
                    retry_after: Some(wait),
                    ..Response::error(429, "too many failed authentication attempts")
                },
                false,
            );
        }
    }
    if head.method == "POST" && path == "/api/login" {
        if !auth::bearer_authorized(token, &head.headers) {
            if guessing {
                note_bearer_failure(config, peer, now_unix, "login");
            }
            return (unauthorized(false), true);
        }
        if !head.body.is_empty() {
            return (Response::error(400, "login/logout take no body"), false);
        }
        config.throttle.record_success(peer);
        config
            .mutations
            .audit_auth("login-ok", Some(peer), "session issued");
        return (
            Response {
                set_cookie: Some(auth::login_cookie(token, config.cookie_secure, now_unix)),
                ..Response::json(200, r#"{"ok":true}"#.into())
            },
            false,
        );
    }
    // A correctly signed, unexpired session is still refused when it
    // predates a logout or this process's start (see SessionRevocations).
    let kind = auth::authorized_kind_at(token, &head.headers, now_unix).filter(|kind| {
        *kind != CredentialKind::Cookie
            || !auth::session_issued_at(&head.headers)
                .is_some_and(|issued| config.sessions.is_revoked(issued))
    });
    let Some(kind) = kind else {
        if guessing {
            note_bearer_failure(config, peer, now_unix, "api");
        }
        // Unauthenticated mutation attempts are audit-logged too
        // (action/unit only, never credentials) but capped: any
        // client can send these, so the log must not grow per request.
        if let Some(route) = &mutation {
            let (action, unit) = match route {
                Ok((action, unit)) => (*action, unit.as_deref()),
                Err((action, _)) => (*action, None),
            };
            config.mutations.audit_preauth_denied(
                now_unix,
                head.peer,
                action,
                unit,
                "unauthenticated",
            );
        }
        let browser = head.method == "GET" && matches!(path, "/" | "/index.html");
        return (unauthorized(browser), true);
    };
    // Logout requires a valid credential first (bearer or session).
    // A bearer credential is explicit and cannot be forged by a
    // third-party page, but the session cookie is ambient:
    // SameSite=Strict withholds it cross-site yet still sends it
    // same-site cross-origin (sibling subdomain, another port on
    // the same IP), so cookie logout additionally passes the same
    // CSRF check as mutations. Bodies are not accepted. Logout
    // clears the browser cookie and revokes every session issued
    // up to now server-side, so a copied cookie dies with it.
    if kind == CredentialKind::Bearer {
        config.throttle.record_success(peer);
    }
    if head.method == "POST" && path == "/api/logout" {
        if kind == CredentialKind::Cookie {
            if let Err(error) = csrf_check(&head.headers, kind) {
                return (Response::error(403, &error), false);
            }
        }
        if !head.body.is_empty() {
            return (Response::error(400, "login/logout take no body"), false);
        }
        config.sessions.revoke_through(now_unix);
        config
            .mutations
            .audit_auth("logout", Some(peer), "sessions revoked, cookie cleared");
        return (
            Response {
                set_cookie: Some(auth::logout_cookie(config.cookie_secure)),
                ..Response::json(200, r#"{"ok":true}"#.into())
            },
            false,
        );
    }
    if head.method == "GET" && path == "/api/mutations" {
        return (Response::json(200, mutations_json(config)), false);
    }
    if let Some(route) = mutation {
        return (
            match route {
                Ok((action, unit)) => handle_mutation(head, config, kind, action, unit),
                Err((action, response)) => {
                    let _ = config.mutations.audit(
                        "denied",
                        head.peer,
                        action,
                        None,
                        "denied",
                        "invalid service unit",
                    );
                    response
                }
            },
            false,
        );
    }
    (route(&head.method, &head.target, probes), false)
}

fn handle(stream: TcpStream, probes: &SystemProbes, config: &ServeConfig) {
    let head = match request_head(&stream) {
        Ok(head) => head,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            let message = error.to_string();
            let code = if message.contains("too large") {
                413
            } else if message.contains("content-length required") {
                411
            } else {
                400
            };
            write_response(
                stream,
                Response::error(code, "invalid or oversized request"),
                false,
                SOCKET_TIMEOUT,
                config.cookie_secure,
            );
            return;
        }
        Err(_) => return,
    };
    let head_only = head.method == "HEAD";
    let (response, auth_failed) = dispatch(&head, probes, config);
    if auth_failed {
        std::thread::sleep(AUTH_FAILURE_DELAY);
    }
    write_response(
        stream,
        response,
        head_only,
        SOCKET_TIMEOUT,
        config.cookie_secure,
    );
}

struct Connection(Arc<AtomicUsize>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Bind policy, checked before serving (the listener is already
/// bound, so socket activation gets the same guard as --bind).
/// Loopback always serves. Non-loopback is an explicit alpha
/// opt-in with three independent requirements, each fail-closed:
/// a token, --allow-lan, and (outside this process) a guard rule
/// restricting sources to the LAN (oxidation-guard web_sources).
/// Returns the startup warning to print, if any.
fn validate_bind(bound: std::net::SocketAddr, config: &ServeConfig) -> io::Result<Option<String>> {
    if bound.ip().is_loopback() {
        return Ok(None);
    }
    if config.token.is_none() {
        if !config.allow_unauthenticated_nonloopback {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing unauthenticated non-loopback bind {bound}: configure a token \
                     (--token-file, OXIDATION_WEB_TOKEN_FILE, OXIDATION_WEB_TOKEN, or a \
                     systemd credential) and pass --allow-lan, bind loopback, or pass \
                     --allow-unauthenticated-nonloopback behind an authenticating proxy"
                ),
            ));
        }
        return Ok(Some(format!(
            "WARNING: oxidation-web is listening on non-loopback address {bound} with NO AUTHENTICATION (explicitly allowed)."
        )));
    }
    if !config.allow_lan {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing non-loopback bind {bound}: LAN serving is opt-in; pass --allow-lan \
                 (or OXIDATION_WEB_ALLOW_LAN=1) and restrict sources with an oxidation-guard \
                 web_sources rule, or bind loopback and use a TLS reverse proxy / SSH tunnel \
                 (docs/web-ui-auth-tls.md)"
            ),
        ));
    }
    Ok(Some(format!(
        "WARNING: oxidation-web serves plain HTTP on LAN address {bound} (--allow-lan): the token \
         and session cookies cross the network in cleartext. Keep it on a trusted LAN behind \
         an oxidation-guard web_sources rule; prefer a TLS reverse proxy or SSH tunnel for \
         anything else (docs/web-ui-auth-tls.md)."
    )))
}

/// How long the nonblocking accept loop (socket-activation
/// `idle_exit` mode only; otherwise `accept` blocks) sleeps between
/// polls on attempt `attempt` (0-based): 100us doubling to the
/// previous flat 200ms cap. See the accept loop for the measured
/// burst latency this removes; steady-state idle wakeups and the
/// idle-exit deadline are unchanged.
fn accept_poll_delay(attempt: u32) -> Duration {
    Duration::from_micros(100)
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(Duration::from_millis(200))
}

pub fn serve(addr: &str) -> io::Result<()> {
    serve_with(addr, ServeConfig::default())
}

pub fn serve_with(addr: &str, config: ServeConfig) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    serve_with_listener(listener, config, None)
}

/// Serve on an already-bound listener (systemd socket activation passes
/// one in on fd 3; see main.rs). `idle_exit` is for socket activation:
/// after that long with no accepted connection and none in flight, exit
/// cleanly so idle RAM is zero and the socket unit re-activates on the
/// next connection. `None` serves forever (direct --bind mode).
pub fn serve_with_listener(
    listener: TcpListener,
    config: ServeConfig,
    idle_exit: Option<Duration>,
) -> io::Result<()> {
    const MAX_CONNECTIONS: usize = 32;
    config
        .mutations
        .validate(config.token.is_some())
        .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
    let bound = listener.local_addr()?;
    if let Some(warning) = validate_bind(bound, &config)? {
        eprintln!("{warning}");
    }
    let auth_state = if config.token.is_some() {
        "token auth required"
    } else {
        "no auth, loopback only"
    };
    let mutation_state = if config.mutations.enabled {
        format!(
            "mutations ENABLED ({} allowlisted units, dry-run-only={}, update-check={})",
            config.mutations.allowlist.len(),
            config.mutations.dry_run_only,
            config.mutations.allow_update_check
        )
    } else {
        "read-only, mutations disabled".to_string()
    };
    eprintln!("oxidation-web listening on http://{bound}/ ({mutation_state}, {auth_state})");
    // Sessions are stateless, so without this a restart would revive
    // cookies the operator already logged out of. Sessions issued in
    // earlier seconds are refused; users sign in again after restart.
    config.sessions.revoke_through(now_unix().saturating_sub(1));
    let probes = Arc::new(SystemProbes::default());
    let config = Arc::new(config);
    let connections = Arc::new(AtomicUsize::new(0));
    if idle_exit.is_some() {
        listener.set_nonblocking(true)?;
    }
    let mut last_activity = Instant::now();
    let mut poll_attempt = 0u32;
    loop {
        match listener.accept() {
            Ok((stream, _peer)) => {
                last_activity = Instant::now();
                poll_attempt = 0;
                // Only the accept loop increments the count. Workers can only decrement it.
                if connections.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                    write_response(
                        stream,
                        Response::error(503, "connection limit reached"),
                        false,
                        Duration::from_millis(100),
                        config.cookie_secure,
                    );
                    continue;
                }
                connections.fetch_add(1, Ordering::Relaxed);
                let connection = Connection(Arc::clone(&connections));
                let probes = Arc::clone(&probes);
                let config = Arc::clone(&config);
                if let Err(error) = std::thread::Builder::new().spawn(move || {
                    let _connection = connection;
                    handle(stream, &probes, &config);
                }) {
                    crate::stderr_line(&format!(
                        "oxidation-web: connection worker failed: {error}"
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Some(idle) = idle_exit {
                    if connections.load(Ordering::Relaxed) == 0 && last_activity.elapsed() >= idle {
                        eprintln!("oxidation-web: idle for {idle:?}, exiting (socket unit will re-activate)");
                        return Ok(());
                    }
                }
                // Back off from 100us to the old flat 200ms cap
                // (reset on every accept) so a burst of connections
                // right after the previous one is not held a full
                // 200ms, while a long-idle listener still wakes no
                // more often than before. Measured 2026-12-27 on
                // BITSoc, interleaved loop-shape harness, median of
                // 51: a connect 1ms after the loop starts was
                // accepted at 200.18ms flat vs 1.89ms with the
                // backoff. The sleep is clamped to the remaining
                // idle window when no connection is active, so the
                // idle exit still fires at (never before) its
                // deadline instead of up to one poll after it.
                let mut delay = accept_poll_delay(poll_attempt);
                poll_attempt = poll_attempt.saturating_add(1);
                if let Some(idle) = idle_exit {
                    if connections.load(Ordering::Relaxed) == 0 {
                        delay = delay.min(idle.saturating_sub(last_activity.elapsed()));
                    }
                }
                std::thread::sleep(delay);
            }
            Err(e) => {
                crate::stderr_line(&format!("oxidation-web: accept failed: {e}"));
                // EMFILE/ENFILE persist until something closes: back off
                // instead of spinning the accept loop at full CPU.
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Deployments, InterfaceCounters, MountUsage, Status};
    use std::cell::Cell;

    #[test]
    fn accept_poll_delay_backs_off_to_the_old_flat_poll() {
        assert_eq!(accept_poll_delay(0), Duration::from_micros(100));
        assert!(accept_poll_delay(3) < Duration::from_millis(1));
        for attempt in 0..32 {
            assert!(accept_poll_delay(attempt) <= accept_poll_delay(attempt + 1));
            assert!(accept_poll_delay(attempt) <= Duration::from_millis(200));
        }
        assert_eq!(accept_poll_delay(11), Duration::from_millis(200));
        assert_eq!(accept_poll_delay(u32::MAX), Duration::from_millis(200));
    }

    #[derive(Default)]
    struct Fake {
        offline: bool,
        checks: Cell<usize>,
        deployment_reads: Cell<usize>,
        storage_reads: Cell<usize>,
        net_reads: Cell<usize>,
    }

    impl Probes for Fake {
        fn status(&self) -> Status {
            Status {
                hostname: "<host>".into(),
                ..Status::default()
            }
        }

        fn services(&self, state: Option<&str>) -> Probe<ServiceList> {
            if self.offline {
                return Err("<systemd unavailable>".into());
            }
            Ok(parse_services(
                "db.service loaded failed failed db <script> & \"quotes\"\nweb.service loaded active running web",
                state,
            ))
        }

        fn service_detail(&self, unit: &str) -> Probe<BTreeMap<String, String>> {
            if self.offline {
                return Err("systemd unavailable".into());
            }
            Ok(BTreeMap::from([("Id".into(), unit.into())]))
        }

        fn logs(&self, options: &LogOptions) -> Probe<Lines> {
            if self.offline {
                return Err("journal unavailable".into());
            }
            Ok(Lines {
                lines: vec![format!(
                    "{}:{:?}:{:?}",
                    options.lines, options.unit, options.priority
                )],
                truncated: false,
            })
        }

        fn update(&self) -> Update {
            Update {
                bootc_present: !self.offline,
                ostree_booted: !self.offline,
                status: if self.offline {
                    Err("<bootc unavailable>".into())
                } else {
                    Ok(parse_bootc_status(parse_lines(
                        "Booted image: <image>",
                        1000,
                        20,
                        false,
                    )))
                },
            }
        }

        fn deployments(&self) -> Probe<Deployments> {
            self.deployment_reads.set(self.deployment_reads.get() + 1);
            if self.offline {
                return Err("<bootc unavailable>".into());
            }
            Ok(Deployments {
                booted: "<image>\"".into(),
                staged: Some("quay.io/ox/os:next".into()),
                rollback: None,
            })
        }

        fn storage(&self) -> Probe<Vec<Mount>> {
            self.storage_reads.set(self.storage_reads.get() + 1);
            if self.offline {
                return Err("<mounts unavailable>".into());
            }
            Ok(vec![
                Mount {
                    source: "/dev/<disk>\"".into(),
                    mountpoint: "/mnt/with space".into(),
                    filesystem: "btrfs".into(),
                    usage: Some(MountUsage {
                        size: "20G".into(),
                        used: "4G".into(),
                        avail: "16G".into(),
                        use_percent: "20%".into(),
                    }),
                },
                Mount {
                    source: "overlay".into(),
                    mountpoint: "/other".into(),
                    filesystem: "overlay".into(),
                    usage: None,
                },
            ])
        }

        fn net(&self) -> Probe<Vec<Interface>> {
            self.net_reads.set(self.net_reads.get() + 1);
            if self.offline {
                return Err("Network status is unavailable.".into());
            }
            Ok(vec![Interface {
                name: "<loop>\"".into(),
                operstate: Some("unknown".into()),
                mac_address: Some("00:00:00:00:00:00".into()),
                mtu: Some(65536),
                speed_mbps: None,
                loopback: true,
                counters: Some(InterfaceCounters {
                    rx_bytes: 100,
                    rx_packets: 1,
                    tx_bytes: 100,
                    tx_packets: 1,
                }),
            }])
        }

        fn update_check(&self) -> UpdateCheck {
            self.checks.set(self.checks.get() + 1);
            UpdateCheck {
                checked_at_unix: 400,
                cached: false,
                result: Err("check unavailable".into()),
                update_available: None,
            }
        }

        fn health_inputs(&self) -> HealthInputs {
            HealthInputs::default()
        }
    }

    #[test]
    fn query_decodes_and_ignores_unknown_parameters() {
        let query = query_params("a%20b=hello+world%2B%26&unknown=%XX", &["a b"]).unwrap();
        assert_eq!(query["a b"], "hello world+&");
        assert!(query_params("unit=%ff", &["unit"]).is_err());
        assert!(query_params("unit=%2", &["unit"]).is_err());
        assert_eq!(decode("a+b", false), Ok("a+b".into()));
    }

    #[test]
    fn route_rejects_invalid_units_after_decoding() {
        let probes = Fake::default();
        for invalid in [
            "../a.service",
            "-a.service",
            ".a.service",
            "a..b.service",
            "a%2Fb.service",
            "a%5Cb.service",
            "a%3Bb.service",
            "a%24b.service",
            "a%00.service",
            "a+b.service",
            "a.*.service",
            "%FF.service",
            "a.socket",
            "",
        ] {
            let response = route("GET", &format!("/api/services/{invalid}"), &probes);
            assert_eq!(response.code, 400, "{invalid}");
        }
        assert!(valid_unit(&format!("{}.service", "x".repeat(120))));
        assert!(!valid_unit(&format!("{}.service", "x".repeat(121))));
        let response = route("GET", "/api/services/a%40b%3Ac_0-d.service", &probes);
        assert!(response.body.contains(r#""Id":"a@b:c_0-d.service""#));
        // Escaped instance names are valid read-only detail targets.
        let response = route("GET", "/api/services/example%40a%5Cx20b.service", &probes);
        assert_eq!(response.code, 200, "{}", response.body);
        assert!(log_options("unit=example%40a%5Cx20b.service").is_ok());
    }

    #[test]
    fn validates_states_priorities_and_line_counts() {
        for state in ["failed", "active", "inactive"] {
            assert_eq!(
                service_state(&format!("state={state}")),
                Ok(Some(state.into()))
            );
        }
        for state in ["running", "", "active+failed"] {
            assert!(service_state(&format!("state={state}")).is_err());
        }
        for priority in [
            "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug", "0", "7",
        ] {
            assert!(log_options(&format!("priority={priority}")).is_ok());
        }
        for query in [
            "priority=8",
            "priority=1..7",
            "priority=",
            "priority=ERROR",
            "unit=a%2Fb.service",
            "unit=",
            "lines=x",
            "lines=",
            "lines=1.5",
            "lines=1+2",
        ] {
            assert!(log_options(query).is_err(), "{query}");
        }
        for (query, n) in [
            ("", 100),
            ("lines=0", 1),
            ("lines=-10", 1),
            ("lines=900", 500),
            ("lines=9999999999999999999999999999", 500),
        ] {
            assert_eq!(log_options(query).unwrap().lines, n);
        }
    }

    #[test]
    fn renders_routes_and_escapes_probe_strings() {
        let probes = Fake::default();
        let host = route("GET", "/api/status?x=1", &probes);
        assert_eq!(host.code, 200);
        assert!(host.body.contains(r#""hostname":"<host>""#));
        let services = route("GET", "/api/services?state=%66ailed", &probes);
        assert!(services.body.contains(r#""unit":"db.service""#));
        assert!(!services.body.contains("web.service"));
        assert!(services
            .body
            .contains(r#""summary":{"total":2,"active":1,"failed":1"#));
        assert!(services.body.contains(r#"\"quotes\""#));
        let logs = route(
            "GET",
            "/api/logs?lines=5&unit=db.service&priority=3",
            &probes,
        );
        assert_eq!(logs.code, 200);
        assert!(logs.body.contains(JOURNAL_NOTE));
        assert!(logs.body.contains(r#"5:Some(\"db.service\"):Some(\"3\")"#));
        let health = route("GET", "/api/health", &probes);
        assert!(health.body.contains(r#""level":"fail""#));
        let update = route("GET", "/api/update", &probes);
        assert!(update.body.contains(r#""booted":"<image>""#));
        let html = route("GET", "/index.html", &probes);
        assert_eq!(html.code, 200);
        assert!(html.content_type.starts_with("text/html"));
        assert!(html.body.contains("&lt;host&gt;"));
        assert!(html.body.contains("&lt;image&gt;"));
        assert!(html.body.contains(">FAIL<"));
        assert_eq!(route("GET", "/healthz", &probes).body, "ok\n");
        assert_eq!(probes.deployment_reads.get(), 0);
        assert_eq!(probes.checks.get(), 0);
        assert_eq!(route("HEAD", "/api/update/check", &probes).code, 200);
        assert_eq!(probes.checks.get(), 0);
        let check = route("GET", "/api/update/check", &probes);
        assert!(check
            .body
            .contains(r#""checked_at_unix":400,"cached":false,"update_available":null"#));
        assert_eq!(probes.checks.get(), 1);
    }

    #[test]
    fn deployments_route_returns_image_refs_and_booted_flag() {
        let probes = Fake::default();
        let response = route("GET", "/api/deployments", &probes);
        assert_eq!(response.code, 200);
        assert_eq!(response.content_type, "application/json");
        assert_eq!(
            response.body,
            r#"{"available":true,"bootc_booted":true,"booted":"<image>\"","staged":"quay.io/ox/os:next","rollback":null}"#
        );
        assert_eq!(probes.deployment_reads.get(), 1);
    }

    #[test]
    fn storage_route_formats_mounts_with_and_without_usage() {
        let probes = Fake::default();
        assert_eq!(route("GET", "/", &probes).code, 200);
        assert_eq!(probes.storage_reads.get(), 0);
        let response = route("GET", "/api/storage", &probes);
        assert_eq!(response.code, 200);
        assert_eq!(response.content_type, "application/json");
        assert_eq!(
            response.body,
            concat!(
                r#"{"available":true,"mounts":["#,
                r#"{"source":"/dev/<disk>\"","mountpoint":"/mnt/with space","filesystem":"btrfs","size":"20G","used":"4G","avail":"16G","use_percent":"20%"},"#,
                r#"{"source":"overlay","mountpoint":"/other","filesystem":"overlay","size":null,"used":null,"avail":null,"use_percent":null}]}"#,
            )
        );
        assert_eq!(probes.storage_reads.get(), 1);
    }

    #[test]
    fn net_route_formats_interface_and_counters() {
        let probes = Fake::default();
        let page = route("GET", "/", &probes);
        assert!(page.body.contains(r#"<h2 id="network-title">Network</h2>"#));
        assert_eq!(probes.net_reads.get(), 0);
        let response = route("GET", "/api/net", &probes);
        assert_eq!(response.code, 200);
        assert_eq!(response.content_type, "application/json");
        assert_eq!(
            response.body,
            concat!(
                r#"{"available":true,"interfaces":[{"name":"<loop>\"","operstate":"unknown","mac_address":"00:00:00:00:00:00","#,
                r#""mtu":65536,"speed_mbps":null,"loopback":true,"rx_bytes":100,"rx_packets":1,"tx_bytes":100,"tx_packets":1}]}"#,
            )
        );
        assert_eq!(probes.net_reads.get(), 1);
    }

    #[test]
    fn unavailable_probes_degrade_and_html_still_renders() {
        let probes = Fake {
            offline: true,
            ..Fake::default()
        };
        for target in [
            "/api/services",
            "/api/services/a.service",
            "/api/logs",
            "/api/update",
            "/api/update/check",
            "/api/deployments",
            "/api/storage",
            "/api/net",
        ] {
            let response = route("GET", target, &probes);
            assert_eq!(response.code, 200);
            assert!(response.body.contains(r#""available":false,"error":"#));
        }
        let response = route("GET", "/", &probes);
        assert_eq!(response.code, 200);
        assert!(response.body.contains("&lt;systemd unavailable&gt;"));
        assert!(response.body.contains("&lt;bootc unavailable&gt;"));
    }

    #[test]
    fn hardening_headers_on_every_status_and_hsts_only_when_secure() {
        let probes = Fake::default();
        let token = Token::new(TOKEN).unwrap();
        let config = ServeConfig {
            token: Some(token),
            ..ServeConfig::default()
        };
        let bearer = format!("Bearer {TOKEN}");
        let bad = [("Authorization", "Bearer wrong-token-value-123456")];
        let mut responses = vec![
            dispatch_at(&head("GET", "/", &[]), &probes, &config, 1).0, // 401 login page
            dispatch_at(
                &head("GET", "/api/status", &[("Authorization", &bearer)]),
                &probes,
                &config,
                1,
            )
            .0, // 200
            dispatch_at(
                &head("POST", "/api/status", &[("Authorization", &bearer)]),
                &probes,
                &config,
                1,
            )
            .0, // 405
            dispatch_at(
                &head("GET", "/nope", &[("Authorization", &bearer)]),
                &probes,
                &config,
                1,
            )
            .0, // 404
        ];
        for _ in 0..crate::throttle::MAX_FAILURES {
            dispatch_at(
                &peer_head("GET", "/api/status", &bad, "192.0.2.50"),
                &probes,
                &config,
                1,
            );
        }
        responses.push(
            dispatch_at(
                &peer_head("GET", "/api/status", &bad, "192.0.2.50"),
                &probes,
                &config,
                2,
            )
            .0, // 429
        );
        let codes: Vec<u16> = responses.iter().map(|r| r.code).collect();
        assert_eq!(codes, [401, 200, 405, 404, 429]);
        for response in &responses {
            let mut wire = Vec::new();
            write_message(&mut wire, response, false, false).unwrap();
            let wire = String::from_utf8(wire).unwrap();
            for header in [
                "Cache-Control: no-store\r\n",
                "X-Content-Type-Options: nosniff\r\n",
                "Referrer-Policy: no-referrer\r\n",
                "X-Frame-Options: DENY\r\n",
                "Cross-Origin-Opener-Policy: same-origin\r\n",
                "Cross-Origin-Resource-Policy: same-origin\r\n",
                "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()\r\n",
                "frame-ancestors 'none'",
            ] {
                assert!(wire.contains(header), "{} missing {header:?}", response.code);
            }
            assert!(
                !wire.contains("Strict-Transport-Security"),
                "plain HTTP: no HSTS"
            );
            assert!(!wire.to_ascii_lowercase().contains("gradient"));
            let mut secure = Vec::new();
            write_message(&mut secure, response, false, true).unwrap();
            let secure = String::from_utf8(secure).unwrap();
            assert!(secure.contains("Strict-Transport-Security: max-age=31536000\r\n"));
        }
    }

    #[test]
    fn response_headers_and_head_body_on_wire() {
        let probes = Fake::default();
        let mut wire = Vec::new();
        write_message(&mut wire, &route("POST", "/missing", &probes), false, false).unwrap();
        let wire = String::from_utf8(wire).unwrap();
        assert!(wire.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(wire.contains("Allow: GET, HEAD\r\n"));
        assert!(wire.contains("Referrer-Policy: no-referrer\r\n"));
        assert!(wire.contains("Content-Security-Policy:"));
        assert!(wire.contains("Cache-Control: no-store\r\n"));
        assert!(wire.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(wire
            .split_once("\r\n\r\n")
            .unwrap()
            .1
            .contains(MUTATIONS_NOTE));

        let mut wire = Vec::new();
        write_message(&mut wire, &route("HEAD", "/healthz", &probes), true, false).unwrap();
        let wire = String::from_utf8(wire).unwrap();
        assert!(wire.contains("Content-Length: 3\r\n"));
        assert!(wire.ends_with("\r\n\r\n"));
    }

    #[test]
    fn all_other_methods_are_read_only_errors_on_every_route() {
        let probes = Fake::default();
        for path in [
            "/",
            "/index.html",
            "/api/status",
            "/api/health",
            "/api/services",
            "/api/services/a.service",
            "/api/logs",
            "/api/update",
            "/api/update/check",
            "/api/deployments",
            "/api/storage",
            "/api/net",
            "/healthz",
            "/unknown",
        ] {
            for method in ["POST", "DELETE", "OPTIONS", "PUT", "PATCH"] {
                let response = route(method, path, &probes);
                assert_eq!(response.code, 405);
                assert_eq!(response.allow, Some("GET, HEAD"));
                assert!(response.body.contains(MUTATIONS_NOTE));
            }
        }
        assert_eq!(probes.checks.get(), 0);
        assert_eq!(route("GET", "/unknown", &probes).code, 404);
        assert_eq!(route("GET", "/api/services?state=bad", &probes).code, 400);
        assert_eq!(route("GET", "/api/logs?priority=8", &probes).code, 400);
    }

    fn head(method: &str, target: &str, headers: &[(&str, &str)]) -> RequestHead {
        RequestHead {
            method: method.into(),
            target: target.into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: Vec::new(),
            content_length: Some(0),
            peer: None,
        }
    }

    #[test]
    fn dispatch_requires_token_except_healthz() {
        let probes = Fake::default();
        let token = Token::new("0123456789abcdef0123456789abcdef").unwrap();
        let config = ServeConfig {
            token: Some(token),
            ..ServeConfig::default()
        };
        for target in [
            "/api/status",
            "/api/logs",
            "/api/services",
            "/api/deployments",
            "/api/storage",
            "/api/net",
            "/unknown",
        ] {
            let (response, failed) = dispatch(&head("GET", target, &[]), &probes, &config);
            assert_eq!(response.code, 401, "{target}");
            assert!(response.challenge);
            assert!(failed, "failed auth must be delayed");
            assert!(!response.body.contains("<host>"), "no host data pre-auth");
        }
        // Browser root gets the login page, still 401, no host data.
        let (response, _) = dispatch(&head("GET", "/", &[]), &probes, &config);
        assert_eq!(response.code, 401);
        assert!(response.content_type.starts_with("text/html"));
        assert!(response.body.contains("/api/login"));
        assert!(!response.body.contains("&lt;host&gt;"));
        // Healthz is open; non-mutation POSTs still 405 once authenticated.
        let (response, failed) = dispatch(&head("GET", "/healthz", &[]), &probes, &config);
        assert_eq!((response.code, failed), (200, false));
        let auth = [("Authorization", "Bearer 0123456789abcdef0123456789abcdef")];
        assert_eq!(probes.deployment_reads.get(), 0);
        assert_eq!(probes.storage_reads.get(), 0);
        assert_eq!(probes.net_reads.get(), 0);
        for target in [
            "/api/status",
            "/api/deployments",
            "/api/storage",
            "/api/net",
        ] {
            let (response, _) = dispatch(&head("GET", target, &auth), &probes, &config);
            assert_eq!(response.code, 200);
        }
        assert_eq!(probes.deployment_reads.get(), 1);
        assert_eq!(probes.storage_reads.get(), 1);
        for target in ["/api/status", "/api/storage", "/api/net"] {
            let (response, _) = dispatch(&head("POST", target, &auth), &probes, &config);
            assert_eq!(response.code, 405);
        }
        assert_eq!(probes.storage_reads.get(), 1);
        assert_eq!(probes.net_reads.get(), 1);
        // Wrong token: 401, and the token value never appears in output.
        let wrong = [("Authorization", "Bearer wrong-token-value-123456")];
        let (response, failed) = dispatch(&head("GET", "/api/status", &wrong), &probes, &config);
        assert_eq!(response.code, 401);
        assert!(failed);
        assert!(!response.body.contains("wrong-token"));
    }

    #[test]
    fn dispatch_login_logout_cookies() {
        let probes = Fake::default();
        let config = ServeConfig {
            token: Some(Token::new("0123456789abcdef0123456789abcdef").unwrap()),
            cookie_secure: true,
            ..ServeConfig::default()
        };
        let auth = [("Authorization", "Bearer 0123456789abcdef0123456789abcdef")];
        let (response, _) = dispatch(&head("POST", "/api/login", &auth), &probes, &config);
        assert_eq!(response.code, 200);
        let cookie = response.set_cookie.unwrap();
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("; Secure"));
        // The issued cookie then authenticates on its own.
        let pair = cookie.split(';').next().unwrap().to_string();
        let (response, _) = dispatch(
            &head("GET", "/api/status", &[("Cookie", &pair)]),
            &probes,
            &config,
        );
        assert_eq!(response.code, 200);
        let (response, _) = dispatch(&head("POST", "/api/logout", &auth), &probes, &config);
        assert!(response.set_cookie.unwrap().contains("Max-Age=0"));
        // Login without the token is just another 401.
        let (response, failed) = dispatch(&head("POST", "/api/login", &[]), &probes, &config);
        assert_eq!(response.code, 401);
        assert!(failed);
        assert!(response.set_cookie.is_none());
        // The cookie carries a signed session, never the token, and
        // the server enforces its expiry: replaying it after the
        // TTL is a 401 even though the client kept the cookie.
        assert!(!pair.contains("0123456789abcdef0123456789abcdef"));
        let later = now_unix() + auth::SESSION_TTL_SECS + 1;
        let (response, failed) = dispatch_at(
            &head("GET", "/api/status", &[("Cookie", &pair)]),
            &probes,
            &config,
            later,
        );
        assert_eq!(response.code, 401);
        assert!(failed);
        // A session cookie alone cannot mint a fresh session.
        let (response, _) = dispatch(
            &head("POST", "/api/login", &[("Cookie", &pair)]),
            &probes,
            &config,
        );
        assert_eq!(response.code, 401);
        assert!(response.set_cookie.is_none());
        // Re-login with the token succeeds even while the browser
        // still sends a stale cookie from before a token rotation.
        let stale = format!("{}=v1.1.{}", auth::COOKIE_NAME, "0".repeat(64));
        let (response, _) = dispatch(
            &head(
                "POST",
                "/api/login",
                &[
                    ("Authorization", "Bearer 0123456789abcdef0123456789abcdef"),
                    ("Cookie", &stale),
                ],
            ),
            &probes,
            &config,
        );
        assert_eq!(response.code, 200);
        assert!(response.set_cookie.is_some());
    }

    #[test]
    fn dispatch_without_token_is_unchanged() {
        let probes = Fake::default();
        let config = ServeConfig::default();
        let (response, failed) = dispatch(&head("GET", "/api/status", &[]), &probes, &config);
        assert_eq!((response.code, failed), (200, false));
    }

    #[test]
    fn logout_revokes_copied_sessions_server_side() {
        let probes = Fake::default();
        let config = ServeConfig {
            token: Some(Token::new(TOKEN).unwrap()),
            ..ServeConfig::default()
        };
        let bearer = format!("Bearer {TOKEN}");
        let auth = [("Authorization", bearer.as_str())];
        let t0 = 1_800_000_000;
        let login = |now| {
            let (response, _) =
                dispatch_at(&head("POST", "/api/login", &auth), &probes, &config, now);
            assert_eq!(response.code, 200);
            response
                .set_cookie
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string()
        };
        let status = |cookie: &str, now| {
            dispatch_at(
                &head("GET", "/api/status", &[("Cookie", cookie)]),
                &probes,
                &config,
                now,
            )
            .0
            .code
        };
        let (first, second) = (login(t0), login(t0 + 10));
        assert_eq!(
            (status(&first, t0 + 11), status(&second, t0 + 11)),
            (200, 200)
        );
        // Logout with the *cookie itself* (the browser case), with
        // the CSRF defence cookie-authenticated state changes need.
        let (response, _) = dispatch_at(
            &head(
                "POST",
                "/api/logout",
                &[
                    ("Cookie", &second),
                    ("X-Oxidation-CSRF", "1"),
                    ("Host", "127.0.0.1:9091"),
                    ("Origin", "http://127.0.0.1:9091"),
                ],
            ),
            &probes,
            &config,
            t0 + 20,
        );
        assert_eq!(response.code, 200);
        assert!(response.set_cookie.unwrap().contains("Max-Age=0"));
        // Both previously issued cookies are dead although their HMAC
        // and expiry still verify; the browser page falls back to login.
        assert_eq!(
            (status(&first, t0 + 21), status(&second, t0 + 21)),
            (401, 401)
        );
        let (response, failed) = dispatch_at(
            &head("GET", "/", &[("Cookie", &first)]),
            &probes,
            &config,
            t0 + 21,
        );
        assert_eq!(response.code, 401);
        assert!(failed && response.body.contains("/api/login"));
        // Logging in again afterwards works and is not collateral.
        let fresh = login(t0 + 30);
        assert_eq!(status(&fresh, t0 + 31), 200);
        assert_eq!(status(&first, t0 + 31), 401);
        // Bearer logout revokes too, and mutations via a revoked
        // cookie are refused as unauthenticated.
        dispatch_at(
            &head("POST", "/api/logout", &auth),
            &probes,
            &config,
            t0 + 40,
        );
        assert_eq!(status(&fresh, t0 + 41), 401);
    }

    #[test]
    fn cookie_logout_requires_csrf_defence() {
        // The session cookie is ambient: SameSite=Strict withholds it
        // cross-site but still sends it same-site cross-origin (a
        // sibling subdomain, or another port on the same IP), so a
        // third-party page could otherwise drive logout and revoke
        // every session. Cookie logout must pass the same CSRF check
        // as mutations; bearer logout stays header-free.
        let probes = Fake::default();
        let config = ServeConfig {
            token: Some(Token::new(TOKEN).unwrap()),
            ..ServeConfig::default()
        };
        let bearer = format!("Bearer {TOKEN}");
        let auth = [("Authorization", bearer.as_str())];
        let t0 = 1_800_000_000;
        let (response, _) =
            dispatch_at(&head("POST", "/api/login", &auth), &probes, &config, t0);
        assert_eq!(response.code, 200);
        let cookie = response
            .set_cookie
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        // Ambient-cookie logout with no CSRF header/Origin: refused,
        // and the session is NOT revoked.
        let (response, _) = dispatch_at(
            &head("POST", "/api/logout", &[("Cookie", &cookie)]),
            &probes,
            &config,
            t0 + 10,
        );
        assert_eq!(response.code, 403);
        let (response, _) = dispatch_at(
            &head("GET", "/api/status", &[("Cookie", &cookie)]),
            &probes,
            &config,
            t0 + 11,
        );
        assert_eq!(response.code, 200);
        // With the CSRF header and Origin pinned to Host it works.
        let (response, _) = dispatch_at(
            &head(
                "POST",
                "/api/logout",
                &[
                    ("Cookie", &cookie),
                    ("X-Oxidation-CSRF", "1"),
                    ("Host", "127.0.0.1:9091"),
                    ("Origin", "http://127.0.0.1:9091"),
                ],
            ),
            &probes,
            &config,
            t0 + 20,
        );
        assert_eq!(response.code, 200);
        let (response, _) = dispatch_at(
            &head("GET", "/api/status", &[("Cookie", &cookie)]),
            &probes,
            &config,
            t0 + 21,
        );
        assert_eq!(response.code, 401);
    }

    #[test]
    fn revoked_cookie_cannot_mutate() {
        let probes = Fake::default();
        let executor = Arc::new(FakeExecutor::default());
        let config = mutation_config(executor.clone());
        let now = 1_800_000_000;
        let token = Token::new(TOKEN).unwrap();
        let cookie = format!("{}={}", auth::COOKIE_NAME, token.session_value(now));
        config.sessions.revoke_through(now + 5);
        let mut request = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[("Origin", "http://127.0.0.1:9091"), ("Cookie", &cookie)],
        );
        request.headers.retain(|(name, _)| name != "Authorization");
        let (response, _) = dispatch_at(&request, &probes, &config, now + 10);
        assert_eq!(response.code, 401);
        assert!(executor.calls.lock().unwrap().is_empty());
        // The same cookie is valid when issued after the mark.
        let fresh = Token::new(TOKEN).unwrap().session_value(now + 6);
        request.headers.retain(|(name, _)| name != "Cookie");
        request
            .headers
            .push(("Cookie".into(), format!("{}={fresh}", auth::COOKIE_NAME)));
        let (response, _) = dispatch_at(&request, &probes, &config, now + 10);
        assert_eq!(response.code, 200, "{}", response.body);
    }

    fn peer_head(method: &str, target: &str, headers: &[(&str, &str)], peer: &str) -> RequestHead {
        RequestHead {
            peer: Some(peer.parse().unwrap()),
            ..head(method, target, headers)
        }
    }

    #[test]
    fn repeated_bad_bearer_locks_out_peer_even_for_correct_token() {
        let probes = Fake::default();
        let config = ServeConfig {
            token: Some(Token::new(TOKEN).unwrap()),
            ..ServeConfig::default()
        };
        let bad = [("Authorization", "Bearer wrong-token-value-123456")];
        let good_header = format!("Bearer {TOKEN}");
        let good = [("Authorization", good_header.as_str())];
        let now = 1_800_000_000;
        for attempt in 1..=crate::throttle::MAX_FAILURES {
            let (response, failed) = dispatch_at(
                &peer_head("GET", "/api/status", &bad, "192.0.2.9"),
                &probes,
                &config,
                now,
            );
            assert_eq!((response.code, failed), (401, true), "attempt {attempt}");
        }
        // Locked: wrong token, correct token, and login are all 429
        // with Retry-After and no auth-failure sleep.
        for (method, target, headers) in [
            ("GET", "/api/status", &bad),
            ("GET", "/api/status", &good),
            ("POST", "/api/login", &good),
        ] {
            let (response, failed) = dispatch_at(
                &peer_head(method, target, headers, "192.0.2.9"),
                &probes,
                &config,
                now + 1,
            );
            assert_eq!(response.code, 429, "{method} {target}");
            assert!(!failed, "lockout must not hold a worker");
            assert_eq!(
                response.retry_after,
                Some(crate::throttle::LOCKOUT_SECS - 1)
            );
            assert!(response.set_cookie.is_none());
            assert!(!response.body.contains(TOKEN));
            let mut wire = Vec::new();
            write_message(&mut wire, &response, false, false).unwrap();
            let wire = String::from_utf8(wire).unwrap();
            assert!(wire.starts_with("HTTP/1.1 429 Too Many Requests\r\n"));
            assert!(wire.contains("Retry-After: 299\r\n"));
        }
        // A different peer is unaffected; healthz stays open; a
        // credential-less request from the locked peer is a plain 401.
        let (response, _) = dispatch_at(
            &peer_head("GET", "/api/status", &good, "192.0.2.10"),
            &probes,
            &config,
            now + 1,
        );
        assert_eq!(response.code, 200);
        let (response, _) = dispatch_at(
            &peer_head("GET", "/healthz", &[], "192.0.2.9"),
            &probes,
            &config,
            now + 1,
        );
        assert_eq!(response.code, 200);
        let (response, _) = dispatch_at(
            &peer_head("GET", "/api/status", &[], "192.0.2.9"),
            &probes,
            &config,
            now + 1,
        );
        assert_eq!(response.code, 401);
        // Lockout expires.
        let (response, _) = dispatch_at(
            &peer_head("GET", "/api/status", &good, "192.0.2.9"),
            &probes,
            &config,
            now + crate::throttle::LOCKOUT_SECS,
        );
        assert_eq!(response.code, 200);
    }

    #[test]
    fn lockout_counts_only_bearer_guesses_and_success_resets() {
        let probes = Fake::default();
        let config = ServeConfig {
            token: Some(Token::new(TOKEN).unwrap()),
            ..ServeConfig::default()
        };
        let now = 1_800_000_000;
        let stale = format!("{}=v1.1.{}", auth::COOKIE_NAME, "0".repeat(64));
        // Stale/forged cookies and missing credentials never lock.
        for _ in 0..(crate::throttle::MAX_FAILURES * 2) {
            for headers in [&[("Cookie", stale.as_str())][..], &[][..]] {
                let (response, _) = dispatch_at(
                    &peer_head("GET", "/api/status", headers, "192.0.2.20"),
                    &probes,
                    &config,
                    now,
                );
                assert_eq!(response.code, 401);
            }
        }
        // Failures below the limit, then a success, reset the budget.
        let bad = [("Authorization", "Bearer wrong-token-value-123456")];
        let good_header = format!("Bearer {TOKEN}");
        let good = [("Authorization", good_header.as_str())];
        for _ in 0..crate::throttle::MAX_FAILURES - 1 {
            dispatch_at(
                &peer_head("GET", "/api/status", &bad, "192.0.2.20"),
                &probes,
                &config,
                now,
            );
        }
        let (response, _) = dispatch_at(
            &peer_head("POST", "/api/login", &good, "192.0.2.20"),
            &probes,
            &config,
            now,
        );
        assert_eq!(response.code, 200);
        for _ in 0..crate::throttle::MAX_FAILURES - 1 {
            let (response, _) = dispatch_at(
                &peer_head("GET", "/api/status", &bad, "192.0.2.20"),
                &probes,
                &config,
                now,
            );
            assert_eq!(response.code, 401, "budget was reset by the success");
        }
    }

    #[test]
    fn bad_bearer_on_mutation_route_counts_and_never_executes() {
        let probes = Fake::default();
        let executor = Arc::new(FakeExecutor::default());
        let config = mutation_config(executor.clone());
        let now = 1_800_000_000;
        let mut request = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[],
        );
        request.peer = Some("192.0.2.30".parse().unwrap());
        for (name, value) in &mut request.headers {
            if name == "Authorization" {
                *value = "Bearer wrong-token-value-123456".into();
            }
        }
        for _ in 0..crate::throttle::MAX_FAILURES {
            let (response, _) = dispatch_at(&request, &probes, &config, now);
            assert_eq!(response.code, 401);
        }
        // Even the right token is now refused for mutations.
        request.headers.retain(|(name, _)| name != "Authorization");
        request
            .headers
            .push(("Authorization".into(), format!("Bearer {TOKEN}")));
        let (response, _) = dispatch_at(&request, &probes, &config, now + 1);
        assert_eq!(response.code, 429);
        assert!(executor.calls.lock().unwrap().is_empty());
    }

    #[derive(Default)]
    struct FakeExecutor {
        calls: std::sync::Mutex<Vec<String>>,
        fail: bool,
        /// When set, make this audit file group/world-readable during
        /// execution so the outcome record (not the intent) fails.
        break_audit: Option<std::path::PathBuf>,
    }

    impl Executor for FakeExecutor {
        fn service(&self, action: Action, unit: &str) -> Result<String, String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{} {unit}", action.label()));
            if let Some(path) = &self.break_audit {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
                }
            }
            if self.fail {
                Err("systemctl: exit status: 1: Access denied".into())
            } else {
                Ok("done".into())
            }
        }

        fn update_check(&self) -> Result<String, String> {
            self.calls.lock().unwrap().push("update-check".into());
            Ok("No changes".into())
        }
    }

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn mutation_config(executor: Arc<FakeExecutor>) -> ServeConfig {
        let mut mutations = MutationConfig::default();
        mutations.enabled = true;
        mutations.allowlist = ["example.service".to_string()].into_iter().collect();
        ServeConfig {
            token: Some(Token::new(TOKEN).unwrap()),
            mutations,
            executor: Some(executor),
            ..ServeConfig::default()
        }
    }

    fn mutation_head(body: &str, extra: &[(&str, &str)]) -> RequestHead {
        let mut headers = vec![
            ("Authorization".to_string(), format!("Bearer {TOKEN}")),
            ("X-Oxidation-CSRF".to_string(), "1".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Host".to_string(), "127.0.0.1:9091".to_string()),
        ];
        headers.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        RequestHead {
            method: "POST".into(),
            target: "/api/services/example.service/restart".into(),
            headers,
            body: body.as_bytes().to_vec(),
            content_length: Some(body.len()),
            peer: None,
        }
    }

    #[test]
    fn mutations_disabled_and_unauthenticated_never_execute() {
        let probes = Fake::default();
        let executor = Arc::new(FakeExecutor::default());
        // Enabled config but no credentials: 401.
        let config = mutation_config(executor.clone());
        let mut request = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[],
        );
        request.headers.retain(|(name, _)| name != "Authorization");
        let (response, failed) = dispatch(&request, &probes, &config);
        assert_eq!(response.code, 401);
        assert!(failed);
        // Authenticated but mutations disabled (default): 403.
        let config = ServeConfig {
            token: Some(Token::new(TOKEN).unwrap()),
            executor: Some(executor.clone()),
            ..ServeConfig::default()
        };
        let request = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[],
        );
        let (response, _) = dispatch(&request, &probes, &config);
        assert_eq!(response.code, 403);
        assert!(response.body.contains("mutations are disabled"));
        // No token configured at all: 403 even if enabled in config.
        let mut config = mutation_config(executor.clone());
        config.token = None;
        let (response, _) = dispatch(&request, &probes, &config);
        assert_eq!(response.code, 403);
        assert!(executor.calls.lock().unwrap().is_empty());
        // Status endpoint reports the disabled default honestly.
        let (response, _) = dispatch(
            &head("GET", "/api/mutations", &[]),
            &probes,
            &ServeConfig::default(),
        );
        assert!(
            response.body.contains(r#""enabled":false"#),
            "{}",
            response.body
        );
    }

    #[test]
    fn mutations_require_csrf_origin_allowlist_and_confirm() {
        let probes = Fake::default();
        let executor = Arc::new(FakeExecutor::default());
        let config = mutation_config(executor.clone());
        let execute = r#"{"dry_run":false,"confirm":"restart example.service"}"#;
        // Missing CSRF header.
        let mut head = mutation_head(execute, &[]);
        head.headers.retain(|(name, _)| name != "X-Oxidation-CSRF");
        assert_eq!(dispatch(&head, &probes, &config).0.code, 403);
        // Cross-site fetch metadata.
        let head = mutation_head(execute, &[("Sec-Fetch-Site", "cross-site")]);
        assert_eq!(dispatch(&head, &probes, &config).0.code, 403);
        // Origin pinned to Host.
        let head = mutation_head(execute, &[("Origin", "https://evil.example")]);
        assert_eq!(dispatch(&head, &probes, &config).0.code, 403);
        let head = mutation_head(execute, &[("Origin", "http://127.0.0.1:9091")]);
        assert_eq!(dispatch(&head, &probes, &config).0.code, 200);
        assert_eq!(executor.calls.lock().unwrap().len(), 1);
        // Cookie auth without Origin is refused (ambient credential).
        let mut head = mutation_head(execute, &[]);
        head.headers.retain(|(name, _)| name != "Authorization");
        let session = Token::new(TOKEN).unwrap().session_value(now_unix());
        head.headers
            .push(("Cookie".into(), format!("{}={session}", auth::COOKIE_NAME)));
        assert_eq!(dispatch(&head, &probes, &config).0.code, 403);
        // Non-allowlisted unit.
        let mut head = mutation_head(r#"{"dry_run":true}"#, &[]);
        head.target = "/api/services/other.service/restart".into();
        assert_eq!(dispatch(&head, &probes, &config).0.code, 403);
        // Wrong confirm phrase on a fresh config (rate gate is per config).
        let config = mutation_config(executor.clone());
        let head = mutation_head(r#"{"dry_run":false,"confirm":"restart"}"#, &[]);
        assert_eq!(dispatch(&head, &probes, &config).0.code, 400);
        assert_eq!(
            executor.calls.lock().unwrap().len(),
            1,
            "only the valid execute ran"
        );
    }

    #[test]
    fn mutations_dry_run_by_default_and_execute_audits() {
        let probes = Fake::default();
        let executor = Arc::new(FakeExecutor::default());
        let dir = std::env::temp_dir().join(format!("oxweb-http-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.log");
        let mut config = mutation_config(executor.clone());
        config.mutations.audit_path = Some(audit.clone());
        // Empty body and explicit dry_run are previews: no execution.
        for body in ["", "{}", r#"{"dry_run":true}"#] {
            let (response, _) = dispatch(&mutation_head(body, &[]), &probes, &config);
            assert_eq!(response.code, 200, "{body}");
            assert!(response.body.contains(r#""dry_run":true,"executed":false"#));
            assert!(response
                .body
                .contains(r#""confirm_required":"restart example.service""#));
        }
        assert!(executor.calls.lock().unwrap().is_empty());
        // Exact confirm executes once and audits intent + outcome.
        let head = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[],
        );
        let (response, _) = dispatch(&head, &probes, &config);
        assert_eq!(response.code, 200, "{}", response.body);
        assert!(response.body.contains(r#""executed":true"#));
        assert_eq!(
            executor.calls.lock().unwrap().as_slice(),
            ["restart example.service"]
        );
        let log = std::fs::read_to_string(&audit).unwrap();
        assert!(log.contains(r#""event":"preview""#));
        assert!(log.contains(r#""event":"intent""#));
        assert!(log.contains(r#""event":"outcome""#));
        assert!(!log.contains(TOKEN), "audit must never contain the token");
        std::fs::remove_dir_all(&dir).ok();
    }

    fn audit_lines(path: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn audit_tmp(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("oxweb-cap-{tag}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.log");
        (dir, audit)
    }

    #[test]
    fn unauthenticated_mutation_flood_audit_is_capped_and_recovers() {
        let probes = Fake::default();
        let (dir, audit) = audit_tmp("unauth");
        let mut config = mutation_config(Arc::new(FakeExecutor::default()));
        config.mutations.audit_path = Some(audit.clone());
        let mut anon = mutation_head("", &[]);
        anon.headers.clear();
        let mut bad_unit = mutation_head("", &[]);
        bad_unit.headers.clear();
        bad_unit.target = "/api/services/bad;unit/restart".into();
        for i in 0..200 {
            let head = if i % 2 == 0 { &anon } else { &bad_unit };
            let (response, auth_failed) = dispatch_at(head, &probes, &config, 1_000 + i / 100);
            assert_eq!(response.code, 401);
            assert!(auth_failed, "responses and delays are unchanged");
        }
        let lines = audit_lines(&audit);
        assert_eq!(lines.len(), 20, "{lines:?}");
        assert!(lines.iter().all(|l| l.contains(r#""event":"denied""#)));
        // Still inside the window: nothing more is written.
        dispatch_at(&anon, &probes, &config, 1_059);
        assert_eq!(audit_lines(&audit).len(), 20);
        // Window elapsed: first record is written and reports the loss.
        dispatch_at(&anon, &probes, &config, 1_060);
        let lines = audit_lines(&audit);
        assert_eq!(lines.len(), 21);
        let last = lines.last().unwrap();
        assert!(
            last.contains("+181 pre-auth audit records suppressed"),
            "200 sent + 1 in-window - 20 written = 181: {last}"
        );
        // The suppressed count is reported once, not repeated.
        dispatch_at(&anon, &probes, &config, 1_061);
        assert!(!audit_lines(&audit).last().unwrap().contains("suppressed"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn no_token_mutation_flood_audit_is_capped() {
        let probes = Fake::default();
        let (dir, audit) = audit_tmp("notoken");
        let mut config = ServeConfig::default();
        config.mutations.audit_path = Some(audit.clone());
        let ok = head("POST", "/api/services/example.service/restart", &[]);
        let bad = head("POST", "/api/services/bad;unit/restart", &[]);
        for i in 0..500 {
            let (response, auth_failed) =
                dispatch_at(if i % 2 == 0 { &ok } else { &bad }, &probes, &config, 5_000);
            assert!(!auth_failed, "no-token path keeps its no-delay behaviour");
            assert_eq!(response.code, if i % 2 == 0 { 403 } else { 400 });
        }
        assert_eq!(audit_lines(&audit).len(), 20);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn authenticated_mutation_audit_is_never_capped() {
        let probes = Fake::default();
        let (dir, audit) = audit_tmp("authed");
        let mut config = mutation_config(Arc::new(FakeExecutor::default()));
        config.mutations.audit_path = Some(audit.clone());
        // Saturate the pre-auth cap first.
        let mut anon = mutation_head("", &[]);
        anon.headers.clear();
        for _ in 0..50 {
            dispatch_at(&anon, &probes, &config, 9_000);
        }
        assert_eq!(audit_lines(&audit).len(), 20);
        // Authenticated previews and invalid-unit denials: all recorded.
        let mut bad_unit = mutation_head("", &[]);
        bad_unit.target = "/api/services/bad;unit/restart".into();
        for _ in 0..30 {
            assert_eq!(
                dispatch_at(&mutation_head("", &[]), &probes, &config, 9_000)
                    .0
                    .code,
                200
            );
            assert_eq!(dispatch_at(&bad_unit, &probes, &config, 9_000).0.code, 400);
        }
        let lines = audit_lines(&audit);
        let count = |event: &str| {
            lines
                .iter()
                .filter(|l| l.contains(&format!(r#""event":"{event}""#)))
                .count()
        };
        assert_eq!(count("preview"), 30);
        assert_eq!(count("denied"), 20 + 30);
        // An authenticated execute still writes intent and outcome.
        let exec = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[],
        );
        assert_eq!(dispatch_at(&exec, &probes, &config, 9_000).0.code, 200);
        let lines = audit_lines(&audit);
        assert!(lines.iter().any(|l| l.contains(r#""event":"intent""#)));
        assert!(lines.iter().any(|l| l.contains(r#""event":"outcome""#)));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn mutations_dry_run_only_update_check_and_executor_failure() {
        let probes = Fake::default();
        let executor = Arc::new(FakeExecutor::default());
        let mut config = mutation_config(executor.clone());
        config.mutations.dry_run_only = true;
        let head = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[],
        );
        assert_eq!(dispatch(&head, &probes, &config).0.code, 403);
        // Update check is a separate opt-in.
        let mut head = mutation_head(r#"{"dry_run":true}"#, &[]);
        head.target = "/api/update/check".into();
        assert_eq!(dispatch(&head, &probes, &config).0.code, 403);
        config.mutations.allow_update_check = true;
        config.mutations.dry_run_only = false;
        let (response, _) = dispatch(&head, &probes, &config);
        assert_eq!(response.code, 200);
        assert!(response
            .body
            .contains(r#""confirm_required":"update check""#));
        let mut head = mutation_head(r#"{"dry_run":false,"confirm":"update check"}"#, &[]);
        head.target = "/api/update/check".into();
        assert_eq!(dispatch(&head, &probes, &config).0.code, 200);
        assert_eq!(executor.calls.lock().unwrap().as_slice(), ["update-check"]);
        // Executor failure surfaces as 502 with executed=true.
        let failing = Arc::new(FakeExecutor {
            fail: true,
            ..FakeExecutor::default()
        });
        let config = mutation_config(failing);
        let head = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[],
        );
        let (response, _) = dispatch(&head, &probes, &config);
        assert_eq!(response.code, 502);
        assert!(response.body.contains(r#""outcome":"failed""#));
    }

    #[test]
    fn executed_but_unrecorded_is_distinguishable_from_refusal() {
        // The mutation runs, then the outcome audit write fails: the
        // response must say executed + audit_recorded:false so the
        // browser can warn "verify before retrying" instead of
        // showing a generic failure that invites a blind retry. A
        // refusal before execution carries neither marker.
        let (dir, audit) = audit_tmp("unrecorded");
        let executor = Arc::new(FakeExecutor {
            break_audit: Some(audit.clone()),
            ..FakeExecutor::default()
        });
        let mut config = mutation_config(executor.clone());
        config.mutations.audit_path = Some(audit.clone());
        let head = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[],
        );
        let (response, _) = dispatch(&head, &Fake::default(), &config);
        assert_eq!(executor.calls.lock().unwrap().len(), 1, "it did execute");
        assert_eq!(response.code, 503);
        assert!(
            response.body.contains(r#""executed":true"#),
            "{}",
            response.body
        );
        assert!(
            response.body.contains(r#""audit_recorded":false"#),
            "{}",
            response.body
        );
        // Poisoned afterwards: restore the audit file, and the next
        // execute is still refused (503 from the gate), unexecuted.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&audit, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let (response, _) = dispatch(&head, &Fake::default(), &config);
        assert_eq!(response.code, 503);
        assert!(
            !response.body.contains(r#""executed":true"#),
            "{}",
            response.body
        );
        assert_eq!(executor.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn framing_rejects_smuggling_shapes() {
        let headers = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            content_length("POST", &headers(&[("Content-Length", "2")])).unwrap(),
            Some(2)
        );
        for (method, pairs) in [
            ("POST", vec![]),
            (
                "POST",
                vec![("Content-Length", "1"), ("Content-Length", "1")],
            ),
            ("POST", vec![("Transfer-Encoding", "chunked")]),
            (
                "POST",
                vec![("Content-Length", "0"), ("Expect", "100-continue")],
            ),
            ("POST", vec![("Content-Length", "99999")]),
            ("POST", vec![("Content-Length", "-1")]),
            ("GET", vec![("Transfer-Encoding", "chunked")]),
        ] {
            assert!(
                content_length(method, &headers(&pairs)).is_err(),
                "{method} {pairs:?}"
            );
        }
        // Body bytes in the same read as the head are preserved.
        let (head, rest) = split_head(b"POST /x HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert!(head.ends_with(b"\r\n\r\n"));
        assert_eq!(rest, b"{}");
        assert!(split_head(b"GET / HTTP/1.1\r\nHost: x").is_none());
        // LF head + CRLF blank line inside the body: earliest wins.
        let (head, rest) =
            split_head(b"POST /x HTTP/1.1\nContent-Length: 9\n\n{\r\n\r\n}").unwrap();
        assert!(head.ends_with(b"\n\n"));
        assert_eq!(rest, b"{\r\n\r\n}");
        // Strict request line.
        for junk in [
            &b"GET / HTTP/2.0\r\n\r\n"[..],
            b"get / HTTP/1.1\r\n\r\n",
            b"GET http://evil.example/ HTTP/1.1\r\n\r\n",
            b"GET  /  HTTP/1.1\r\n\r\n",
            b"POST /api/login HTTP/1.1\r\n\r\n",
        ] {
            assert!(
                parse_head(junk).is_err(),
                "{:?}",
                String::from_utf8_lossy(junk)
            );
        }
    }

    #[test]
    fn parse_head_reads_headers_and_rejects_junk() {
        let parsed = parse_head(
            b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer abc \r\n\r\n",
        )
        .unwrap();
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.headers.len(), 2);
        assert_eq!(parsed.headers[1].1, "Bearer abc");
        for junk in [
            &b"GET / HTTP/1.1\r\n folded\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nNoColonHere\r\n\r\n",
            b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n",
            b"\r\n\r\n",
            b"",
        ] {
            assert!(parse_head(junk).is_err());
        }
    }

    #[test]
    fn unauthorized_wire_has_challenge_and_no_token() {
        let response = unauthorized(false);
        let mut wire = Vec::new();
        write_message(&mut wire, &response, false, false).unwrap();
        let wire = String::from_utf8(wire).unwrap();
        assert!(wire.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(wire.contains("WWW-Authenticate: Bearer\r\n"));
    }

    #[test]
    fn no_token_mode_refuses_non_loopback_host_names() {
        let probes = Fake::default();
        let config = ServeConfig::default();
        let get = |host: &[(&str, &str)], config: &ServeConfig| {
            dispatch_at(&head("GET", "/api/logs", host), &probes, config, 1)
                .0
                .code
        };
        // Regression: any Host was served, so a DNS-rebinding page
        // could read the journal from the unauthenticated dashboard.
        for evil in [
            "evil.example",
            "evil.example:9091",
            "127.0.0.1.evil.example",
            "localhost.evil.example:9091",
            "10.0.0.5:9091",
            "[2001:db8::1]:9091",
            "[::1]x",
            "127.0.0.1:",
            "",
        ] {
            assert_eq!(get(&[("Host", evil)], &config), 403, "{evil:?}");
        }
        assert_eq!(
            get(
                &[("Host", "127.0.0.1:9091"), ("Host", "127.0.0.1:9091")],
                &config
            ),
            403,
            "duplicate Host is ambiguous"
        );
        for good in [
            "127.0.0.1:9091",
            "127.0.0.1",
            "127.1.2.3:80",
            "localhost",
            "LOCALHOST:19091",
            "[::1]",
            "[::1]:9091",
        ] {
            assert_eq!(get(&[("Host", good)], &config), 200, "{good:?}");
        }
        // No Host at all is not a browser (HTTP/1.0 tooling).
        assert_eq!(get(&[], &config), 200);
        // An authenticating proxy that is the sole client may forward
        // the public name; token mode never needed the guard.
        let proxied = ServeConfig {
            allow_unauthenticated_nonloopback: true,
            ..ServeConfig::default()
        };
        assert_eq!(get(&[("Host", "dash.example")], &proxied), 200);
        let token_mode = ServeConfig {
            token: Some(Token::new(TOKEN).unwrap()),
            ..ServeConfig::default()
        };
        let bearer = format!("Bearer {TOKEN}");
        assert_eq!(
            get(
                &[("Host", "dash.example"), ("Authorization", &bearer)],
                &token_mode
            ),
            200
        );
    }

    fn inline_scripts(html: &str) -> Vec<&str> {
        html.split("<script>")
            .skip(1)
            .map(|rest| rest.split_once("</script>").unwrap().0)
            .collect()
    }

    #[test]
    fn csp_pins_every_inline_script_by_hash_without_unsafe_inline() {
        let csp = content_security_policy();
        let script_src = csp
            .split(';')
            .map(str::trim)
            .find(|d| d.starts_with("script-src "))
            .unwrap();
        // Regression: script-src used to be 'unsafe-inline'.
        assert!(!script_src.contains("unsafe-inline"), "{script_src}");
        let probes = Fake::default();
        let pages = [
            route("GET", "/", &probes).body,
            auth::login_page(),
            crate::render_index(&Status::default()),
        ];
        for page in &pages {
            let scripts = inline_scripts(page);
            assert_eq!(scripts.len(), 1, "one inline script per page");
            for script in scripts {
                let hash = format!("'sha256-{}'", base64(&auth::sha256(script.as_bytes())));
                assert!(script_src.contains(&hash), "{hash} not in {script_src}");
            }
        }
        // No inline event handlers or javascript: URLs, which hashes
        // would not cover.
        for page in &pages {
            let lower = page.to_ascii_lowercase();
            assert!(!lower.contains("javascript:"));
            for handler in [
                " onclick=",
                " onload=",
                " onsubmit=",
                " onerror=",
                " oninput=",
            ] {
                assert!(!lower.contains(handler), "{handler}");
            }
        }
        let mut wire = Vec::new();
        write_message(&mut wire, &unauthorized(true), false, false).unwrap();
        assert!(String::from_utf8(wire)
            .unwrap()
            .contains(&format!("Content-Security-Policy: {csp}\r\n")));
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected);
        }
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }

    #[test]
    fn slow_reader_cannot_hold_a_worker_past_the_write_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // The client drains 4 KiB every 20 ms: each individual write
        // makes progress, so only a whole-response deadline stops it.
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::clone(&done);
        let reader = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::SeqCst) && client.read(&mut buf).is_ok_and(|n| n > 0) {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let (mut server, _) = listener.accept().unwrap();
        let payload = vec![b'x'; 64 * 1024 * 1024];
        let start = Instant::now();
        let result = write_by_deadline(&mut server, &payload, start + Duration::from_millis(300));
        let elapsed = start.elapsed();
        done.store(true, Ordering::SeqCst);
        assert!(result.is_err(), "64 MiB cannot drain at ~200 KiB/s");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
        drop(server);
        reader.join().unwrap();

        // A prompt reader gets every byte; a past deadline writes none.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let reader = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            got
        });
        let (mut server, _) = listener.accept().unwrap();
        let past = Instant::now();
        std::thread::sleep(Duration::from_millis(1));
        assert_eq!(
            write_by_deadline(&mut server, b"late", past)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        write_by_deadline(&mut server, b"hello", Instant::now() + SOCKET_TIMEOUT).unwrap();
        drop(server);
        assert_eq!(reader.join().unwrap(), b"hello");
    }

    #[test]
    fn socket_activated_listener_serves_then_exits_when_idle() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            serve_with_listener(
                listener,
                ServeConfig::default(),
                Some(Duration::from_millis(400)),
            )
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut body = String::new();
        client.read_to_string(&mut body).unwrap();
        assert!(body.contains("200"), "healthz response missing 200");
        // No further connections: the accept loop must return on its
        // own (socket unit re-activates on the next hit), not hang.
        let start = Instant::now();
        let result = server.join().unwrap();
        assert!(result.is_ok(), "{result:?}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn audit_failures_do_not_leak_filesystem_paths_to_clients() {
        let probes = Fake::default();
        let executor = Arc::new(FakeExecutor::default());
        // Validates (absent file is fine) but cannot be opened.
        let mut config = mutation_config(executor.clone());
        let secret_dir = "/nonexistent-oxweb-secret-dir";
        config.mutations.audit_path = Some(format!("{secret_dir}/audit.log").into());
        for body in [
            r#"{"dry_run":true}"#,
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
        ] {
            let (response, _) = dispatch(&mutation_head(body, &[]), &probes, &config);
            assert_eq!(response.code, 503, "{body}");
            assert!(response.body.contains("audit log unavailable"));
            assert!(!response.body.contains(secret_dir), "{}", response.body);
        }
        assert!(
            executor.calls.lock().unwrap().is_empty(),
            "no audit, no execute"
        );
        // An invalid config (here: a symlinked audit path) is refused
        // the same way, without echoing the path.
        let dir = std::env::temp_dir().join(format!("oxweb-leak-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("audit-link.log");
        std::os::unix::fs::symlink("/dev/null", &link).ok();
        config.mutations.audit_path = Some(link.clone());
        let (response, _) = dispatch(&mutation_head("", &[]), &probes, &config);
        assert_eq!(response.code, 503);
        assert!(response.body.contains("configuration is invalid"));
        assert!(!response.body.contains(&dir.display().to_string()));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn mutation_audit_records_carry_the_tcp_peer() {
        let probes = Fake::default();
        let (dir, audit) = audit_tmp("peer");
        let mut config = mutation_config(Arc::new(FakeExecutor::default()));
        config.mutations.audit_path = Some(audit.clone());
        let mut request = mutation_head(
            r#"{"dry_run":false,"confirm":"restart example.service"}"#,
            &[("X-Forwarded-For", "203.0.113.99")],
        );
        request.peer = Some("192.0.2.77".parse().unwrap());
        assert_eq!(dispatch(&request, &probes, &config).0.code, 200);
        let lines = audit_lines(&audit);
        assert!(lines.len() >= 2);
        for line in &lines {
            assert!(line.contains(r#""peer":"192.0.2.77""#), "{line}");
            assert!(!line.contains("203.0.113.99"), "forwarded header ignored");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn lan_bind_requires_token_and_explicit_allow_lan() {
        let lan: std::net::SocketAddr = "192.168.1.50:9091".parse().unwrap();
        let any: std::net::SocketAddr = "0.0.0.0:9091".parse().unwrap();
        let v6: std::net::SocketAddr = "[::]:9091".parse().unwrap();
        let loopback: std::net::SocketAddr = "127.0.0.1:9091".parse().unwrap();
        let token = || Some(Token::new("0123456789abcdef0123456789abcdef").unwrap());
        // Default stays loopback-friendly and LAN-closed.
        assert_eq!(
            validate_bind(loopback, &ServeConfig::default()).unwrap(),
            None
        );
        for bound in [lan, any, v6] {
            // No token: refused, --allow-lan does not replace auth.
            let err = validate_bind(bound, &ServeConfig::default()).unwrap_err();
            assert!(err.to_string().contains("unauthenticated"), "{err}");
            let err = validate_bind(
                bound,
                &ServeConfig {
                    allow_lan: true,
                    ..ServeConfig::default()
                },
            )
            .unwrap_err();
            assert!(err.to_string().contains("unauthenticated"), "{err}");
            // Token alone is not opt-in: changing --bind must not
            // silently expose the dashboard.
            let err = validate_bind(
                bound,
                &ServeConfig {
                    token: token(),
                    ..ServeConfig::default()
                },
            )
            .unwrap_err();
            assert!(err.to_string().contains("--allow-lan"), "{err}");
            assert!(err.to_string().contains("web_sources"), "{err}");
            // Token + explicit opt-in serves, with the cleartext warning.
            let warning = validate_bind(
                bound,
                &ServeConfig {
                    token: token(),
                    allow_lan: true,
                    ..ServeConfig::default()
                },
            )
            .unwrap()
            .unwrap();
            assert!(warning.contains("cleartext"), "{warning}");
            assert!(warning.contains("web_sources"), "{warning}");
        }
        // The proxy escape hatch is unchanged and still loud.
        let warning = validate_bind(
            lan,
            &ServeConfig {
                allow_unauthenticated_nonloopback: true,
                ..ServeConfig::default()
            },
        )
        .unwrap()
        .unwrap();
        assert!(warning.contains("NO AUTHENTICATION"), "{warning}");
        // End to end: serve_with_listener refuses before accepting.
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let err = serve_with_listener(
            listener,
            ServeConfig {
                token: token(),
                ..ServeConfig::default()
            },
            None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
