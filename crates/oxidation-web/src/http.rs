use crate::auth::{self, Token};
use crate::probes::*;
use crate::{json_escape, status_json, ui};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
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
            405 => "Method Not Allowed",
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
}

/// Read and parse the request head (request line + headers) with a
/// hard size cap and deadline. Header values are returned for auth
/// checks only; callers must never log them.
fn request_head(stream: &TcpStream) -> io::Result<RequestHead> {
    let deadline = Instant::now() + SOCKET_TIMEOUT;
    let mut reader = BufReader::with_capacity(HEAD_CAP, stream);
    let mut head = Vec::new();
    loop {
        if head.windows(4).any(|w| w == b"\r\n\r\n") || head.windows(2).any(|w| w == b"\n\n") {
            break;
        }
        if head.len() >= HEAD_CAP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized request head",
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        let take = chunk.len().min(HEAD_CAP - head.len());
        head.extend_from_slice(&chunk[..take]);
        reader.consume(take);
    }
    parse_head(&head)
}

fn parse_head(head: &[u8]) -> io::Result<RequestHead> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid request head");
    let text = std::str::from_utf8(head).map_err(|_| invalid())?;
    let mut lines = text.lines();
    let request_line = lines.next().ok_or_else(invalid)?;
    if request_line.len() >= REQUEST_CAP {
        return Err(invalid());
    }
    let mut parts = request_line.split_ascii_whitespace();
    let method = parts.next().ok_or_else(invalid)?.to_string();
    let target = parts.next().ok_or_else(invalid)?.to_string();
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
    Ok(RequestHead {
        method,
        target,
        headers,
    })
}

fn write_response(mut stream: TcpStream, response: Response, head_only: bool, timeout: Duration) {
    if stream.set_write_timeout(Some(timeout)).is_err() {
        return;
    }
    let _ = write_message(&mut stream, &response, head_only);
}

fn write_message(mut writer: impl Write, response: &Response, head_only: bool) -> io::Result<()> {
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
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; \
         script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n\
         {allow}{challenge}{cookie}Connection: close\r\n\r\n",
        response.code, response.reason(), response.content_type, response.body.len()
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
    /// Add `Secure` to the login cookie (TLS reverse-proxy deployments).
    pub cookie_secure: bool,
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

/// Decide the response for one parsed request. Split from the socket
/// code so auth behaviour is unit-testable without a listener.
fn dispatch(head: &RequestHead, probes: &dyn Probes, config: &ServeConfig) -> (Response, bool) {
    let path = head.target.split('?').next().unwrap_or("");
    let Some(token) = &config.token else {
        return (route(&head.method, &head.target, probes), false);
    };
    // Liveness stays open so supervisors can probe without the secret;
    // it reveals nothing but "ok".
    if path == "/healthz" && matches!(head.method.as_str(), "GET" | "HEAD") {
        return (route(&head.method, &head.target, probes), false);
    }
    if !auth::authorized(token, &head.headers) {
        let browser = head.method == "GET" && matches!(path, "/" | "/index.html");
        return (unauthorized(browser), true);
    }
    // Login/logout are the only POSTs, and both require the token
    // first, so they cannot be driven cross-site without the secret.
    if head.method == "POST" && path == "/api/login" {
        return (
            Response {
                set_cookie: Some(auth::login_cookie(token, config.cookie_secure)),
                ..Response::json(200, r#"{"ok":true}"#.into())
            },
            false,
        );
    }
    if head.method == "POST" && path == "/api/logout" {
        return (
            Response {
                set_cookie: Some(auth::logout_cookie(config.cookie_secure)),
                ..Response::json(200, r#"{"ok":true}"#.into())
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
            write_response(
                stream,
                Response::error(400, "invalid or oversized request"),
                false,
                SOCKET_TIMEOUT,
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
    write_response(stream, response, head_only, SOCKET_TIMEOUT);
}

struct Connection(Arc<AtomicUsize>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn serve(addr: &str) -> io::Result<()> {
    serve_with(addr, ServeConfig::default())
}

pub fn serve_with(addr: &str, config: ServeConfig) -> io::Result<()> {
    const MAX_CONNECTIONS: usize = 32;
    let listener = TcpListener::bind(addr)?;
    let bound = listener.local_addr()?;
    if !bound.ip().is_loopback() && config.token.is_none() {
        if !config.allow_unauthenticated_nonloopback {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing unauthenticated non-loopback bind {bound}: configure a token \
                     (--token-file, OXIDATION_WEB_TOKEN_FILE, OXIDATION_WEB_TOKEN, or a \
                     systemd credential), bind loopback, or pass \
                     --allow-unauthenticated-nonloopback behind an authenticating proxy"
                ),
            ));
        }
        eprintln!(
            "WARNING: oxidation-web is listening on non-loopback address {bound} with NO AUTHENTICATION (explicitly allowed)."
        );
    }
    let auth_state = if config.token.is_some() {
        "token auth required"
    } else {
        "no auth, loopback only"
    };
    eprintln!("oxidation-web listening on http://{bound}/ (read-only, {auth_state})");
    let probes = Arc::new(SystemProbes::default());
    let config = Arc::new(config);
    let connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                // Only the accept loop increments the count. Workers can only decrement it.
                if connections.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                    write_response(
                        stream,
                        Response::error(503, "connection limit reached"),
                        false,
                        Duration::from_millis(100),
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
                    eprintln!("oxidation-web: connection worker failed: {error}");
                }
            }
            Err(e) => eprintln!("oxidation-web: accept failed: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Status;
    use std::cell::Cell;

    #[derive(Default)]
    struct Fake {
        offline: bool,
        checks: Cell<usize>,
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
    fn response_headers_and_head_body_on_wire() {
        let probes = Fake::default();
        let mut wire = Vec::new();
        write_message(&mut wire, &route("POST", "/missing", &probes), false).unwrap();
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
        write_message(&mut wire, &route("HEAD", "/healthz", &probes), true).unwrap();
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
        for target in ["/api/status", "/api/logs", "/api/services", "/unknown"] {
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
        // Healthz is open; mutations still 405 once authenticated.
        let (response, failed) = dispatch(&head("GET", "/healthz", &[]), &probes, &config);
        assert_eq!((response.code, failed), (200, false));
        let auth = [("Authorization", "Bearer 0123456789abcdef0123456789abcdef")];
        let (response, _) = dispatch(&head("GET", "/api/status", &auth), &probes, &config);
        assert_eq!(response.code, 200);
        let (response, _) = dispatch(&head("POST", "/api/status", &auth), &probes, &config);
        assert_eq!(response.code, 405);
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
    }

    #[test]
    fn dispatch_without_token_is_unchanged() {
        let probes = Fake::default();
        let config = ServeConfig::default();
        let (response, failed) = dispatch(&head("GET", "/api/status", &[]), &probes, &config);
        assert_eq!((response.code, failed), (200, false));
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
        write_message(&mut wire, &response, false).unwrap();
        let wire = String::from_utf8(wire).unwrap();
        assert!(wire.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
        assert!(wire.contains("WWW-Authenticate: Bearer\r\n"));
    }
}
