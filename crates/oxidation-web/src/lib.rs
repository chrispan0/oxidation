//! oxidation-web: minimal, std-only status web UI for Oxidation OS.
//!
//! Two surfaces share the same read-only probes:
//!   * this crate's HTTP server (`GET /`, `GET /api/status`, `GET /healthz`)
//!     for hosts without Cockpit, and
//!   * the Cockpit plugin in `cockpit/oxidation/`, which shells out to
//!     `oxctl status --json` / `oxctl doctor --json` via `cockpit.spawn`.
//!
//! No dependencies, no mutation, no auth of its own: bind loopback by
//! default and put it behind Cockpit / a reverse proxy / SSH forwarding
//! if it must be reachable remotely. See docs/cockpit.md.
//!
//! Brand: flat two-tone only (brand/BRAND.md) — Rust #C75124 +
//! Verdigris #2E8B7A on Charcoal #0E1514, Bone #F4E9DC text. No gradients.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

// ---------------------------------------------------------------- status

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub hostname: String,
    pub os: String,
    pub os_id: String,
    pub os_version: String,
    pub kernel: String,
    pub arch: String,
    pub uptime_secs: u64,
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parse os-release(5) text: KEY=value, value optionally single/double
/// quoted. Comments and malformed lines are skipped, never fatal.
pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let value = value.trim();
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .unwrap_or(value);
            map.insert(key.trim().to_string(), value.to_string());
        }
    }
    map
}

/// First field of /proc/uptime ("12345.67 8901.23") as whole seconds.
pub fn parse_uptime(text: &str) -> u64 {
    text.split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v as u64)
        .unwrap_or(0)
}

pub fn fmt_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3_600, (secs % 3_600) / 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// Read-only probes, same sources oxctl uses. Missing files degrade to
/// "unknown" instead of failing: this runs on dev laptops too.
pub fn collect_status() -> Status {
    let osr = ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .map(|t| parse_os_release(&t))
        .unwrap_or_default();
    let get = |k: &str| osr.get(k).cloned().unwrap_or_else(|| "unknown".into());
    Status {
        hostname: read_trim("/proc/sys/kernel/hostname").unwrap_or_else(|| "unknown".into()),
        os: get("PRETTY_NAME"),
        os_id: get("ID"),
        os_version: get("VERSION_ID"),
        kernel: read_trim("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".into()),
        arch: std::env::consts::ARCH.to_string(),
        uptime_secs: parse_uptime(&read_trim("/proc/uptime").unwrap_or_default()),
    }
}

// ------------------------------------------------------------------ json

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Field names match `oxctl status --json` where they overlap, so the
/// Cockpit plugin and this API can share rendering code.
pub fn status_json(s: &Status) -> String {
    format!(
        "{{\"hostname\":\"{}\",\"os\":\"{}\",\"os_id\":\"{}\",\"os_version\":\"{}\",\
         \"kernel\":\"{}\",\"arch\":\"{}\",\"uptime_secs\":{},\"uptime\":\"{}\"}}",
        json_escape(&s.hostname),
        json_escape(&s.os),
        json_escape(&s.os_id),
        json_escape(&s.os_version),
        json_escape(&s.kernel),
        json_escape(&s.arch),
        s.uptime_secs,
        fmt_uptime(s.uptime_secs),
    )
}

// ------------------------------------------------------------------ html

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Server-rendered page (works with JS off); the inline script refreshes
/// the fields from /api/status. Values land via textContent only.
pub fn render_index(s: &Status) -> String {
    let row = |id: &str, label: &str, value: &str| {
        format!(
            "<div class=\"row\"><dt>{label}</dt><dd id=\"{id}\">{}</dd></div>",
            html_escape(value)
        )
    };
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Oxidation OS — {host}</title>
<style>
:root{{--charcoal:#0E1514;--bone:#F4E9DC;--rust:#C75124;--verdigris:#2E8B7A}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--charcoal);color:var(--bone);
 font:16px/1.55 Inter,system-ui,sans-serif}}
main{{max-width:44rem;margin:0 auto;padding:2.5rem 1.25rem}}
h1{{font-family:"Space Grotesk",Inter,system-ui,sans-serif;font-size:2rem;
 margin:.5rem 0 0;letter-spacing:-.01em}}
h1 .os{{color:var(--verdigris)}}
.sub{{opacity:.72;margin:.25rem 0 2rem}}
.mark{{width:3.5rem;height:3.5rem;display:block}}
.panel{{border:1px solid color-mix(in srgb,var(--bone) 22%,transparent);
 border-top:4px solid var(--rust);padding:1.25rem 1.5rem}}
dl{{margin:0}}
.row{{display:flex;justify-content:space-between;gap:1rem;
 padding:.55rem 0;border-bottom:1px solid color-mix(in srgb,var(--bone) 14%,transparent)}}
.row:last-child{{border-bottom:0}}
dt{{opacity:.72}} dd{{margin:0;font-family:"JetBrains Mono",ui-monospace,monospace;
 font-size:.9rem;text-align:right;overflow-wrap:anywhere}}
a{{color:var(--verdigris)}} a:focus-visible,button:focus-visible{{
 outline:2px solid var(--verdigris);outline-offset:2px}}
button{{background:var(--verdigris);color:var(--charcoal);border:0;
 padding:.55rem 1.1rem;font:inherit;font-weight:600;cursor:pointer}}
footer{{opacity:.72;font-size:.875rem;margin-top:1.5rem}}
@media (prefers-color-scheme:light){{
 body{{background:var(--bone);color:var(--charcoal)}}
 .panel{{border-color:color-mix(in srgb,var(--charcoal) 22%,transparent);
  border-top-color:var(--rust)}}
 .row{{border-bottom-color:color-mix(in srgb,var(--charcoal) 14%,transparent)}}
}}
</style>
</head>
<body>
<main>
<svg class="mark" viewBox="0 0 512 512" role="img" aria-label="Oxidation OS mark">
<rect width="512" height="512" fill="#0E1514"/>
<polygon fill="#C75124" points="309.7,137.0 256.0,168.0 202.3,137.0 202.3,75.0 256.0,44.0 309.7,75.0"/>
<polygon fill="#2E8B7A" points="415.8,180.9 362.1,211.9 308.4,180.9 308.4,118.9 362.1,87.9 415.8,118.9"/>
<polygon fill="#C75124" points="459.7,287.0 406.0,318.0 352.3,287.0 352.3,225.0 406.0,194.0 459.7,225.0"/>
<polygon fill="#C75124" points="415.8,393.1 362.1,424.1 308.4,393.1 308.4,331.1 362.1,300.1 415.8,331.1"/>
<polygon fill="#C75124" points="309.7,437.0 256.0,468.0 202.3,437.0 202.3,375.0 256.0,344.0 309.7,375.0"/>
<polygon fill="#C75124" points="203.6,393.1 149.9,424.1 96.2,393.1 96.2,331.1 149.9,300.1 203.6,331.1"/>
<polygon fill="#C75124" points="159.7,287.0 106.0,318.0 52.3,287.0 52.3,225.0 106.0,194.0 159.7,225.0"/>
<polygon fill="#C75124" points="203.6,180.9 149.9,211.9 96.2,180.9 96.2,118.9 149.9,87.9 203.6,118.9"/>
</svg>
<h1>Oxidation <span class="os">OS</span></h1>
<p class="sub">Host status. Read-only. Full health checks: <code>oxctl doctor</code>
or the Cockpit plugin.</p>
<section class="panel" aria-label="Host status">
<dl>
{rows}
</dl>
</section>
<p><button id="refresh" type="button">Refresh</button>
<span id="note" role="status"></span></p>
<footer>JSON: <a href="/api/status">/api/status</a> ·
Health: <a href="/healthz">/healthz</a></footer>
</main>
<script>
"use strict";
const fields=["hostname","os","os_id","os_version","kernel","arch","uptime"];
async function refresh(){{
  const note=document.getElementById("note");
  try{{
    const r=await fetch("/api/status",{{headers:{{"Accept":"application/json"}}}});
    if(!r.ok) throw new Error("HTTP "+r.status);
    const s=await r.json();
    for(const f of fields){{const el=document.getElementById(f);
      if(el&&s[f]!==undefined) el.textContent=String(s[f]);}}
    note.textContent=" Updated "+new Date().toLocaleTimeString()+".";
  }}catch(e){{note.textContent=" Refresh failed: "+e.message;}}
}}
document.getElementById("refresh").addEventListener("click",refresh);
</script>
</body>
</html>
"##,
        host = html_escape(&s.hostname),
        rows = [
            row("hostname", "Hostname", &s.hostname),
            row("os", "Operating system", &s.os),
            row("os_id", "OS ID", &s.os_id),
            row("os_version", "OS version", &s.os_version),
            row("kernel", "Kernel", &s.kernel),
            row("arch", "Architecture", &s.arch),
            row("uptime", "Uptime", &fmt_uptime(s.uptime_secs)),
        ]
        .concat(),
    )
}

// ---------------------------------------------------------------- server

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub code: u16,
    pub content_type: &'static str,
    pub body: String,
}

impl Response {
    fn new(code: u16, content_type: &'static str, body: String) -> Self {
        Self {
            code,
            content_type,
            body,
        }
    }
    fn reason(&self) -> &'static str {
        match self.code {
            200 => "OK",
            404 => "Not Found",
            405 => "Method Not Allowed",
            _ => "Error",
        }
    }
}

/// Pure routing so tests need no sockets. Query strings are ignored.
pub fn route(method: &str, target: &str, status: &Status) -> Response {
    if method != "GET" && method != "HEAD" {
        return Response::new(
            405,
            "application/json",
            "{\"error\":\"method not allowed\"}".into(),
        );
    }
    match target.split('?').next().unwrap_or("/") {
        "/" | "/index.html" => Response::new(200, "text/html; charset=utf-8", render_index(status)),
        "/api/status" => Response::new(200, "application/json", status_json(status)),
        "/healthz" => Response::new(200, "text/plain; charset=utf-8", "ok\n".into()),
        _ => Response::new(404, "application/json", "{\"error\":\"not found\"}".into()),
    }
}

fn handle(stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    // Request line only, capped: this server takes no bodies or headers
    // it needs to honour, and an unbounded read is a slow-loris invite.
    let mut line = String::new();
    if reader.by_ref().take(8192).read_line(&mut line).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
    let resp = route(method, target, &collect_status());
    let body: &[u8] = if method == "HEAD" {
        b""
    } else {
        resp.body.as_bytes()
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; \
         script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'\r\n\
         Connection: close\r\n\r\n",
        resp.code,
        resp.reason(),
        resp.content_type,
        resp.body.len(),
    );
    let mut stream = stream;
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// Serve forever on `addr` (e.g. "127.0.0.1:9091"). Thread per connection;
/// status probes are a few /proc reads, so no pool is warranted yet.
pub fn serve(addr: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    eprintln!(
        "oxidation-web listening on http://{addr}/ (read-only, no auth; loopback/proxy only)"
    );
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                std::thread::spawn(move || handle(s));
            }
            Err(e) => eprintln!("oxidation-web: accept failed: {e}"),
        }
    }
    Ok(())
}

// ----------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Status {
        Status {
            hostname: "ox-\"1\"<script>".into(),
            os: "Oxidation OS 1".into(),
            os_id: "oxidation".into(),
            os_version: "1".into(),
            kernel: "6.12.0".into(),
            arch: "x86_64".into(),
            uptime_secs: 90_061,
        }
    }

    #[test]
    fn parses_os_release_quoting_and_junk() {
        let m = parse_os_release(
            "# comment\nPRETTY_NAME=\"Oxidation OS 1\"\nID=oxidation\nVERSION_ID='1'\njunk line\nEMPTY=\n",
        );
        assert_eq!(m["PRETTY_NAME"], "Oxidation OS 1");
        assert_eq!(m["ID"], "oxidation");
        assert_eq!(m["VERSION_ID"], "1");
        assert_eq!(m["EMPTY"], "");
        assert_eq!(m.len(), 4);
    }

    #[test]
    fn parses_and_formats_uptime() {
        assert_eq!(parse_uptime("90061.42 123.0"), 90_061);
        assert_eq!(parse_uptime(""), 0);
        assert_eq!(parse_uptime("-5 x"), 0);
        assert_eq!(parse_uptime("NaN"), 0);
        assert_eq!(fmt_uptime(90_061), "1d 1h 1m");
        assert_eq!(fmt_uptime(3_660), "1h 1m");
        assert_eq!(fmt_uptime(59), "0m");
    }

    #[test]
    fn status_json_escapes_and_shapes() {
        let json = status_json(&sample());
        assert!(json.contains(r#""hostname":"ox-\"1\"<script>""#), "{json}");
        assert!(json.contains(r#""os_id":"oxidation""#));
        assert!(json.contains(r#""uptime_secs":90061"#));
        assert!(json.contains(r#""uptime":"1d 1h 1m""#));
        assert_eq!(json_escape("a\\b\nc\u{1}"), "a\\\\b\\nc\\u0001");
    }

    #[test]
    fn index_is_two_tone_and_escaped() {
        let html = render_index(&sample());
        for colour in ["#0E1514", "#F4E9DC", "#C75124", "#2E8B7A"] {
            assert!(html.contains(colour), "missing {colour}");
        }
        assert!(!html.contains("gradient"), "brand rule: no gradients");
        assert!(!html.contains("<script>alert"), "hostname must be escaped");
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("/api/status"));
        assert!(html.contains("1d 1h 1m"));
    }

    #[test]
    fn routes() {
        let s = sample();
        assert_eq!(route("GET", "/", &s).code, 200);
        assert!(route("GET", "/", &s).content_type.starts_with("text/html"));
        let api = route("GET", "/api/status?x=1", &s);
        assert_eq!((api.code, api.content_type), (200, "application/json"));
        assert_eq!(route("GET", "/healthz", &s).body, "ok\n");
        assert_eq!(route("HEAD", "/", &s).code, 200);
        assert_eq!(route("GET", "/etc/passwd", &s).code, 404);
        assert_eq!(route("POST", "/api/status", &s).code, 405);
        assert_eq!(route("DELETE", "/", &s).code, 405);
    }
}
