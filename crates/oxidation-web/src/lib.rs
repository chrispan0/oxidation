//! Dependency-free Oxidation OS dashboard: read-only by default,
//! with opt-in authenticated mutations (see `mutations`).

pub mod auth;
mod deployments;
mod http;
pub mod mutations;
mod net;
mod probes;
mod runner;
mod storage;
pub mod throttle;
mod ui;

pub use auth::Token;
pub use deployments::{parse_deployments, Deployments};
pub use http::{route, serve, serve_with, Response, ServeConfig};
pub use net::{Interface, InterfaceCounters};
pub use probes::*;
pub use storage::{Mount, MountUsage};
pub use ui::render_index;

use std::collections::BTreeMap;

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

pub(crate) fn read_trim(path: &str) -> Option<String> {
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
}
