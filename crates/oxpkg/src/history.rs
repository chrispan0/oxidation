//! `oxpkg history <pkg> [--json]`: read-only install history from the rpmdb.
//!
//! One row per installed instance of the package (multi-version packages
//! such as the kernel have several), newest install first. Argv only, no
//! shell; the parser is pure so it is testable without rpm.

use std::process::Command;

/// Fixed rpm queryformat: tab-separated, one line per installed instance.
pub const QUERYFORMAT: &str = "%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{INSTALLTIME}\t%{SIZE}\n";

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub name: String,
    pub version: Option<String>,
    pub release: Option<String>,
    pub arch: Option<String>,
    /// Unix seconds.
    pub installtime: Option<u64>,
    pub size: Option<u64>,
}

/// rpm prints "(none)" for tags it cannot supply; empty means the same.
fn field(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty() && s != "(none)").then(|| s.to_string())
}

/// Parse queryformat output. Short lines degrade missing fields to None;
/// lines without a name are skipped. Newest install first.
pub fn parse(text: &str) -> Vec<Entry> {
    let mut v: Vec<Entry> = text
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let name = field(f.first()?)?;
            let get = |i: usize| f.get(i).and_then(|s| field(s));
            Some(Entry {
                name,
                version: get(1),
                release: get(2),
                arch: get(3),
                installtime: get(4).and_then(|s| s.parse().ok()),
                size: get(5).and_then(|s| s.parse().ok()),
            })
        })
        .collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.installtime));
    v
}

/// rpm -q reports a missing package as "package X is not installed".
pub fn is_not_installed(text: &str) -> bool {
    text.contains("is not installed")
}

/// Unix seconds to "YYYY-MM-DD HH:MM:SS UTC" (civil-from-days, no deps).
pub fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn jstr(v: &Option<String>) -> String {
    v.as_deref().map_or("null".into(), json_escape)
}

fn jnum(v: Option<u64>) -> String {
    v.map_or("null".into(), |n| n.to_string())
}

pub fn to_json(pkg: &str, entries: &[Entry]) -> String {
    let rows: Vec<String> = entries
        .iter()
        .map(|e| {
            format!(
                "{{\"name\":{},\"version\":{},\"release\":{},\"arch\":{},\"installtime\":{},\"size\":{}}}",
                json_escape(&e.name),
                jstr(&e.version),
                jstr(&e.release),
                jstr(&e.arch),
                jnum(e.installtime),
                jnum(e.size)
            )
        })
        .collect();
    format!(
        "{{\"package\":{},\"installed\":[{}]}}",
        json_escape(pkg),
        rows.join(",")
    )
}

pub fn to_text(entries: &[Entry]) -> String {
    let u = |v: &Option<String>| v.clone().unwrap_or_else(|| "unknown".into());
    entries
        .iter()
        .map(|e| {
            format!(
                "{}  {}-{}-{}.{}  {} bytes",
                e.installtime.map_or("unknown".into(), format_utc),
                e.name,
                u(&e.version),
                u(&e.release),
                u(&e.arch),
                e.size.map_or("unknown".into(), |n| n.to_string())
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `rest` = positional args after the verb (flags already stripped).
pub fn run(rest: &[String], json: bool) -> (String, u8) {
    let [pkg] = rest else {
        return ("usage: oxpkg history <package> [--json]".into(), 2);
    };
    if !crate::valid_package_name(pkg) {
        return (format!("oxpkg history: invalid package name {pkg:?}"), 2);
    }
    // Exec the resolved path: as root `which` only returns trusted
    // system directories, never an inherited-PATH hit.
    let Some(rpm) = crate::which("rpm") else {
        return ("oxpkg history: rpm not found on this host".into(), 2);
    };
    let mut command = Command::new(&rpm);
    crate::pin_root_child_path(&mut command);
    let out = match command
        .args(["-q", "--queryformat", QUERYFORMAT, pkg])
        .output()
    {
        Ok(o) => o,
        Err(e) => return (format!("oxpkg history: cannot run rpm: {e}"), 2),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    if is_not_installed(&stdout) {
        return (format!("{pkg} is not installed"), 1);
    }
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return (format!("oxpkg history: rpm failed: {}", err.trim()), 1);
    }
    let entries = parse(&stdout);
    if entries.is_empty() {
        return (
            format!("oxpkg history: no parseable rpm output for {pkg}"),
            1,
        );
    }
    let text = if json {
        to_json(pkg, &entries)
    } else {
        to_text(&entries)
    };
    (text, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "kernel-core\t6.8.1\t100.fc40\tx86_64\t1700000000\t84000000\n\
                           kernel-core\t6.9.2\t200.fc40\tx86_64\t1710000000\t85000000\n\
                           kernel-core\t(none)\t\tx86_64\t\t(none)\n";

    #[test]
    fn name_validation() {
        for bad in [
            "", "-x", "--json", "a b", "a;b", "a$(b)", "a|b", "a`b`", "a\nb",
        ] {
            assert!(!crate::valid_package_name(bad), "{bad:?}");
            let (_, code) = run(&[bad.to_string()], false);
            assert_eq!(code, 2, "{bad:?}");
        }
        assert_eq!(run(&[], false).1, 2);
        assert!(crate::valid_package_name("python3.12"));
    }

    #[test]
    fn parses_fixture_newest_first_and_degrades() {
        let v = parse(FIXTURE);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].version.as_deref(), Some("6.9.2"));
        assert_eq!(v[0].installtime, Some(1_710_000_000));
        assert_eq!(v[1].size, Some(84_000_000));
        // Missing/(none) fields become None, not a crash; unknown sorts last.
        assert_eq!(v[2].version, None);
        assert_eq!(v[2].release, None);
        assert_eq!(v[2].installtime, None);
        assert_eq!(v[2].size, None);
        assert!(parse("\n\t\t\n").is_empty());
    }

    #[test]
    fn not_installed_detection() {
        assert!(is_not_installed("package nosuch is not installed\n"));
        assert!(!is_not_installed(FIXTURE));
    }

    #[test]
    fn json_escaping_and_nulls() {
        assert_eq!(
            json_escape("a\"b\\c\n\t\u{1}"),
            "\"a\\\"b\\\\c\\n\\t\\u0001\""
        );
        let e = Entry {
            name: "we\"ird".into(),
            version: None,
            release: Some("1".into()),
            arch: None,
            installtime: Some(5),
            size: None,
        };
        assert_eq!(
            to_json("we\"ird", &[e]),
            "{\"package\":\"we\\\"ird\",\"installed\":[{\"name\":\"we\\\"ird\",\"version\":null,\"release\":\"1\",\"arch\":null,\"installtime\":5,\"size\":null}]}"
        );
    }

    #[test]
    fn utc_format() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(1_710_000_000), "2024-03-09 16:00:00 UTC");
    }
}
