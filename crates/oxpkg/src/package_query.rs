use std::process::{Command, Stdio};

use crate::history::json_escape;

pub const LIST_QUERYFORMAT: &str = r"%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\n";

fn parse_list(text: &str) -> impl Iterator<Item = [&str; 4]> {
    text.lines().filter_map(|line| {
        let mut fields = line.split('\t');
        let row = [
            fields.next()?,
            fields.next()?,
            fields.next()?,
            fields.next()?,
        ];
        (!row[0].is_empty() && fields.next().is_none()).then_some(row)
    })
}

fn json_value(value: &str) -> String {
    match value {
        "" | "(none)" => "null".into(),
        _ => json_escape(value),
    }
}

pub fn list_output(text: &str, pattern: &str, json: bool) -> (String, u8) {
    let folded = pattern.to_ascii_lowercase();
    let mut rows: Vec<_> = parse_list(text)
        .filter_map(|row @ [name, version, release, arch]| {
            let label = format!("{name} {version}-{release}.{arch}");
            label
                .to_ascii_lowercase()
                .contains(&folded)
                .then_some((label, row))
        })
        .collect();
    rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    if json {
        let objects: Vec<_> = rows
            .into_iter()
            .map(|(_, row)| {
                object_json(["name", "version", "release", "arch"].into_iter().zip(row))
            })
            .collect();
        (format!("[{}]", objects.join(",")), 0)
    } else if rows.is_empty() {
        (format!("no installed packages match {pattern:?}"), 1)
    } else {
        let count = rows.len();
        let lines: Vec<_> = rows.into_iter().map(|(label, _)| label).collect();
        (
            format!(
                "{}\n({count} packages installed; no packages layered by oxpkg - packages live in the image)",
                lines.join("\n")
            ),
            0,
        )
    }
}

fn info_field(line: &str) -> Option<(&str, &str)> {
    let (label, value) = line.split_once(':')?;
    Some((label.trim_end(), value.trim_start()))
}

/// Read the first record from C-locale rpm -qi output. Description is the
/// last field and can contain unindented text and colons.
pub fn parse_info(text: &str) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if let Some((key, value)) = fields.last_mut() {
            if key == "description" {
                // After a blank line, look for the next record's header.
                if line.is_empty() {
                    let mut next = lines.clone();
                    if matches!(next.next().and_then(info_field), Some(("Name", _)))
                        && matches!(next.next().and_then(info_field), Some(("Version", _)))
                    {
                        break;
                    }
                }
                if !value.is_empty() {
                    value.push('\n');
                }
                value.push_str(line);
                continue;
            }
            if line.starts_with(char::is_whitespace) {
                if !value.is_empty() {
                    value.push('\n');
                }
                value.push_str(line.trim_start());
                continue;
            }
        }
        if let Some((label, value)) = info_field(line) {
            if label == "Name" && !fields.is_empty() {
                break;
            }
            if fields.is_empty() && label != "Name" {
                continue;
            }
            let key = match label {
                "Architecture" => "arch".into(),
                _ => label.to_ascii_lowercase().replace(' ', "_"),
            };
            fields.push((key, value.trim_end().into()));
        }
    }
    fields
}

fn object_json<'a>(fields: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let pairs: Vec<_> = fields
        .into_iter()
        .map(|(key, value)| format!("{}:{}", json_escape(key), json_value(value)))
        .collect();
    format!("{{{}}}", pairs.join(","))
}

pub fn info_json(fields: &[(String, String)]) -> String {
    object_json(
        fields
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str())),
    )
}

pub fn dnf_info_json(args: &[&str]) -> (String, u8) {
    if crate::which("dnf").is_none() {
        return ("oxpkg: dnf not found on this host".into(), 1);
    }
    match Command::new("dnf")
        .args(args)
        .stderr(Stdio::inherit())
        .output()
    {
        Ok(out) if out.status.success() => (
            format!(
                "{{\"source\":\"dnf\",\"output\":{}}}",
                json_escape(&String::from_utf8_lossy(&out.stdout))
            ),
            0,
        ),
        Ok(out) => (
            String::from_utf8_lossy(&out.stdout).trim_end().into(),
            out.status.code().unwrap_or(1) as u8,
        ),
        Err(e) => (format!("oxpkg: cannot run dnf: {e}"), 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "zlib\t1.3\t2.fc45\tx86_64\n\
                        rpm\t6.1\t1.fc45\tx86_64\n\
                        key\t1\t2\t(none)\n";
    const INFO: &str = concat!(
        "Name         : rpm\n",
        "Version      : 6.1\n",
        "Release      : 1.fc45\n",
        "Architecture : x86_64\n",
        "Install Date : Sun Dec 6 20:33:16 2026\n",
        "License      : GPL-2.0-or-later\n",
        "Signature    :\n",
        "               RSA/SHA256, Key ID 1234\n",
        "URL          : (none)\n",
        "Summary      : A \"quoted\" C:\\path\twith café\u{1}\n",
        "Description  :\n",
        "First line.\n",
        "\n",
        "Name: documentation heading\n",
        "Usage: a second paragraph.\n",
        "\n",
        "Name         : rpm\n",
        "Version      : 6.2\n",
    );

    #[test]
    fn list_json_matches_and_sorts_text_labels() {
        assert_eq!(
            list_output(LIST, "FC45.X86", true),
            (
                concat!(
                    r#"[{"name":"rpm","version":"6.1","release":"1.fc45","arch":"x86_64"},"#,
                    r#"{"name":"zlib","version":"1.3","release":"2.fc45","arch":"x86_64"}]"#
                )
                .into(),
                0
            )
        );
        assert_eq!(
            list_output(LIST, "key", true),
            (
                r#"[{"name":"key","version":"1","release":"2","arch":null}]"#.into(),
                0
            )
        );
        assert_eq!(list_output(LIST, "missing", true), ("[]".into(), 0));
    }

    #[test]
    fn list_preserves_text_output() {
        assert_eq!(
            list_output(LIST, "FC45.X86", false),
            (
                concat!(
                "rpm 6.1-1.fc45.x86_64\nzlib 1.3-2.fc45.x86_64\n",
                "(2 packages installed; no packages layered by oxpkg - packages live in the image)"
            )
                .into(),
                0
            )
        );
        assert_eq!(
            list_output(LIST, "missing", false),
            ("no installed packages match \"missing\"".into(), 1)
        );
    }

    #[test]
    fn info_parses_first_record_and_escapes_fields() {
        assert_eq!(
            info_json(&parse_info(INFO)),
            concat!(
                r#"{"name":"rpm","version":"6.1","release":"1.fc45","arch":"x86_64","#,
                r#""install_date":"Sun Dec 6 20:33:16 2026","license":"GPL-2.0-or-later","#,
                r#""signature":"RSA/SHA256, Key ID 1234","url":null,"#,
                r#""summary":"A \"quoted\" C:\\path\twith café\u0001","#,
                r#""description":"First line.\n\nName: documentation heading\nUsage: a second paragraph."}"#
            )
        );
        assert!(parse_info("package missing is not installed\n").is_empty());
    }
}
