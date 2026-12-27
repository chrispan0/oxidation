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

/// Explicitly framed `rpm -q` queryformat for JSON info: \f starts a
/// record, \v starts a field, \a separates key from value (rpm
/// emits these escapes as control bytes). Record boundaries must
/// never be inferred from description text: `rpm --info` puts no blank
/// separator between records, a description can contain blank lines and
/// header-shaped lines, and Epoch can sit between Name and Version.
/// Field set and order mirror rpm's own --info format.
pub const INFO_QUERYFORMAT: &str = concat!(
    r"\f\vname\a%{NAME}",
    r"%|EPOCH?{\vepoch\a%{EPOCH}}|",
    r"\vversion\a%{VERSION}",
    r"\vrelease\a%{RELEASE}",
    r"%|DISTTAG?{\vdisttag\a%{DISTTAG}}|",
    r"\varch\a%{ARCH}",
    r"\vinstall_date\a%|INSTALLTIME?{%{INSTALLTIME:date}}:{(not installed)}|",
    r"\vgroup\a%{GROUP}",
    r"\vsize\a%{LONGSIZE}",
    r"%|LICENSE?{\vlicense\a%{LICENSE}}|",
    r"\vsignature\a%|OPENPGP?{[\n%{OPENPGP:pgpsig}]}:{(none)}|",
    r"\vsource_rpm\a%{SOURCERPM}",
    r"\vbuild_date\a%{BUILDTIME:date}",
    r"\vbuild_host\a%{BUILDHOST}",
    r"%|PREFIXES?{\vrelocations\a[ %{PREFIXES}]}|",
    r"%|PACKAGER?{\vpackager\a%{PACKAGER}}|",
    r"%|VENDOR?{\vvendor\a%{VENDOR}}|",
    r"%|VCS?{\vvcs\a%{VCS}}|",
    r"%|URL?{\vurl\a%{URL}}|",
    r"%|BUGURL?{\vbug_url\a%{BUGURL}}|",
    r"\vsummary\a%{SUMMARY}",
    r"\vdescription\a%{DESCRIPTION}",
);

/// Read the first record from [`INFO_QUERYFORMAT`] output. Description
/// text is preserved verbatim (minus trailing newlines); it is data,
/// never a delimiter.
pub fn parse_framed_info(text: &str) -> Vec<(String, String)> {
    let Some(record) = text.split('\u{c}').find(|record| !record.is_empty()) else {
        return Vec::new();
    };
    let fields: Vec<(String, String)> = record
        .split('\u{b}')
        .filter(|field| !field.is_empty())
        .filter_map(|field| {
            let (key, value) = field.split_once('\u{7}')?;
            let value = if key == "description" {
                value.trim_end_matches('\n')
            } else {
                value.trim()
            };
            Some((key.to_owned(), value.to_owned()))
        })
        .collect();
    // A record without a name is not a package record at all.
    if fields.first().is_some_and(|(key, _)| key == "name") {
        fields
    } else {
        Vec::new()
    }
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
    // Exec the resolved path: as root `which` only returns trusted
    // system directories, never an inherited-PATH hit.
    let Some(dnf) = crate::which("dnf") else {
        return ("oxpkg: dnf not found on this host".into(), 1);
    };
    let mut command = Command::new(&dnf);
    crate::pin_root_child_path(&mut command);
    match command.args(args).stderr(Stdio::inherit()).output() {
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
    // Framed as rpm emits it: second record starts immediately after the
    // first description (no blank separator), Epoch between Name and
    // Version, and the description itself contains blank lines plus
    // header-shaped lines that must stay description text.
    const INFO: &str = concat!(
        "\u{c}\u{b}name\u{7}rpm",
        "\u{b}epoch\u{7}2",
        "\u{b}version\u{7}6.1",
        "\u{b}release\u{7}1.fc45",
        "\u{b}arch\u{7}x86_64",
        "\u{b}install_date\u{7}Sun Dec 6 20:33:16 2026",
        "\u{b}license\u{7}GPL-2.0-or-later",
        "\u{b}signature\u{7}\nRSA/SHA256, Key ID 1234",
        "\u{b}url\u{7}(none)",
        "\u{b}summary\u{7}A \"quoted\" C:\\path\twith café\u{4}",
        "\u{b}description\u{7}First line.\n\nName         : not a record\nVersion      : also not\n",
        "\u{c}\u{b}name\u{7}rpm\u{b}version\u{7}6.2",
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
    fn info_parses_first_framed_record_and_escapes_fields() {
        assert_eq!(
            info_json(&parse_framed_info(INFO)),
            concat!(
                r#"{"name":"rpm","epoch":"2","version":"6.1","release":"1.fc45","arch":"x86_64","#,
                r#""install_date":"Sun Dec 6 20:33:16 2026","license":"GPL-2.0-or-later","#,
                r#""signature":"RSA/SHA256, Key ID 1234","url":null,"#,
                r#""summary":"A \"quoted\" C:\\path\twith café\u0004","#,
                r#""description":"First line.\n\nName         : not a record\nVersion      : also not"}"#
            )
        );
        assert!(parse_framed_info("package missing is not installed\n").is_empty());
        assert!(parse_framed_info("").is_empty());
        // The query itself carries the explicit framing escapes for rpm.
        assert!(INFO_QUERYFORMAT.starts_with(r"\f\vname\a"));
        assert!(INFO_QUERYFORMAT.contains(r"\vdescription\a%{DESCRIPTION}"));
    }
}
