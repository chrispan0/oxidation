//! `Environment=` / `EnvironmentFile=` subset. Values are never printed:
//! `Debug` shows keys only and every error names a position (assignment
//! number or file line), never the offending text, since environment
//! values routinely carry secrets.

use rustix::fs::{Mode, OFlags};
use std::{
    fmt,
    fs::File,
    io::{self, Read},
    mem,
    path::Path,
};

/// Largest `EnvironmentFile=` accepted; larger files are refused.
pub const MAX_ENVIRONMENT_FILE: u64 = 1 << 20;

/// Variables the supervisor owns: a unit-supplied value would break or forge
/// the notify, socket-activation, or watchdog protocol.
const RESERVED: [&str; 6] = [
    "NOTIFY_SOCKET",
    "LISTEN_PID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
    "WATCHDOG_USEC",
    "WATCHDOG_PID",
];

/// Ordered assignments; a later assignment to the same key replaces it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Environment(pub Vec<(String, String)>);

impl fmt::Debug for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(key, _)| format!("{key}=<redacted>")))
            .finish()
    }
}

impl Environment {
    pub fn set(&mut self, key: String, value: String) {
        self.0.retain(|(existing, _)| *existing != key);
        self.0.push((key, value));
    }

    /// Parse one `Environment=` value: whitespace-separated `KEY=VALUE`
    /// words, each optionally quoted (`"..."` or `'...'`). The empty value
    /// resets earlier assignments.
    pub fn extend_from_directive(&mut self, value: &str) -> Result<(), String> {
        if value.is_empty() {
            self.0.clear();
            return Ok(());
        }
        for (index, word) in split_words(value)?.into_iter().enumerate() {
            let position = || format!("Environment= assignment {}", index + 1);
            let (key, value) = word
                .split_once('=')
                .ok_or_else(|| format!("{}: expected KEY=VALUE", position()))?;
            validate(key, value).map_err(|error| format!("{}: {error}", position()))?;
            self.set(key.to_owned(), value.to_owned());
        }
        Ok(())
    }
}

fn validate(key: &str, value: &str) -> Result<(), String> {
    if key.is_empty()
        || key.starts_with(|ch: char| ch.is_ascii_digit())
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err("invalid variable name".into());
    }
    if let Some(reserved) = RESERVED.iter().find(|reserved| **reserved == key) {
        return Err(format!("{reserved} is reserved for the supervisor"));
    }
    if value.chars().any(|ch| ch.is_control() && ch != '\t') {
        return Err("value contains control characters".into());
    }
    Ok(())
}

/// Split on unquoted whitespace, removing quotes. Escapes and `%`
/// specifiers are refused rather than taken literally, since systemd
/// would interpret them.
fn split_words(value: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    for ch in value.chars() {
        match (ch, quote) {
            ('\\', _) => return Err("Environment= backslash escapes are unsupported".into()),
            ('%', _) => return Err("Environment= % specifiers are unsupported".into()),
            (ch, Some(open)) if ch == open => quote = None,
            (ch, Some(_)) => word.push(ch),
            ('"' | '\'', None) => {
                quote = Some(ch);
                started = true;
            }
            (ch, None) if ch.is_whitespace() => {
                if mem::take(&mut started) {
                    words.push(mem::take(&mut word));
                }
            }
            (ch, None) => {
                word.push(ch);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err("Environment= has an unclosed quote".into());
    }
    if started {
        words.push(word);
    }
    Ok(words)
}

/// Read an `EnvironmentFile=` at spawn time. Opened non-blocking so a FIFO
/// cannot stall the supervisor, and refused unless it is a regular file.
pub fn read_environment_file(path: &Path) -> io::Result<Vec<(String, String)>> {
    let invalid = |message: String| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("EnvironmentFile {}: {message}", path.display()),
        )
    };
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    if !file.metadata()?.is_file() {
        return Err(invalid("not a regular file".into()));
    }
    let mut bytes = Vec::new();
    file.take(MAX_ENVIRONMENT_FILE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ENVIRONMENT_FILE {
        return Err(invalid(format!("larger than {MAX_ENVIRONMENT_FILE} bytes")));
    }
    let text = String::from_utf8(bytes).map_err(|_| invalid("not UTF-8".into()))?;
    parse_environment_file(&text).map_err(invalid)
}

/// `KEY=VALUE` lines; blank lines and `#`/`;` comments are skipped. A value
/// may be wholly enclosed in matching quotes. Escapes, continuations, and
/// partial quoting are refused.
fn parse_environment_file(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut assignments = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let error = |message: &str| format!("line {}: {message}", index + 1);
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| error("expected KEY=VALUE"))?;
        let (key, value) = (key.trim_end(), value.trim_start());
        if value.contains('\\') {
            return Err(error("backslash escapes are unsupported"));
        }
        let value = match value.chars().next() {
            Some(quote @ ('"' | '\'')) => value[1..]
                .strip_suffix(quote)
                .filter(|inner| !inner.contains(quote))
                .ok_or_else(|| error("unbalanced quotes"))?,
            _ if value.contains(['"', '\'']) => {
                return Err(error("quotes must enclose the whole value"))
            }
            _ => value,
        };
        validate(key, value).map_err(|message| error(&message))?;
        assignments.push((key.to_owned(), value.to_owned()));
    }
    Ok(assignments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    const SECRET: &str = "hunter2-secret";

    #[test]
    fn directive_quoting_override_and_reset() {
        let mut environment = Environment::default();
        environment
            .extend_from_directive(r#"A=1 "B=two words" C='x y' D="" E=a"b c"d A=3 F=$HOME"#)
            .unwrap();
        assert_eq!(
            environment.0,
            [
                ("B", "two words"),
                ("C", "x y"),
                ("D", ""),
                ("E", "ab cd"),
                ("A", "3"),
                ("F", "$HOME"),
            ]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
        );
        environment.extend_from_directive("").unwrap();
        assert!(environment.0.is_empty());
    }

    #[test]
    fn directive_errors_never_echo_values() {
        for (value, expected) in [
            (SECRET.to_owned(), "assignment 1: expected KEY=VALUE"),
            (
                format!("A=1 1B={SECRET}"),
                "assignment 2: invalid variable name",
            ),
            (format!("A-B={SECRET}"), "invalid variable name"),
            (format!("=x{SECRET}"), "invalid variable name"),
            (
                format!("NOTIFY_SOCKET={SECRET}"),
                "NOTIFY_SOCKET is reserved",
            ),
            (format!("LISTEN_FDS={SECRET}"), "LISTEN_FDS is reserved"),
            (format!("A=\"{SECRET}"), "unclosed quote"),
            (format!("A={SECRET}\\n"), "backslash escapes"),
            (format!("A=%n{SECRET}"), "% specifiers"),
            (format!("A=\"{SECRET}\u{7}\""), "control characters"),
        ] {
            let error = Environment::default()
                .extend_from_directive(&value)
                .unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains(SECRET), "{error}");
        }
    }

    #[test]
    fn debug_redacts_values() {
        let mut environment = Environment::default();
        environment.set("TOKEN".into(), SECRET.into());
        let debug = format!("{environment:?}");
        assert_eq!(debug, r#"["TOKEN=<redacted>"]"#);
    }

    #[test]
    fn file_format_and_errors() {
        let parsed = parse_environment_file(
            "# comment\n; other\n\nA=1\n B = spaced value \nC=\"quoted # not comment\"\nD='single'\nE=\nA=2\n",
        )
        .unwrap();
        assert_eq!(
            parsed,
            [
                ("A", "1"),
                ("B", "spaced value"),
                ("C", "quoted # not comment"),
                ("D", "single"),
                ("E", ""),
                ("A", "2"),
            ]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
        );
        for (text, expected) in [
            (format!("A=1\n{SECRET}\n"), "line 2: expected KEY=VALUE"),
            (
                format!("export A={SECRET}"),
                "line 1: invalid variable name",
            ),
            (format!("A=\"{SECRET}"), "line 1: unbalanced quotes"),
            (format!("A=\"{SECRET}\"x\""), "line 1: unbalanced quotes"),
            (format!("A=x\"{SECRET}\""), "line 1: quotes must enclose"),
            (format!("A={SECRET}\\"), "line 1: backslash escapes"),
            (format!("WATCHDOG_PID={SECRET}"), "WATCHDOG_PID is reserved"),
        ] {
            let error = parse_environment_file(&text).unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains(SECRET), "{error}");
        }
    }

    #[test]
    fn reads_regular_files_only_within_the_size_cap() {
        let temp = TempDir::new();
        let path = temp.0.join("env");
        std::fs::write(&path, "A=1\n").unwrap();
        assert_eq!(
            read_environment_file(&path).unwrap(),
            [("A".to_owned(), "1".to_owned())]
        );
        let missing = read_environment_file(&temp.0.join("missing")).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        let directory = read_environment_file(&temp.0).unwrap_err();
        assert!(directory.to_string().contains("not a regular file"));
        std::fs::write(&path, vec![b'#'; MAX_ENVIRONMENT_FILE as usize + 1]).unwrap();
        assert!(read_environment_file(&path)
            .unwrap_err()
            .to_string()
            .contains("larger than"));
        std::fs::write(&path, format!("A=1\n{SECRET}\n")).unwrap();
        let error = read_environment_file(&path).unwrap_err().to_string();
        assert!(
            error.contains("line 2") && !error.contains(SECRET),
            "{error}"
        );
    }
}
