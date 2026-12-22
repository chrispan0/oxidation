use std::fmt::Write;

use crate::Entry;

pub fn parse_json(input: &str) -> (Vec<Entry>, usize) {
    let mut entries = Vec::new();
    let mut skipped = 0;
    for line in input.lines().filter(|line| !line.trim().is_empty()) {
        match parse_json_line(line) {
            Some(entry) => entries.push(entry),
            None => skipped += 1,
        }
    }
    (entries, skipped)
}

pub fn parse_json_line(line: &str) -> Option<Entry> {
    let mut parser = Parser(line);
    let mut entry = Entry::default();
    parser.expect(b'{')?;
    if !parser.take(b'}') {
        loop {
            let key = parser.string()?;
            parser.expect(b':')?;
            parser.whitespace();
            let start = parser.0;
            parser.skip_value()?;
            let raw = &start[..start.len() - parser.0.len()];
            match (key.as_str(), raw.as_bytes().first()) {
                (_, Some(b'"')) => entry.set_field(&key, Parser(raw).string()?),
                ("MESSAGE", Some(b'[')) => {
                    if let Some(value) = last_value(raw) {
                        entry.message = value.unwrap_or_default();
                    }
                }
                (_, Some(b'[')) => {
                    if let Some(Some(value)) = last_value(raw) {
                        entry.set_field(&key, value);
                    }
                }
                _ => {}
            }
            if parser.take(b'}') {
                break;
            }
            parser.expect(b',')?;
        }
    }
    parser.whitespace();
    parser.0.is_empty().then_some(entry)
}

/// Decode an array field value, taking the last element.
///
/// journalctl emits a duplicated field as an array of its values, and a
/// non-printable value as an array of bytes, so an element (or the whole
/// value) may be a string or a byte array: `["first",[65,10]]`, `[97,10]`,
/// and `["a","b"]` all decode. The outer `None` is a malformed array; the
/// inner `None` is an empty array, which carries no value.
fn last_value(array: &str) -> Option<Option<String>> {
    let mut parser = Parser(array);
    parser.expect(b'[')?;
    parser.whitespace();
    // A leading digit means the whole array is one byte-array value,
    // not a list of repeated values.
    if parser.0.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        let bytes = parser.byte_array_tail()?;
        parser.whitespace();
        return parser
            .0
            .is_empty()
            .then(|| Some(String::from_utf8_lossy(&bytes).into_owned()));
    }
    let mut last = None;
    if !parser.take(b']') {
        loop {
            last = Some(parser.value_string()?);
            if parser.take(b']') {
                break;
            }
            parser.expect(b',')?;
        }
    }
    parser.whitespace();
    parser.0.is_empty().then_some(last)
}

pub fn entry_to_json(entry: &Entry) -> String {
    let mut json = String::from("{\"PRIORITY\":");
    write_string(&mut json, &entry.priority.to_string());
    let timestamp = entry.timestamp_us.map(|value| value.to_string());
    for (key, value) in [
        ("__REALTIME_TIMESTAMP", timestamp.as_deref()),
        ("_SYSTEMD_UNIT", entry.unit.as_deref()),
        ("SYSLOG_IDENTIFIER", entry.identifier.as_deref()),
        ("_HOSTNAME", entry.hostname.as_deref()),
        ("_PID", entry.pid.as_deref()),
        ("MESSAGE", Some(entry.message.as_str())),
    ] {
        if let Some(value) = value {
            let _ = write!(json, ",\"{key}\":");
            write_string(&mut json, value);
        }
    }
    json.push('}');
    json
}

pub(crate) fn write_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            '\0'..='\u{001f}' => {
                let _ = write!(output, "\\u{:04x}", u32::from(character));
            }
            _ => output.push(character),
        }
    }
    output.push('"');
}

struct Parser<'a>(&'a str);

impl Parser<'_> {
    fn whitespace(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn take(&mut self, byte: u8) -> bool {
        self.whitespace();
        self.take_raw(byte)
    }

    fn take_raw(&mut self, byte: u8) -> bool {
        if self.0.as_bytes().first() == Some(&byte) {
            self.0 = &self.0[1..];
            true
        } else {
            false
        }
    }

    fn expect(&mut self, byte: u8) -> Option<()> {
        self.take(byte).then_some(())
    }

    fn character(&mut self) -> Option<char> {
        let character = self.0.chars().next()?;
        self.0 = &self.0[character.len_utf8()..];
        Some(character)
    }

    fn string(&mut self) -> Option<String> {
        let mut value = String::new();
        self.read_string(|character| value.push(character))?;
        Some(value)
    }

    /// One field value: a string, or a byte array for non-printable data.
    fn value_string(&mut self) -> Option<String> {
        self.whitespace();
        match self.0.as_bytes().first() {
            Some(b'"') => self.string(),
            Some(b'[') => {
                self.0 = &self.0[1..];
                let bytes = self.byte_array_tail()?;
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            _ => None,
        }
    }

    /// Bytes after an opening `[`, through the closing `]`. Elements must
    /// be plain decimal bytes; anything else (signs, fractions, values
    /// over 255) is malformed here even if it is valid JSON.
    fn byte_array_tail(&mut self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        if self.take(b']') {
            return Some(bytes);
        }
        loop {
            self.whitespace();
            let digits = self.0.trim_start_matches(|c: char| c.is_ascii_digit());
            let (digits, rest) = self.0.split_at(self.0.len() - digits.len());
            bytes.push(digits.parse().ok()?);
            self.0 = rest;
            if self.take(b']') {
                return Some(bytes);
            }
            self.expect(b',')?;
        }
    }

    fn read_string(&mut self, mut push: impl FnMut(char)) -> Option<()> {
        self.expect(b'"')?;
        loop {
            match self.character()? {
                '"' => return Some(()),
                '\\' => push(match self.character()? {
                    '"' => '"',
                    '\\' => '\\',
                    '/' => '/',
                    'b' => '\u{0008}',
                    'f' => '\u{000c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'u' => self.unicode_escape()?,
                    _ => return None,
                }),
                '\0'..='\u{001f}' => return None,
                character => push(character),
            }
        }
    }

    fn unicode_escape(&mut self) -> Option<char> {
        let first = self.hex_quad()?;
        let codepoint = if (0xd800..=0xdbff).contains(&first) {
            self.0 = self.0.strip_prefix("\\u")?;
            let second = self.hex_quad()?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return None;
            }
            0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
        } else {
            first
        };
        char::from_u32(codepoint)
    }

    fn hex_quad(&mut self) -> Option<u32> {
        (0..4).try_fold(0, |value, _| {
            Some(value * 16 + self.character()?.to_digit(16)?)
        })
    }

    // Track container endings on the heap so deeply nested fields use no recursion.
    fn skip_value(&mut self) -> Option<()> {
        let mut endings = Vec::new();
        loop {
            self.whitespace();
            match *self.0.as_bytes().first()? {
                b'{' => {
                    self.0 = &self.0[1..];
                    if !self.take(b'}') {
                        endings.push(b'}');
                        self.read_key()?;
                        continue;
                    }
                }
                b'[' => {
                    self.0 = &self.0[1..];
                    if !self.take(b']') {
                        endings.push(b']');
                        continue;
                    }
                }
                b'"' => self.read_string(|_| {})?,
                b't' => self.0 = self.0.strip_prefix("true")?,
                b'f' => self.0 = self.0.strip_prefix("false")?,
                b'n' => self.0 = self.0.strip_prefix("null")?,
                b'-' | b'0'..=b'9' => self.number()?,
                _ => return None,
            }
            loop {
                let Some(&end) = endings.last() else {
                    return Some(());
                };
                if self.take(end) {
                    endings.pop();
                } else {
                    self.expect(b',')?;
                    if end == b'}' {
                        self.read_key()?;
                    }
                    break;
                }
            }
        }
    }

    fn read_key(&mut self) -> Option<()> {
        self.read_string(|_| {})?;
        self.expect(b':')
    }

    fn number(&mut self) -> Option<()> {
        self.take_raw(b'-');
        if !self.take_raw(b'0') {
            self.digits()?;
        }
        if self.take_raw(b'.') {
            self.digits()?;
        }
        if self.take_raw(b'e') || self.take_raw(b'E') {
            if !self.take_raw(b'+') {
                self.take_raw(b'-');
            }
            self.digits()?;
        }
        Some(())
    }

    fn digits(&mut self) -> Option<()> {
        let rest = self.0.trim_start_matches(|c: char| c.is_ascii_digit());
        if rest.len() == self.0.len() {
            return None;
        }
        self.0 = rest;
        Some(())
    }
}
