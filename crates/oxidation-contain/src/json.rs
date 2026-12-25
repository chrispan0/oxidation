//! Minimal bounded JSON parser for OCI registry responses
//! (manifests, indexes, token replies). Deliberately small:
//! oxidation-contain's core is zero-dependency, and pulling in a
//! general JSON stack for three known shapes is not worth the
//! dependency surface in alpha. Bounds: nesting depth, total
//! input size is the caller's cap, numbers keep their raw text
//! (sizes must round-trip as u64 exactly, never via f64).

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    /// Raw number text, validated against the JSON grammar.
    Num(String),
    Str(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(entries) => entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            // Sizes/counts only: reject signs, fractions, exponents.
            Value::Num(raw) if raw.bytes().all(|b| b.is_ascii_digit()) => raw.parse().ok(),
            _ => None,
        }
    }
}

const MAX_DEPTH: usize = 64;

pub(crate) fn parse(input: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(input).map_err(|_| "JSON is not valid UTF-8".to_string())?;
    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let value = p.value(0)?;
    p.ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing data after JSON value at byte {}", p.pos));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Result<u8, String> {
        self.ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek()? == byte {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!(
                "expected {:?} at byte {}",
                char::from(byte),
                self.pos
            ))
        }
    }
    fn literal(&mut self, lit: &str, value: Value) -> Result<Value, String> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting too deep".into());
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut entries = Vec::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Value::Object(entries));
                }
                loop {
                    let key = match self.value(depth + 1)? {
                        Value::Str(s) => s,
                        _ => return Err("object key is not a string".into()),
                    };
                    self.expect(b':')?;
                    let val = self.value(depth + 1)?;
                    entries.push((key, val));
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Value::Object(entries));
                        }
                        other => {
                            return Err(format!(
                                "expected , or }} in object, got {:?}",
                                char::from(other)
                            ))
                        }
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Value::Array(items));
                        }
                        other => {
                            return Err(format!(
                                "expected , or ] in array, got {:?}",
                                char::from(other)
                            ))
                        }
                    }
                }
            }
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => self.literal("true", Value::Bool(true)),
            b'f' => self.literal("false", Value::Bool(false)),
            b'n' => self.literal("null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            other => Err(format!(
                "unexpected {:?} at byte {}",
                char::from(other),
                self.pos
            )),
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {start}")),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(format!("invalid fraction at byte {start}"));
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(format!("invalid exponent at byte {start}"));
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(Value::Num(
            String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned(),
        ))
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| "unterminated string".to_string())?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return Err("invalid string escape".into()),
                    }
                }
                0x00..=0x1f => return Err("control character in string".into()),
                _ => {
                    // Copy the full UTF-8 sequence (input already
                    // validated as UTF-8; continuation bytes are
                    // consumed by re-slicing from the lead byte).
                    let start = self.pos - 1;
                    let rest = &self.bytes[start..];
                    let ch_len = utf8_len(byte);
                    if ch_len == 0 || start + ch_len > self.bytes.len() {
                        return Err("invalid UTF-8 in string".into());
                    }
                    out.push_str(
                        std::str::from_utf8(&rest[..ch_len])
                            .map_err(|_| "invalid UTF-8 in string".to_string())?,
                    );
                    self.pos = start + ch_len;
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        for _ in 0..4 {
            let byte = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| "truncated \\u escape".to_string())?;
            self.pos += 1;
            let digit = char::from(byte)
                .to_digit(16)
                .ok_or_else(|| "invalid \\u escape".to_string())?;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn unicode_escape(&mut self) -> Result<char, String> {
        let first = self.hex4()?;
        if (0xd800..0xdc00).contains(&first) {
            // High surrogate: a low surrogate must follow.
            if self.bytes.get(self.pos) == Some(&b'\\')
                && self.bytes.get(self.pos + 1) == Some(&b'u')
            {
                self.pos += 2;
                let second = self.hex4()?;
                if (0xdc00..0xe000).contains(&second) {
                    let cp = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                    return char::from_u32(cp).ok_or_else(|| "invalid surrogate pair".into());
                }
            }
            return Err("unpaired high surrogate".into());
        }
        char::from_u32(first).ok_or_else(|| "invalid \\u escape".into())
    }
}

fn utf8_len(lead: u8) -> usize {
    match lead {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_manifest_shape() {
        let v = parse(
            br#"{"schemaVersion":2,"layers":[{"digest":"sha256:abc","size":123456789012}],"ok":true,"x":null}"#,
        )
        .unwrap();
        assert_eq!(v.get("schemaVersion").unwrap().as_u64(), Some(2));
        let layers = v.get("layers").unwrap().as_array().unwrap();
        assert_eq!(layers[0].get("size").unwrap().as_u64(), Some(123456789012));
        assert_eq!(v.get("ok"), Some(&Value::Bool(true)));
    }

    #[test]
    fn string_escapes_and_surrogates() {
        let v = parse(r#"{"a":"x\ny\"zé😀"}"#.as_bytes()).unwrap();
        assert_eq!(v.get("a").unwrap().as_str(), Some("x\ny\"zé😀"));
        assert!(parse(br#"{"a":"\ud800"}"#).is_err(), "unpaired surrogate");
        assert!(parse(br#"{"a":"\q"}"#).is_err());
    }

    #[test]
    fn rejects_garbage_and_deep_nesting() {
        assert!(parse(b"").is_err());
        assert!(parse(b"{} extra").is_err());
        assert!(parse(b"[1,]").is_err());
        assert!(parse(b"{\"a\":01}").is_err());
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert!(parse(deep.as_bytes()).is_err());
        // Negative/fraction sizes are not u64.
        assert_eq!(parse(b"-1").unwrap().as_u64(), None);
        assert_eq!(parse(b"1.5").unwrap().as_u64(), None);
    }
}
