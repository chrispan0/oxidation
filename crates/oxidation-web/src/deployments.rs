use crate::Probe;
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq)]
pub struct Deployments {
    pub booted: String,
    pub staged: Option<String>,
    pub rollback: Option<String>,
}

pub fn parse_deployments(text: &str) -> Probe<Deployments> {
    const INVALID: &str = "Invalid bootc status JSON";
    let mut input = JsonInput(text);
    let host = input
        .value(0)
        .filter(|_| input.rest().is_empty())
        .ok_or(INVALID)?;
    let Some(Json::Object(status)) = host.field("status") else {
        return Err(INVALID.into());
    };
    let image_ref = |slot| match status
        .get(slot)?
        .field("image")?
        .field("image")?
        .field("image")?
    {
        Json::String(image) if !image.is_empty() => Some(image.clone()),
        _ => None,
    };
    let booted = image_ref("booted").ok_or("This host is not booted from a bootc image.")?;
    Ok(Deployments {
        booted,
        staged: image_ref("staged"),
        rollback: image_ref("rollback"),
    })
}

// Read the JSON structure without another runtime dependency. Only objects and
// strings are retained because the deployment references use no other types.
enum Json {
    Object(BTreeMap<String, Json>),
    String(String),
    Other,
}

impl Json {
    fn field(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(fields) => fields.get(key),
            _ => None,
        }
    }
}

struct JsonInput<'a>(&'a str);

impl JsonInput<'_> {
    fn rest(&mut self) -> &str {
        self.0 = self.0.trim_start_matches([' ', '\n', '\r', '\t']);
        self.0
    }

    fn take(&mut self, token: &str) -> bool {
        if let Some(rest) = self.0.strip_prefix(token) {
            self.0 = rest;
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth >= 64 {
            return None;
        }
        match self.rest().as_bytes().first()? {
            b'{' => {
                self.take("{");
                let mut fields = BTreeMap::new();
                self.rest();
                if !self.take("}") {
                    loop {
                        let key = self.string()?;
                        self.rest();
                        self.take(":").then_some(())?;
                        fields.insert(key, self.value(depth + 1)?);
                        self.rest();
                        if self.take("}") {
                            break;
                        }
                        self.take(",").then_some(())?;
                        self.rest();
                    }
                }
                Some(Json::Object(fields))
            }
            b'[' => {
                self.take("[");
                self.rest();
                if !self.take("]") {
                    loop {
                        self.value(depth + 1)?;
                        self.rest();
                        if self.take("]") {
                            break;
                        }
                        self.take(",").then_some(())?;
                    }
                }
                Some(Json::Other)
            }
            b'"' => self.string().map(Json::String),
            b'n' => self.take("null").then_some(Json::Other),
            b't' => self.take("true").then_some(Json::Other),
            b'f' => self.take("false").then_some(Json::Other),
            b'-' | b'0'..=b'9' => self.number().map(|()| Json::Other),
            _ => None,
        }
    }

    fn number(&mut self) -> Option<()> {
        self.take("-");
        if !self.take("0") {
            self.digits()?;
        }
        if self.take(".") {
            self.digits()?;
        }
        if self.take("e") || self.take("E") {
            if !self.take("+") {
                self.take("-");
            }
            self.digits()?;
        }
        Some(())
    }

    fn digits(&mut self) -> Option<()> {
        let rest = self.0.trim_start_matches(|ch: char| ch.is_ascii_digit());
        if rest.len() == self.0.len() {
            return None;
        }
        self.0 = rest;
        Some(())
    }

    fn next(&mut self) -> Option<char> {
        let ch = self.0.chars().next()?;
        self.0 = &self.0[ch.len_utf8()..];
        Some(ch)
    }

    fn string(&mut self) -> Option<String> {
        self.take("\"").then_some(())?;
        let mut value = String::new();
        loop {
            value.push(match self.next()? {
                '"' => return Some(value),
                '\\' => match self.next()? {
                    ch @ ('"' | '\\' | '/') => ch,
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    'u' => self.unicode_escape()?,
                    _ => return None,
                },
                '\0'..='\u{1f}' => return None,
                ch => ch,
            });
        }
    }

    fn unicode_escape(&mut self) -> Option<char> {
        let first = self.hex_quad()?;
        if (0xd800..=0xdbff).contains(&first) {
            self.take("\\u").then_some(())?;
            let second = self.hex_quad()?;
            let mut decoded = char::decode_utf16([first, second]);
            let ch = decoded.next()?.ok()?;
            return decoded.next().is_none().then_some(ch);
        }
        char::from_u32(u32::from(first))
    }

    fn hex_quad(&mut self) -> Option<u16> {
        let hex = self.0.get(..4)?;
        if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        self.0 = &self.0[4..];
        u16::from_str_radix(hex, 16).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bootchost_deployments() {
        let status = r#"{
            "apiVersion": "org.containers.bootc/v1alpha1",
            "kind": "BootcHost",
            "metadata": {"name": "host"},
            "spec": {"image": {"image": "quay.io/ox/os:desired", "transport": "registry"}},
            "status": {
                "staged": {
                    "image": {
                        "image": {"image": "quay.io/ox/os:next", "transport": "registry"},
                        "version": "2",
                        "timestamp": null
                    },
                    "pinned": false
                },
                "booted": {
                    "cachedUpdate": {"image": {"image": "quay.io/ox/os:cached"}},
                    "image": {
                        "image": {"image": "quay.io\/ox\/os:current", "transport": "registry"},
                        "imageDigest": "sha256:aaa"
                    },
                    "ostree": {"deploySerial": 0}
                },
                "rollback": {
                    "image": {"image": {"image": "quay.io/ox/os:previous", "transport": "registry"}}
                },
                "rollbackQueued": false,
                "type": "bootcHost",
                "otherDeployments": []
            }
        }"#;
        assert_eq!(
            parse_deployments(status),
            Ok(Deployments {
                booted: "quay.io/ox/os:current".into(),
                staged: Some("quay.io/ox/os:next".into()),
                rollback: Some("quay.io/ox/os:previous".into()),
            })
        );
    }

    #[test]
    fn parses_booted_only_and_ignores_non_image_slots() {
        let status = r#"{"status":{
            "booted":{"image":{"image":{"image":"quay.io/ox/os:latest","transport":"registry"}}},
            "staged":null,
            "rollback":{"image":null,"ostree":{"deploySerial":1}}
        }}"#;
        assert_eq!(
            parse_deployments(status),
            Ok(Deployments {
                booted: "quay.io/ox/os:latest".into(),
                staged: None,
                rollback: None,
            })
        );
    }

    #[test]
    fn requires_a_booted_image_and_valid_json() {
        for status in [
            r#"{"status":{"booted":null,"staged":null,"rollback":null}}"#,
            r#"{"status":{"booted":{"image":null,"ostree":{"deploySerial":0}}}}"#,
        ] {
            assert_eq!(
                parse_deployments(status),
                Err("This host is not booted from a bootc image.".into())
            );
        }
        for malformed in [
            "Booted image: quay.io/ox/os:latest",
            r#"{"status":{"booted":null}"#,
            r#"{"status":{},"other":[01]}"#,
            r#"{"status":{}} extra"#,
        ] {
            assert_eq!(
                parse_deployments(malformed),
                Err("Invalid bootc status JSON".into())
            );
        }
    }
}
