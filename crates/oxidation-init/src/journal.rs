//! Structured output using the journal native protocol's field framing.

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::net::UnixDatagram,
    path::Path,
};

#[derive(Debug, Clone)]
pub struct JournalEntry {
    pub message: String,
    pub priority: u8,
    pub identifier: String,
    pub unit: Option<String>,
    pub extra: Vec<(String, String)>,
}

impl JournalEntry {
    pub fn encode(&self) -> Vec<u8> {
        let mut encoded = Vec::new();
        encode_field(&mut encoded, "MESSAGE", &self.message);
        encode_field(&mut encoded, "PRIORITY", &self.priority.min(7).to_string());
        encode_field(&mut encoded, "SYSLOG_IDENTIFIER", &self.identifier);
        // Journald supplies trusted underscore-prefixed fields itself and
        // strips them from client submissions. OX_UNIT is client metadata.
        if let Some(unit) = &self.unit {
            encode_field(&mut encoded, "OX_UNIT", unit);
        }
        for (key, value) in &self.extra {
            if !key.is_empty()
                && key.len() <= 64
                && !key.starts_with('_')
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
                && !matches!(
                    key.as_str(),
                    "MESSAGE" | "PRIORITY" | "SYSLOG_IDENTIFIER" | "OX_UNIT"
                )
            {
                encode_field(&mut encoded, key, value);
            }
        }
        encoded
    }
}

fn encode_field(encoded: &mut Vec<u8>, key: &str, value: &str) {
    encoded.extend_from_slice(key.as_bytes());
    if value.contains('\n') {
        encoded.push(b'\n');
        encoded.extend_from_slice(&(value.len() as u64).to_le_bytes());
    } else {
        encoded.push(b'=');
    }
    encoded.extend_from_slice(value.as_bytes());
    encoded.push(b'\n');
}

pub enum JournalSink {
    Datagram(UnixDatagram),
    File(File),
    Stderr,
}

impl JournalSink {
    pub fn datagram(path: &Path) -> io::Result<Self> {
        let socket = UnixDatagram::unbound()?;
        socket.connect(path)?;
        socket.set_nonblocking(true)?;
        Ok(Self::Datagram(socket))
    }

    pub fn append_file(path: &Path) -> io::Result<Self> {
        Ok(Self::File(
            OpenOptions::new().create(true).append(true).open(path)?,
        ))
    }

    pub fn send(&self, entry: &JournalEntry) -> io::Result<()> {
        let bytes = entry.encode();
        match self {
            Self::Datagram(socket) => socket.send(&bytes).map(|_| ()),
            Self::File(file) => {
                let mut writer = file;
                writer.write_all(&bytes)
            }
            Self::Stderr => io::stderr().lock().write_all(&bytes),
        }
    }

    pub fn log(
        &self,
        priority: u8,
        identifier: &str,
        unit: Option<&str>,
        message: &str,
    ) -> io::Result<()> {
        self.send(&JournalEntry {
            message: message.into(),
            priority,
            identifier: identifier.into(),
            unit: unit.map(str::to_owned),
            extra: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::{fs, time::Duration};

    fn entry(message: &str, priority: u8) -> JournalEntry {
        JournalEntry {
            message: message.into(),
            priority,
            identifier: "test".into(),
            unit: Some("worker".into()),
            extra: vec![("PHASE".into(), "start".into())],
        }
    }

    #[test]
    fn simple_encoding() {
        assert_eq!(
            entry("hello", 6).encode(),
            b"MESSAGE=hello\nPRIORITY=6\nSYSLOG_IDENTIFIER=test\nOX_UNIT=worker\nPHASE=start\n"
        );
    }

    #[test]
    fn multiline_encoding_and_priority_clamp() {
        let mut expected = b"MESSAGE\n".to_vec();
        expected.extend_from_slice(&3_u64.to_le_bytes());
        expected.extend_from_slice(
            b"a\nb\nPRIORITY=7\nSYSLOG_IDENTIFIER=test\nOX_UNIT=worker\nPHASE=start\n",
        );
        assert_eq!(entry("a\nb", 255).encode(), expected);
    }

    #[test]
    fn file_sink_appends() {
        let temp = TempDir::new();
        let path = temp.0.join("journal");
        let sink = JournalSink::append_file(&path).unwrap();
        let entry = entry("hello", 6);
        sink.send(&entry).unwrap();
        sink.send(&entry).unwrap();
        assert_eq!(fs::read(path).unwrap(), entry.encode().repeat(2));
    }

    #[test]
    fn datagram_sink_delivers() {
        let temp = TempDir::new();
        let path = temp.0.join("journal");
        let receiver = UnixDatagram::bind(&path).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let entry = entry("hello", 6);
        JournalSink::datagram(&path).unwrap().send(&entry).unwrap();
        let mut bytes = [0; 512];
        let size = receiver.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..size], entry.encode());
    }
}
