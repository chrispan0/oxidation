use crate::Entry;

pub fn parse_export(mut input: &[u8]) -> (Vec<Entry>, usize) {
    let mut entries = Vec::new();
    let mut skipped = 0;
    let mut entry = Entry::default();
    let mut has_fields = false;
    let mut malformed = false;

    while !input.is_empty() {
        let (line, rest) = match input.iter().position(|&byte| byte == b'\n') {
            Some(newline) => {
                let (line, rest) = input.split_at(newline);
                (line, &rest[1..])
            }
            None => (input, &[][..]),
        };
        input = rest;
        if line.is_empty() {
            if malformed {
                skipped += 1;
            } else if has_fields {
                entries.push(entry);
            }
            entry = Entry::default();
            has_fields = false;
            malformed = false;
            continue;
        }

        let (key, value) = if let Some(equals) = line.iter().position(|&byte| byte == b'=') {
            (&line[..equals], &line[equals + 1..])
        } else {
            if !valid_key(line) {
                malformed = true;
            }
            let Some((value, rest)) = binary_field(input) else {
                return (entries, skipped + 1);
            };
            input = rest;
            (line, value)
        };
        has_fields = true;
        if valid_key(key) {
            if let Ok(key) = std::str::from_utf8(key) {
                entry.set_field(key, String::from_utf8_lossy(value).into_owned());
            }
        } else {
            malformed = true;
        }
    }
    if malformed {
        skipped += 1;
    } else if has_fields {
        entries.push(entry);
    }
    (entries, skipped)
}

fn valid_key(key: &[u8]) -> bool {
    !key.is_empty()
        && key
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'_')
}

fn binary_field(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = input.split_first_chunk::<8>()?;
    let length = usize::try_from(u64::from_le_bytes(*length)).ok()?;
    let (value, rest) = rest.split_at_checked(length)?;
    Some((value, rest.strip_prefix(b"\n")?))
}
