use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;

const HTML: &str = include_str!("../../../installer/gui/index.html");
const USAGE: &str = "usage: oxidation-installer --gui [--port N] (1-65535)";

const MAX_BODY: usize = 16 * 1024;
const ANSWER_FILE_DELIMITER: &str = "\n--- oxidation-answers.toml ---\n";

type RequestError = (u16, &'static str);

fn decode_field(encoded: &str) -> Result<String, RequestError> {
    const BAD_ENCODING: RequestError = (400, "Malformed form encoding\n");
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.bytes();
    let hex = |byte: u8| char::from(byte).to_digit(16).map(|digit| digit as u8);
    while let Some(byte) = bytes.next() {
        decoded.push(match byte {
            b'+' => b' ',
            b'%' => {
                let high = bytes.next().and_then(hex).ok_or(BAD_ENCODING)?;
                let low = bytes.next().and_then(hex).ok_or(BAD_ENCODING)?;
                high * 16 + low
            }
            _ => byte,
        });
    }
    String::from_utf8(decoded).map_err(|_| BAD_ENCODING)
}

fn parse_form(body: &[u8]) -> Result<crate::Answers, RequestError> {
    if body.len() > MAX_BODY {
        return Err((413, "Form body exceeds 16 KiB\n"));
    }
    let form = std::str::from_utf8(body).map_err(|_| (400, "Malformed form encoding\n"))?;
    let mut answers = crate::Answers::default();
    let mut seen = std::collections::HashSet::new();
    let parse_bool = |value: &str| match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err((400, "Expected true or false for a checkbox field\n")),
    };
    let nonempty = |value: &str| (!value.is_empty()).then(|| value.to_owned());
    for pair in form.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair
            .split_once('=')
            .ok_or((400, "Malformed form field\n"))?;
        let name = decode_field(name)?;
        let decoded = decode_field(value)?;
        if decoded
            .chars()
            .any(|c| c.is_control() && !(name == "keys" && matches!(c, '\r' | '\n' | '\t')))
        {
            return Err((400, "Unexpected control character in form field\n"));
        }
        // Never reflect a crypt hash pasted into another field, even a key comment.
        if (name == "hash" && !decoded.is_empty()) || crate::rules::contains_crypt_prefix(&decoded)
        {
            return Err((400, "SSH keys only. Password hashes are not accepted.\n"));
        }
        let value = decoded.trim();
        match name.as_str() {
            "disk" => answers.disk = value.into(),
            // Invalid numbers use zero so the shared validator reports the field's range.
            "efi" => answers.efi_size_mib = value.parse().unwrap_or(0),
            "boot" => answers.boot_size_mib = value.parse().unwrap_or(0),
            "wipe" => answers.wipe = parse_bool(value)?,
            "dhcp" => answers.dhcp = parse_bool(value)?,
            "address" => answers.address = nonempty(value),
            "gateway" => answers.gateway = nonempty(value),
            "dns" => {
                answers.dns = value
                    .split(',')
                    .map(str::trim)
                    .filter_map(nonempty)
                    .collect()
            }
            "hostname" => answers.hostname = value.into(),
            "timezone" => answers.timezone = value.into(),
            "locale" => answers.locale = value.into(),
            "username" => answers.username = value.into(),
            "keys" => {
                answers.ssh_authorized_keys =
                    value.lines().map(str::trim).filter_map(nonempty).collect()
            }
            "hash" => {} // Empty field from older clients.
            "image" => answers.image = value.into(),
            _ => return Err((400, "Unknown form field\n")),
        }
        if !seen.insert(name) {
            return Err((400, "Duplicate form field\n"));
        }
    }
    Ok(answers)
}

fn validate_request(
    mut headers: io::Take<&mut impl BufRead>,
    request: &mut Vec<u8>,
) -> Result<(u16, String), RequestError> {
    let mut length = None;
    let mut is_form = false;
    loop {
        request.clear();
        headers
            .read_until(b'\n', request)
            .map_err(|_| (400, "Could not read headers\n"))?;
        if matches!(request.as_slice(), b"\r\n" | b"\n") {
            break;
        }
        let line = std::str::from_utf8(request).map_err(|_| (400, "Malformed headers\n"))?;
        let (name, value) = line
            .split_once(':')
            .ok_or((400, "Malformed or incomplete headers\n"))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err((400, "Invalid Content-Length\n"));
            }
            let size = value.trim_start_matches('0');
            let size = if size.is_empty() {
                0
            } else {
                size.parse().unwrap_or(usize::MAX)
            };
            if size > MAX_BODY {
                return Err((413, "Form body exceeds 16 KiB\n"));
            }
            length = Some(size);
        } else if name.eq_ignore_ascii_case("content-type") {
            let media_type = value.split(';').next().unwrap_or_default().trim();
            is_form = media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded");
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "Transfer-Encoding is unsupported\n"));
        }
    }
    if !is_form {
        return Err((415, "Expected application/x-www-form-urlencoded\n"));
    }
    request.resize(length.ok_or((411, "Content-Length is required\n"))?, 0);
    headers
        .into_inner()
        .read_exact(request)
        .map_err(|_| (400, "Could not read complete form body\n"))?;
    let answers = parse_form(request)?;
    let mut errors = crate::validate(&answers);
    if answers.ssh_authorized_keys.is_empty() {
        // The shared no-login diagnostic also suggests an offline-only credential.
        errors.retain(|error| !error.starts_with("user:"));
        errors.push("user.ssh_authorized_keys: provide at least one SSH public key".into());
    }
    if !errors.is_empty() {
        return Ok((422, errors.join("\n") + "\n"));
    }
    let answer_file = crate::to_answer_file(&answers);
    if !crate::preflight::roundtrip(&answers).is_empty() {
        return Err((
            422,
            "Some values cannot be exported in the answer-file format\n",
        ));
    }
    Ok((
        200,
        format!(
            "{}{ANSWER_FILE_DELIMITER}{answer_file}",
            crate::plan(&answers)
        ),
    ))
}

pub(crate) fn gui_response(
    mut reader: impl BufRead,
) -> (u16, &'static str, std::borrow::Cow<'static, str>) {
    const PLAIN: &str = "text/plain; charset=utf-8";
    let mut headers = (&mut reader).take(8192);
    let mut request = Vec::new();
    let _ = headers.read_until(b'\n', &mut request);
    let line = std::str::from_utf8(&request).unwrap_or_default();
    let mut parts = line.split_ascii_whitespace();
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("GET"), Some("/" | "/index.html"), Some("HTTP/1.0" | "HTTP/1.1"), None) => {
            (200, "text/html; charset=utf-8", HTML.into())
        }
        (Some("POST"), Some("/api/validate"), Some("HTTP/1.0" | "HTTP/1.1"), None) => {
            match validate_request(headers, &mut request) {
                Ok((code, body)) => (code, PLAIN, body.into()),
                Err((code, message)) => (code, PLAIN, message.into()),
            }
        }
        _ => (404, PLAIN, "Not found\n".into()),
    }
}

fn write_response(mut output: impl Write, reader: impl BufRead) -> io::Result<()> {
    let (code, content_type, body) = gui_response(reader);
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        _ => unreachable!(),
    };
    write!(
        output,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    )
}

fn handle(stream: TcpStream) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let reader = BufReader::new(&stream);
    write_response(&stream, reader)
}

fn serve(port: u16) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "Oxidation installer GUI prototype (dry run, install disabled): http://127.0.0.1:{port}/"
    )?;
    stdout.flush()?;
    drop(stdout);
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                // A client disconnect or read timeout should leave the listener running.
                let _ = handle(stream);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn run(args: &[String]) -> (String, u8) {
    let port = match args {
        [] => 7878,
        [flag, value] if flag == "--port" => match value.parse::<u16>() {
            Ok(port) if port != 0 => port,
            _ => return (USAGE.into(), 2),
        },
        _ => return (USAGE.into(), 2),
    };
    match serve(port) {
        Ok(()) => (String::new(), 0),
        Err(error) => (format!("error: GUI server on 127.0.0.1:{port}: {error}"), 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_contains_all_steps_and_disabled_install() {
        for step in crate::tui::Step::ALL {
            assert!(HTML.contains(&format!(">{}</", step.title())), "{step:?}");
        }
        assert!(HTML.contains("disabled>Install</button>"));
        assert!(HTML.contains("Prototype - install disabled (dry run only)"));
        assert!(!HTML.to_ascii_lowercase().contains("gradient"));
    }

    #[test]
    fn html_offers_only_ssh_and_previews_only_the_plan() {
        assert!(!HTML.contains("id=\"hash\""));
        assert!(!HTML.contains("'hash'"));
        assert!(HTML.contains("SSH keys only. Password hashes are not accepted."));
        assert!(HTML.contains("No root access by default"));
        assert!(HTML.contains("user.password_hash"));
        assert!(HTML.contains("--kickstart"));
        assert!(HTML.contains("--use-password-hash --output FILE"));
        assert!(HTML.contains("get('validation-result').textContent = result.slice(0, offset)"));
    }

    use crate::rules::fixtures::{ECDSA_256, ED25519, HASH};

    fn encode(value: &str) -> String {
        value
            .bytes()
            .map(|b| match b {
                b' ' => "+".into(),
                b if b.is_ascii_alphanumeric() => char::from(b).to_string(),
                b => format!("%{b:02X}"),
            })
            .collect()
    }

    fn valid_form() -> String {
        format!(
            "disk=%2Fdev%2Fvda&efi=512&boot=1024&wipe=true&dhcp=false\
             &address=192.0.2.10%2F24&gateway=192.0.2.1&dns=192.0.2.53%2C+2001%3Adb8%3A%3A53\
             &hostname=oxidation&timezone=America%2FToronto&locale=en_US.UTF-8&username=admin\
             &keys={}&image=registry.example%2Foxidation%3A1.0",
            encode(&format!("{ED25519}\r\n{ECDSA_256}")),
        )
    }

    fn post_request(body: &str) -> String {
        format!(
            "POST /api/validate HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn post(body: &str) -> (u16, &'static str, std::borrow::Cow<'static, str>) {
        gui_response(post_request(body).as_bytes())
    }

    #[test]
    fn decodes_form_fields() {
        let answers = parse_form(valid_form().as_bytes()).unwrap();
        assert_eq!(answers.disk, "/dev/vda");
        assert!(answers.wipe);
        assert!(!answers.dhcp);
        assert_eq!(answers.address.as_deref(), Some("192.0.2.10/24"));
        assert_eq!(answers.gateway.as_deref(), Some("192.0.2.1"));
        assert_eq!(answers.dns, ["192.0.2.53", "2001:db8::53"]);
        assert_eq!(answers.timezone, "America/Toronto");
        // '+' in key data arrives as %2B; a literal '+' decodes to a space.
        assert_eq!(answers.ssh_authorized_keys, [ED25519, ECDSA_256]);
        assert_eq!(answers.password_hash, None);
    }

    #[test]
    fn rejects_hashes_without_echoing_them() {
        let form = valid_form();
        assert_eq!(post(&format!("{form}&hash=")), post(&form));
        let encoded = encode(HASH);
        let comment = form.replace("&image=", &format!("+{encoded}&image="));
        assert_eq!(post(&comment).0, 400);
        let (code, _, body) = post(&format!("{form}{encoded}"));
        assert_eq!(code, 400);
        assert!(!body.contains(HASH) && !body.contains(&encoded));
        for field in [
            format!("hash={encoded}"),
            format!("%68ash={HASH}"),
            format!("user.password_hash={encoded}"),
            "hash=plaintext".into(),
            "hash=+".into(),
        ] {
            let (code, _, body) = post(&format!("{field}&{form}"));
            assert_eq!(code, 400);
            assert!(!body.contains(HASH) && !body.contains(&encoded));
            assert!(!body.contains("plaintext") && !body.contains(ANSWER_FILE_DELIMITER));
        }
    }

    #[test]
    fn rejects_invalid_form_fields() {
        for form in [
            "password=plaintext",
            "disk=%",
            "disk=%0",
            "disk=%XX",
            "disk=%FF",
            "disk=a&%64isk=b",
        ] {
            assert_eq!(parse_form(form.as_bytes()).unwrap_err().0, 400, "{form}");
        }
    }

    #[test]
    fn enforces_body_limit_independently_of_header_limit() {
        let mut form = valid_form();
        form.extend(std::iter::repeat_n('&', MAX_BODY - form.len()));
        assert_eq!(post(&form).0, 200);
        form.push('&');
        assert_eq!(parse_form(form.as_bytes()).unwrap_err().0, 413);
        assert_eq!(post(&form).0, 413);

        let headers_only = b"POST /api/validate HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 16385\r\n\r\n";
        assert_eq!(gui_response(&headers_only[..]).0, 413);
    }

    #[test]
    fn successful_validation_returns_plan_and_round_trippable_answers() {
        let (code, content_type, body) = post(&valid_form());
        assert_eq!(code, 200);
        assert_eq!(content_type, "text/plain; charset=utf-8");
        let (summary, toml) = body.split_once(ANSWER_FILE_DELIMITER).unwrap();
        assert!(summary.contains("dry run"));
        assert_eq!(
            summary,
            crate::plan(&parse_form(valid_form().as_bytes()).unwrap())
        );
        assert!(!body.contains(HASH));
        assert!(!toml.contains("password_hash"));
        let map = crate::parse_answer_file(toml).unwrap();
        assert_eq!(
            crate::answers_from(&map).unwrap(),
            parse_form(valid_form().as_bytes()).unwrap()
        );
    }

    #[test]
    fn validation_failure_returns_plain_text_errors() {
        let request = post_request("disk=%2Fdev%2Fvda1&hostname=%3Cscript%3E");
        let mut response = Vec::new();
        write_response(&mut response, request.as_bytes()).unwrap();
        let response = std::str::from_utf8(&response).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 422 "));
        assert!(headers.contains("\r\nContent-Type: text/plain; charset=utf-8"));
        assert!(headers.contains("\r\nX-Content-Type-Options: nosniff"));
        assert!(body.lines().any(|line| line.starts_with("system.hostname")));
        assert!(body.lines().any(|line| line.starts_with("disk.device")));
        assert!(body.contains("at least one SSH public key"));
        assert!(!body.contains("password_hash"));
        assert!(!body.contains(ANSWER_FILE_DELIMITER));
    }

    #[test]
    fn route_table() {
        for path in ["/", "/index.html"] {
            let request = format!("GET {path} HTTP/1.1\r\n\r\n");
            assert_eq!(
                gui_response(request.as_bytes()),
                (200, "text/html; charset=utf-8", HTML.into())
            );
        }
        assert_eq!(post(&valid_form()).0, 200);
        for request in [
            "GET /missing",
            "POST /",
            "GET /api/validate",
            "POST /index.html",
        ] {
            let request = format!("{request} HTTP/1.1\r\n\r\n");
            assert_eq!(
                gui_response(request.as_bytes()),
                (404, "text/plain; charset=utf-8", "Not found\n".into())
            );
        }
    }
}
