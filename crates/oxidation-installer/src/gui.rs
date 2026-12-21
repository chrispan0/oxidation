use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;

const HTML: &str = include_str!("../../../installer/gui/index.html");
const USAGE: &str = "usage: oxidation-installer --gui [--port N] (1-65535)";

fn gui_response(request_line: &str) -> (u16, &'static str, &'static str) {
    let mut parts = request_line.split_ascii_whitespace();
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("GET"), Some("/" | "/index.html"), Some("HTTP/1.0" | "HTTP/1.1"), None) => {
            (200, "text/html; charset=utf-8", HTML)
        }
        _ => (404, "text/plain; charset=utf-8", "Not found\n"),
    }
}

fn handle(mut stream: TcpStream) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let mut reader = BufReader::new((&mut stream).take(8192));
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut header = Vec::new();
    loop {
        header.clear();
        if reader.read_until(b'\n', &mut header)? == 0
            || matches!(header.as_slice(), b"\r\n" | b"\n")
        {
            break;
        }
    }
    let (code, content_type, body) = gui_response(&request_line);
    let reason = if code == 200 { "OK" } else { "Not Found" };
    write!(
        stream,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    )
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
    fn response_only_serves_the_two_gui_paths() {
        for path in ["/", "/index.html"] {
            assert_eq!(
                gui_response(&format!("GET {path} HTTP/1.1")),
                (200, "text/html; charset=utf-8", HTML)
            );
        }
        for request in ["GET /missing HTTP/1.1", "POST / HTTP/1.1", ""] {
            assert_eq!(
                gui_response(request),
                (404, "text/plain; charset=utf-8", "Not found\n")
            );
        }
    }
}
