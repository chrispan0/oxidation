//! Example std-only ingest receiver. Not a production service: put it
//! behind a TLS-terminating proxy that does NOT log source IPs, or run it
//! on a homelab LAN. It never logs or stores the peer address.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use oxidation_telemetry::{
    parse_delete_json, today, write_private, Payload, RateLimiter, Store, DEFAULT_RETENTION_DAYS,
    MAX_PAYLOAD_BYTES,
};

const USAGE: &str = "\
Usage: oxidation-telemetry-receiver [--listen 127.0.0.1:8797] [--store PATH]
       [--retention-days 90] [--per-id-per-day 4] [--global-per-day 100000]
POST /v1/telemetry  strict allowlist payload -> 202 / 400 / 413 / 429
POST /v1/delete     {schema,action:delete,install_id} -> 202 / 400
GET  /healthz       -> 200";

struct Opts {
    listen: String,
    store: Option<PathBuf>,
    retention_days: u64,
    per_id_per_day: u32,
    global_per_day: u32,
}

fn parse_opts() -> Result<Opts, String> {
    let mut opts = Opts {
        listen: "127.0.0.1:8797".into(),
        store: None,
        retention_days: DEFAULT_RETENTION_DAYS,
        per_id_per_day: 4,
        global_per_day: 100_000,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| it.next().ok_or_else(|| format!("{flag} requires a value"));
        match arg.as_str() {
            "--help" | "-h" => return Err(USAGE.into()),
            "--listen" => opts.listen = value("--listen")?,
            "--store" => opts.store = Some(PathBuf::from(value("--store")?)),
            "--retention-days" => {
                opts.retention_days = value("--retention-days")?
                    .parse()
                    .ok()
                    .filter(|d| *d >= 1)
                    .ok_or("bad --retention-days (must be >= 1)")?
            }
            "--per-id-per-day" => {
                opts.per_id_per_day = value("--per-id-per-day")?
                    .parse()
                    .map_err(|_| "bad --per-id-per-day")?
            }
            "--global-per-day" => {
                opts.global_per_day = value("--global-per-day")?
                    .parse()
                    .map_err(|_| "bad --global-per-day")?
            }
            other => return Err(format!("unknown option {other:?}\n{USAGE}")),
        }
    }
    Ok(opts)
}

fn respond(stream: &mut std::net::TcpStream, code: u16, body: &str) {
    let reason = match code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn handle(
    stream: &mut std::net::TcpStream,
    store: &mut Store,
    limiter: &mut RateLimiter,
    store_path: &Option<PathBuf>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    // Headers + capped body; anything larger is rejected, never buffered whole.
    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    let header_end;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
                if raw.len() > 8192 {
                    respond(stream, 413, "{\"error\":\"headers too large\"}");
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let headers = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut parts = headers.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let content_length: usize = headers
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse().unwrap_or(usize::MAX))
        })
        .unwrap_or(0);
    if content_length > MAX_PAYLOAD_BYTES {
        respond(stream, 413, "{\"error\":\"payload too large\"}");
        return;
    }
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
            Err(_) => return,
        }
    }
    body.truncate(content_length);
    let body = String::from_utf8_lossy(&body).into_owned();
    let day = today();

    // A failed write must not be reported as success: a delete that is not
    // on disk would resurrect the records on restart.
    let persist = |store: &Store| match store_path {
        Some(path) => write_private(path, store.to_lines().as_bytes()).is_ok(),
        None => true,
    };

    match (method, path) {
        ("GET", "/healthz") => respond(stream, 200, "{\"ok\":true}"),
        ("POST", "/v1/telemetry") => match Payload::from_json(&body) {
            Ok(payload) => {
                if !limiter.allow(&payload.install_id, day) {
                    respond(stream, 429, "{\"error\":\"rate limited\"}");
                    return;
                }
                store.ingest(payload, day);
                if persist(store) {
                    respond(stream, 202, "{\"accepted\":true}");
                } else {
                    respond(stream, 500, "{\"error\":\"store write failed\"}");
                }
            }
            Err(_) => respond(stream, 400, "{\"error\":\"invalid payload\"}"),
        },
        ("POST", "/v1/delete") => match parse_delete_json(&body) {
            Ok(id) => {
                let removed = store.delete(&id);
                if persist(store) {
                    respond(stream, 202, &format!("{{\"deleted\":{removed}}}"));
                } else {
                    respond(stream, 500, "{\"error\":\"store write failed\"}");
                }
            }
            Err(_) => respond(stream, 400, "{\"error\":\"invalid delete request\"}"),
        },
        ("GET" | "POST", _) => respond(stream, 404, "{\"error\":\"not found\"}"),
        _ => respond(stream, 405, "{\"error\":\"method not allowed\"}"),
    }
}

fn main() -> ExitCode {
    let opts = match parse_opts() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let mut store = Store::new(opts.retention_days);
    if let Some(path) = &opts.store {
        if let Ok(text) = std::fs::read_to_string(path) {
            match Store::from_lines(&text, opts.retention_days) {
                Ok(loaded) => store = loaded,
                Err(e) => {
                    eprintln!("refusing to start with corrupt store: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        store.purge(today());
    }
    let listener = match TcpListener::bind(&opts.listen) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("listen {}: {e}", opts.listen);
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "oxidation-telemetry-receiver listening on {} (retention {}d, per-id {}/day, global {}/day; peer addresses are not logged)",
        opts.listen, opts.retention_days, opts.per_id_per_day, opts.global_per_day
    );
    let mut limiter = RateLimiter::new(opts.per_id_per_day, opts.global_per_day);
    for stream in listener.incoming() {
        match stream {
            // Peer address is deliberately never read, logged, or stored.
            Ok(mut stream) => handle(&mut stream, &mut store, &mut limiter, &opts.store),
            Err(_) => continue,
        }
    }
    ExitCode::SUCCESS
}
