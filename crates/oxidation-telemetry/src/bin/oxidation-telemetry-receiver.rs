//! Example std-only ingest receiver. Not a production service: put it
//! behind a TLS-terminating proxy that does NOT log source IPs, or run it
//! on a homelab LAN. It never logs or stores the peer address.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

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

/// Absolute per-request budget across header and body reads. A per-read
/// timeout alone lets a client drip one byte just inside each window and
/// stall the synchronous accept loop (health checks included) for as long
/// as the byte cap allows; direct LAN mode has no proxy to bound this.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
const PER_READ_TIMEOUT: Duration = Duration::from_secs(5);

fn remaining_budget(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .map(|d| d.min(PER_READ_TIMEOUT))
}

/// Arm the read timeout from the remaining absolute budget.
/// Returns false when the budget is already spent.
fn arm_read_timeout(stream: &std::net::TcpStream, deadline: Instant) -> bool {
    match remaining_budget(deadline) {
        Some(timeout) => stream.set_read_timeout(Some(timeout)).is_ok(),
        None => false,
    }
}

/// Shared ingest state. Connections are handled on their own threads so
/// one slow or stalled client (or a proxy health-check connection that
/// sends nothing) cannot head-of-line block every other POST behind the
/// per-request deadline: that synchronous accept loop was the public
/// ingest timeout. The store lock is held only for the in-memory update
/// plus its persist, never across socket reads.
struct Shared {
    store: Mutex<Store>,
    limiter: Mutex<RateLimiter>,
    store_path: Option<PathBuf>,
    active: AtomicUsize,
}

/// Bound concurrent connection threads; excess connections get 429
/// instead of unbounded thread/memory growth under a connection flood.
const MAX_CONNECTIONS: usize = 32;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn handle(stream: &mut std::net::TcpStream, shared: &Shared) {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    // Headers + capped body; anything larger is rejected, never buffered whole.
    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    let header_end;
    loop {
        if !arm_read_timeout(stream, deadline) {
            return;
        }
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
        if !arm_read_timeout(stream, deadline) {
            return;
        }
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
    let persist = |store: &Store| match &shared.store_path {
        Some(path) => write_private(path, store.to_lines().as_bytes()).is_ok(),
        None => true,
    };

    if let Some(timeout) = remaining_budget(deadline) {
        let _ = stream.set_write_timeout(Some(timeout));
    }
    match (method, path) {
        ("GET", "/healthz") => respond(stream, 200, "{\"ok\":true}"),
        ("POST", "/v1/telemetry") => match Payload::from_json(&body) {
            Ok(payload) => {
                // A send authorised before a deletion must not recreate
                // records under the deleted id. Drop it without consuming
                // rate budget; 202 so the (already opted-out) client does
                // not retry.
                let mut store = lock(&shared.store);
                if store.is_tombstoned(&payload.install_id, day) {
                    respond(stream, 202, "{\"accepted\":false,\"deleted\":true}");
                    return;
                }
                // Idempotent retransmission: the exact payload already
                // stored for today is accepted again without a second
                // record and without consuming rate-limit budget, so
                // retries never turn into 429s or duplicate aggregates.
                if store.has_exact(&payload, day) {
                    respond(stream, 202, "{\"accepted\":true,\"duplicate\":true}");
                    return;
                }
                if !lock(&shared.limiter).allow(&payload.install_id, day) {
                    respond(stream, 429, "{\"error\":\"rate limited\"}");
                    return;
                }
                store.ingest(payload, day);
                if persist(&store) {
                    respond(stream, 202, "{\"accepted\":true}");
                } else {
                    respond(stream, 500, "{\"error\":\"store write failed\"}");
                }
            }
            Err(_) => respond(stream, 400, "{\"error\":\"invalid payload\"}"),
        },
        ("POST", "/v1/delete") => match parse_delete_json(&body) {
            Ok(id) => {
                let mut store = lock(&shared.store);
                let removed = store.delete(&id, day);
                if persist(&store) {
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

/// Load the store at startup. Missing file = fresh empty store; any
/// other read error (unreadable, invalid UTF-8, ...) or a corrupt store
/// refuses startup, because starting empty would let the next accepted
/// payload overwrite the existing records. The startup retention purge
/// is persisted before serving, and a persistence failure also refuses
/// startup rather than claiming retention cleanup happened.
fn load_store(path: &Path, retention_days: u64, day: u64) -> Result<Store, String> {
    let mut store = match std::fs::read_to_string(path) {
        Ok(text) => Store::from_lines(&text, retention_days)
            .map_err(|e| format!("refusing to start with corrupt store: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Store::new(retention_days),
        Err(e) => {
            return Err(format!(
                "refusing to start: cannot read existing store {}: {e}",
                path.display()
            ))
        }
    };
    if store.purge(day) > 0 {
        write_private(path, store.to_lines().as_bytes()).map_err(|e| {
            format!("refusing to start: cannot persist startup retention purge: {e}")
        })?;
    }
    Ok(store)
}

/// Retention enforcement independent of traffic: records must expire on
/// schedule even while the receiver is idle or serving only /healthz,
/// not only when the next payload happens to be ingested.
struct RetentionSchedule {
    last_purged_day: u64,
    last_attempt: Option<Instant>,
}

impl RetentionSchedule {
    fn new(day: u64) -> Self {
        Self {
            last_purged_day: day,
            last_attempt: None,
        }
    }

    /// Purge+persist when the day has rolled over since the last purge.
    /// A failed persist is logged and retried (throttled), never silently
    /// treated as cleaned up.
    fn maybe_purge(&mut self, store: &mut Store, store_path: &Option<PathBuf>, day: u64) {
        if day == self.last_purged_day {
            return;
        }
        if let Some(attempt) = self.last_attempt {
            if attempt.elapsed() < Duration::from_secs(60) {
                return;
            }
        }
        self.last_attempt = Some(Instant::now());
        if store.purge(day) > 0 {
            if let Some(path) = store_path {
                if let Err(e) = write_private(path, store.to_lines().as_bytes()) {
                    eprintln!("retention purge could not be persisted, will retry: {e}");
                    return;
                }
            }
        }
        self.last_purged_day = day;
    }

    /// True while a day rollover still owes a successful purge.
    fn purge_pending(&self, day: u64) -> bool {
        day != self.last_purged_day
    }
}

/// How long the retention thread sleeps between schedule checks.
/// A pending purge (failed persist) retries on the same 60s throttle
/// `maybe_purge` enforces. Otherwise sleep until the next UTC day
/// boundary, capped at an hour so a forward wall-clock jump delays
/// the purge by at most that cap instead of a full day. This replaces
/// checking on every 200ms accept poll: the purge still runs at the
/// day rollover while idle, without quantizing connection accepts.
fn retention_check_delay(epoch_secs: u64, purge_pending: bool) -> Duration {
    if purge_pending {
        return Duration::from_secs(60);
    }
    let to_boundary = 86_400 - (epoch_secs % 86_400);
    Duration::from_secs(to_boundary.min(3_600))
}

fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn main() -> ExitCode {
    let opts = match parse_opts() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let store = match &opts.store {
        Some(path) => match load_store(path, opts.retention_days, today()) {
            Ok(store) => store,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        },
        None => Store::new(opts.retention_days),
    };
    // Parse before printing: the log line shows the parsed address,
    // never the raw --listen string (CodeQL rust/log-injection).
    let listen_addr: SocketAddr = match opts.listen.parse() {
        Ok(addr) => addr,
        Err(_) => {
            eprintln!("listen: expected an IP:port address");
            return ExitCode::FAILURE;
        }
    };
    let listener = match TcpListener::bind(listen_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("listen {listen_addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "oxidation-telemetry-receiver listening on {listen_addr} (retention {}d, per-id {}/day, global {}/day; peer addresses are not logged)",
        opts.retention_days, opts.per_id_per_day, opts.global_per_day
    );
    let shared = Arc::new(Shared {
        store: Mutex::new(store),
        limiter: Mutex::new(RateLimiter::new(opts.per_id_per_day, opts.global_per_day)),
        store_path: opts.store,
        active: AtomicUsize::new(0),
    });
    serve(&listener, &shared);
    ExitCode::SUCCESS
}

/// Accept loop: one thread per connection (bounded). Blocking accept,
/// so a connection is served as soon as it arrives instead of up to a
/// 200ms poll later (host harness, BITSoc, idle healthz connect-to-
/// response: median 90.52ms, p95 193.00ms, n=51 before this change).
/// The retention schedule that used to ride the accept poll runs on
/// its own thread (see `retention_check_delay`), so records still
/// expire at the day rollover while idle. There is no in-process
/// shutdown path to preserve: the receiver stops by process signal,
/// which blocking accept does not impede. Peer addresses are never
/// read or logged.
fn serve(listener: &TcpListener, shared: &Arc<Shared>) {
    let retention_shared = Arc::clone(shared);
    std::thread::spawn(move || {
        let mut retention = RetentionSchedule::new(today());
        loop {
            let day = today();
            {
                let mut store = lock(&retention_shared.store);
                retention.maybe_purge(&mut store, &retention_shared.store_path, day);
            }
            std::thread::sleep(retention_check_delay(
                epoch_secs(),
                retention.purge_pending(day),
            ));
        }
    });
    // Blocking accept even if a caller left the listener non-blocking.
    let _ = listener.set_nonblocking(false);
    loop {
        match listener.accept() {
            // Peer address is deliberately never read, logged, or stored.
            Ok((mut stream, _peer)) => {
                if shared.active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    shared.active.fetch_sub(1, Ordering::SeqCst);
                    respond(&mut stream, 429, "{\"error\":\"too many connections\"}");
                    continue;
                }
                let shared = Arc::clone(shared);
                std::thread::spawn(move || {
                    // Accepted sockets may inherit non-blocking mode on
                    // some platforms; handle() expects blocking reads.
                    let _ = stream.set_nonblocking(false);
                    handle(&mut stream, &shared);
                    shared.active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // EMFILE/ENFILE and friends return at once from a blocking
            // accept too; back off instead of spinning (same 100ms
            // anti-spin the agent/web accept loops use). The old loop
            // spun on these errors with no sleep at all.
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxidation_telemetry::{Payload, UpdateSuccess};

    fn payload() -> Payload {
        Payload::new(
            "0123456789abcdef0123456789abcdef",
            "10.0",
            "x86_64",
            UpdateSuccess::Yes,
            "vm-medium",
        )
        .unwrap()
    }

    fn temp_store(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "oxidation-telemetry-receiver-test-{}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn slow_client_does_not_block_other_connections() {
        // Regression: the synchronous accept loop let one stalled
        // connection time out every queued POST (public ingest timeout).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Shared {
            store: Mutex::new(Store::new(90)),
            limiter: Mutex::new(RateLimiter::new(4, 100)),
            store_path: None,
            active: AtomicUsize::new(0),
        });
        let server = Arc::clone(&shared);
        std::thread::spawn(move || serve(&listener, &server));
        // Stalled client: partial headers, then silence.
        let mut slow = std::net::TcpStream::connect(addr).unwrap();
        slow.write_all(b"POST /v1/telemetry HTTP/1.1\r\n").unwrap();
        // A second connection must still be answered promptly.
        let mut fast = std::net::TcpStream::connect(addr).unwrap();
        fast.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        fast.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        fast.read_to_string(&mut resp).unwrap();
        // Static message on purpose: resp is network input, and echoing
        // it into a log/assert is the log-injection shape CodeQL flags
        // (rust/log-injection, the one open CodeQL alert 2026-12-24).
        let healthz_ok = resp.contains("200");
        assert!(healthz_ok, "healthz did not return 200");
        drop(slow);
    }

    #[test]
    fn remaining_budget_is_absolute_not_per_read() {
        let deadline = Instant::now() + Duration::from_millis(50);
        let first = remaining_budget(deadline).unwrap();
        assert!(first <= Duration::from_millis(50));
        std::thread::sleep(Duration::from_millis(60));
        assert!(remaining_budget(deadline).is_none(), "spent budget rejects");
        // A generous deadline is still capped per read.
        assert_eq!(
            remaining_budget(Instant::now() + REQUEST_DEADLINE).unwrap(),
            PER_READ_TIMEOUT
        );
    }

    #[test]
    fn load_store_missing_is_empty_unreadable_or_corrupt_refuses() {
        let path = temp_store("missing");
        let _ = std::fs::remove_file(&path);
        assert!(load_store(&path, 90, 100).unwrap().records.is_empty());

        // Invalid UTF-8: an existing store that cannot be read must not
        // be treated as empty (the next write would destroy it).
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        assert!(load_store(&path, 90, 100).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), [0xff, 0xfe, 0x00]);

        std::fs::write(&path, "not a store\n").unwrap();
        assert!(load_store(&path, 90, 100).is_err());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn load_store_persists_startup_retention_purge() {
        let path = temp_store("purge");
        let mut store = Store::new(90);
        store.ingest(payload(), 10);
        std::fs::write(&path, store.to_lines()).unwrap();
        let loaded = load_store(&path, 90, 10 + 90).unwrap();
        assert!(loaded.records.is_empty());
        // Expired record is gone from disk too, not only from memory.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn retention_schedule_purges_while_idle_and_persists() {
        let path = temp_store("idle");
        let mut store = Store::new(90);
        store.ingest(payload(), 100);
        std::fs::write(&path, store.to_lines()).unwrap();
        let mut schedule = RetentionSchedule::new(100);
        // Same day: nothing to do. Day rollover past retention with no
        // ingestion at all: purge runs and is persisted.
        schedule.maybe_purge(&mut store, &Some(path.clone()), 100);
        assert_eq!(store.records.len(), 1);
        schedule.maybe_purge(&mut store, &Some(path.clone()), 100 + 90);
        assert!(store.records.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn retention_check_delay_wakes_at_rollover_and_retries_pending() {
        let day = 86_400 * 100;
        // Pending purge retries on the 60s throttle, whenever it is.
        assert_eq!(retention_check_delay(day, true), Duration::from_secs(60));
        assert_eq!(
            retention_check_delay(day + 86_399, true),
            Duration::from_secs(60)
        );
        // Settled schedule sleeps to the boundary, capped at an hour
        // so a forward clock jump cannot defer the purge a full day.
        assert_eq!(
            retention_check_delay(day + 3_600, false),
            Duration::from_secs(3_600)
        );
        assert_eq!(
            retention_check_delay(day + 86_300, false),
            Duration::from_secs(100)
        );
        assert_eq!(
            retention_check_delay(day + 86_399, false),
            Duration::from_secs(1)
        );
        // Pending state tracks the last successful purge day.
        let schedule = RetentionSchedule::new(100);
        assert!(!schedule.purge_pending(100));
        assert!(schedule.purge_pending(101));
    }

    #[test]
    fn idle_accept_is_not_quantized_to_a_poll() {
        // Regression: non-blocking accept + flat 200ms WouldBlock sleep
        // delayed an idle connection's response by up to 200ms
        // (median ~90ms on the BITSoc host harness).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Shared {
            store: Mutex::new(Store::new(90)),
            limiter: Mutex::new(RateLimiter::new(4, 100)),
            store_path: None,
            active: AtomicUsize::new(0),
        });
        let server = Arc::clone(&shared);
        std::thread::spawn(move || serve(&listener, &server));
        let mut samples = Vec::new();
        for i in 0..5 {
            // Idle past the old poll interval, at a shifting phase.
            std::thread::sleep(Duration::from_millis(210 + i * 37));
            let started = Instant::now();
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).unwrap();
            assert!(resp.contains("200"), "healthz did not return 200");
            samples.push(started.elapsed());
        }
        samples.sort();
        let median = samples[samples.len() / 2];
        assert!(
            median < Duration::from_millis(25),
            "idle accept median {median:?} still looks poll-quantized"
        );
    }
}
