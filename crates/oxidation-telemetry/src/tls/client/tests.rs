use std::net::TcpListener;
use std::thread;
use std::time::Instant;

use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, ServerConnection};

use super::*;
use crate::tls::{PinSet, TlsTransport};
use crate::Transport;

const PIN_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PIN_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BODY: &str = r#"{"schema":1}"#;

fn synthetic_cert(version: bool) -> Vec<u8> {
    let mut tbs = Vec::new();
    if version {
        tbs.extend([0xa0, 3, 0x02, 1, 2]);
    }
    // serial, signature, issuer, validity, subject, SPKI
    tbs.extend([
        2, 1, 1, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 3, 3, 1, 0,
    ]);
    let mut cert = vec![0x30, (tbs.len() + 7) as u8, 0x30, tbs.len() as u8];
    cert.extend(tbs);
    cert.extend([0x30, 0, 3, 1, 0]);
    cert
}

#[test]
fn extracts_full_spki_tlv_with_or_without_version() {
    for version in [true, false] {
        assert_eq!(
            leaf_spki(&synthetic_cert(version)),
            Some([0x30, 3, 3, 1, 0].as_slice())
        );
    }
    let mut long = vec![0x30, 0x81, 128];
    long.extend([0; 128]);
    let (encoded, value) = take_tlv(&mut long.as_slice(), 0x30).unwrap();
    assert_eq!(encoded, long);
    assert_eq!(value.len(), 128);
}

#[test]
fn rejects_malformed_der() {
    let cert = synthetic_cert(true);
    for end in 0..cert.len() {
        assert!(leaf_spki(&cert[..end]).is_none());
    }
    let mut trailing = cert.clone();
    trailing.push(0);
    assert!(leaf_spki(&trailing).is_none());
    let mut wrong_spki_tag = cert;
    wrong_spki_tag[20] = 0x31;
    assert!(leaf_spki(&wrong_spki_tag).is_none());
    for len in [
        &[0x80, 0, 0][..], // indefinite
        &[0x81],           // truncated length
        &[0x81, 0x01, 0],  // non-minimal length
        &[0x82, 0, 0x80],  // leading zero
        &[0x81, 0xff],     // length exceeds input
        &[0x89, 0xff],     // length exceeds usize width
    ] {
        assert!(take_tlv(&mut [&[0x30], len].concat().as_slice(), 0x30).is_none());
    }
}

#[test]
fn rejects_invalid_requests_before_network() {
    let t = TlsTransport::with_roots(TlsPolicy::default(), RootCertStore::empty());
    let endpoint = "https://unresolvable.invalid";
    let too_big = "x".repeat(1025);
    for (url, path, body, message) in [
        (
            "http://unresolvable.invalid",
            "/v1/telemetry",
            BODY,
            "https://",
        ),
        (endpoint, "/v1/other", BODY, "unknown telemetry api path"),
        (endpoint, "/v1/telemetry", &too_big, "exceeds 1024 bytes"),
    ] {
        let err = t.post(url, path, body).unwrap_err();
        assert!(
            matches!(&err, Error::Invalid(text) if text.contains(message)),
            "{err}"
        );
    }
    let err = t.post(endpoint, "/v1/telemetry", BODY).unwrap_err();
    assert!(matches!(&err, Error::Invalid(text) if text.contains("no usable certificates")));
    let t = TlsTransport::with_roots(
        TlsPolicy {
            pins: PinSet::parse_config_value(PIN_A).unwrap(),
            allow_single_pin: false,
        },
        RootCertStore::empty(),
    );
    let err = t.post(endpoint, "/v1/telemetry", BODY).unwrap_err();
    assert!(matches!(&err, Error::Invalid(text) if text.contains("at least 2 pins")));
}

#[test]
fn parses_only_complete_http_status_lines_and_reports_redirects() {
    assert_eq!(read_status(&b"HTTP/1.0 204 \r\n"[..]).unwrap(), 204);
    assert!(
        read_status(&b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\n\r\n"[..])
            .unwrap_err()
            .to_string()
            .contains("302")
    );
    for bad in [
        &b"HTTP/2 202 Accepted\r\n"[..],
        &b"HTTP/1.1 2020 Accepted\r\n"[..],
        &b"HTTP/1.1 20 Accepted\r\n"[..],
        &b"HTTP/1.1 202 Accepted\n"[..],
        &b"HTTP/1.1 202 Bad\x00reason\r\n"[..],
    ] {
        assert!(read_status(bad)
            .unwrap_err()
            .to_string()
            .contains("malformed"));
    }
    let oversized = format!(
        "HTTP/1.1 202 {}\r\n",
        "x".repeat(MAX_RESPONSE_BYTES as usize)
    );
    assert!(read_status(oversized.as_bytes()).is_err());
}

#[test]
fn loopback_https_sends_with_matching_pin() {
    assert_eq!(
        round_trip(|pin| format!("{pin},{PIN_B}"), true).unwrap(),
        202
    );
}

#[test]
fn loopback_https_rejects_wrong_pins_before_sending() {
    let err = round_trip(|_| format!("{PIN_A},{PIN_B}"), false).unwrap_err();
    assert!(err.to_string().contains("tls pin mismatch"), "{err}");
}

#[test]
fn loopback_https_sends_without_pins() {
    assert_eq!(round_trip(|_| String::new(), true).unwrap(), 202);
}

#[allow(deprecated)] // ring provider, as in client
fn round_trip(pins: impl FnOnce(&str) -> String, expect_request: bool) -> Result<u16> {
    let signing_key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
        .unwrap()
        .self_signed(&signing_key)
        .unwrap();
    let cert = cert.der().clone();
    let hash = spki_sha256_hex(cert.as_ref()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let transport = TlsTransport::with_roots(
        TlsPolicy {
            pins: PinSet::parse_config_value(&pins(&hash)).unwrap(),
            allow_single_pin: false,
        },
        roots,
    );

    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TIMEOUT;
        let socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "no loopback TLS connection");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("loopback accept failed: {err}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.set_write_timeout(Some(TIMEOUT)).unwrap();
        let conn = ServerConnection::new(Arc::new(config)).unwrap();
        let mut stream = StreamOwned::new(conn, socket);

        if expect_request {
            let expected = format!(
                "POST /v1/telemetry HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                BODY.len(),
            );
            let mut request = vec![0; expected.len()];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(request, expected.as_bytes());
            assert_eq!(stream.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
            stream
                .write_all(
                    b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            stream.conn.send_close_notify();
            stream.flush().unwrap();
        } else {
            let outcome = stream.read(&mut [0]);
            assert!(
                matches!(outcome, Err(ref err) if matches!(err.kind(), io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof))
                    || matches!(outcome, Ok(0)),
                "expected no HTTP request, got {outcome:?}"
            );
        }
    });

    let result = transport.post(&format!("https://{addr}"), "/v1/telemetry", BODY);
    server.join().unwrap();
    result
}

#[test]
fn deadline_stream_bounds_drip_feeding_peer() {
    use std::io::Write as _;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        // One byte every 100 ms: each individual read succeeds well
        // inside a 5 s per-read timeout, forever.
        for _ in 0..50 {
            if socket.write_all(b"x").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let socket = TcpStream::connect(addr).unwrap();
    let mut stream = DeadlineStream {
        inner: socket,
        deadline: Instant::now() + Duration::from_millis(350),
    };
    let started = Instant::now();
    let mut buf = [0u8; 64];
    let err = stream.read_exact(&mut buf).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "absolute deadline must cut the drip feed, took {:?}",
        started.elapsed()
    );
    drop(stream);
    server.join().unwrap();

    // An already-spent deadline fails before touching the socket.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut stream = DeadlineStream {
        inner: socket,
        deadline: Instant::now() - Duration::from_secs(1),
    };
    assert_eq!(
        stream.read(&mut [0u8; 1]).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}
