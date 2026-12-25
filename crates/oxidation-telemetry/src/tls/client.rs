use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};
use sha2::{Digest, Sha256};

use super::{invalid, PinVerifier, TlsEndpoint, TlsPolicy};
use crate::{Error, Result};

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: u64 = 4096;
/// Whole-exchange bound so a drip-feeding peer cannot stall the client
/// past per-operation timeouts. DNS resolution itself is unbounded.
const OVERALL_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_ADDRESSES: usize = 4;

pub(super) fn post(
    endpoint: &TlsEndpoint,
    path: &str,
    body: &str,
    policy: &TlsPolicy,
    roots: Option<&RootCertStore>,
) -> Result<u16> {
    let name = ServerName::try_from(endpoint.host().to_owned())
        .map_err(|_| Error::Invalid("invalid TLS server name".into()))?;
    let roots = roots.cloned().unwrap_or_else(|| {
        let mut store = RootCertStore::empty();
        store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        store
    });
    if roots.is_empty() {
        return invalid("TLS root store contains no usable certificates");
    }

    // ring is deliberate (small, no cmake/aws-lc); rustls deprecates it
    // only for lacking post-quantum key exchange, accepted for telemetry.
    #[allow(deprecated)]
    let provider = Arc::new(ring::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|err| {
            Error::Invalid(format!("could not build TLS certificate verifier: {err}"))
        })?;
    let verifier = PinnedVerifier {
        inner,
        pins: (!policy.pins.is_empty()).then(|| PinVerifier::new(policy.pins.clone())),
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| Error::Invalid(format!("could not configure TLS versions: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut conn = ClientConnection::new(Arc::new(config), name)
        .map_err(|err| Error::Invalid(format!("could not create TLS client: {err}")))?;
    let deadline = Instant::now() + OVERALL_TIMEOUT;
    let socket = connect(endpoint, deadline)?;
    // Every underlying socket read/write (handshake, request, response,
    // close_notify) goes through DeadlineStream, which re-arms the socket
    // timeout from the remaining absolute budget before each operation.
    // Arming once before a multi-read exchange would let a drip-feeding
    // peer reset the clock with every byte.
    let mut socket = DeadlineStream {
        inner: socket,
        deadline,
    };
    while conn.is_handshaking() {
        conn.complete_io(&mut socket)
            .map_err(|err| io_error("TLS handshake failed", err))?;
    }

    let mut stream = StreamOwned::new(conn, socket);
    let request_path = endpoint.request_path(path);
    let authority = endpoint.authority();
    let result = (|| {
        write!(
            stream,
            "POST {request_path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .and_then(|()| stream.flush())
        .map_err(|err| io_error("could not send TLS telemetry request", err))?;
        read_status(&mut stream)
    })();
    stream.conn.send_close_notify();
    // Best-effort, but still deadline-bounded via DeadlineStream::write.
    let _ = stream.conn.write_tls(&mut stream.sock);
    result
}

/// Socket wrapper enforcing one absolute deadline on every operation.
struct DeadlineStream {
    inner: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn arm(&self) -> io::Result<()> {
        set_timeouts(&self.inner, self.deadline).map_err(|err| match err {
            Error::Io(err) => err,
            other => io::Error::new(io::ErrorKind::TimedOut, other.to_string()),
        })
    }
}

impl DeadlineStream {
    /// A blocking socket whose armed timeout fires reports WouldBlock
    /// (EAGAIN) on Linux; normalise that to TimedOut for callers.
    fn normalise<T>(result: io::Result<T>) -> io::Result<T> {
        result.map_err(|err| {
            if err.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TLS telemetry exchange exceeded overall timeout",
                )
            } else {
                err
            }
        })
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        Self::normalise(self.inner.read(buf))
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm()?;
        Self::normalise(self.inner.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.arm()?;
        self.inner.flush()
    }
}

fn set_timeouts(socket: &TcpStream, deadline: Instant) -> Result<()> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS telemetry exchange exceeded overall timeout",
            ))
        })?;
    let timeout = remaining.min(TIMEOUT);
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    Ok(())
}

fn connect(endpoint: &TlsEndpoint, deadline: Instant) -> Result<TcpStream> {
    let addresses = (endpoint.host(), endpoint.port())
        .to_socket_addrs()
        .map_err(|err| io_error("could not resolve TLS telemetry endpoint", err))?;
    let mut last_error = None;
    for addr in addresses.take(MAX_ADDRESSES) {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        match TcpStream::connect_timeout(
            &addr,
            remaining.min(TIMEOUT).max(Duration::from_millis(1)),
        ) {
            Ok(socket) => {
                set_timeouts(&socket, deadline)?;
                return Ok(socket);
            }
            Err(err) => last_error = Some(err),
        }
    }
    let err = last_error
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no resolved addresses"));
    Err(io_error("could not connect to TLS telemetry endpoint", err))
}

fn io_error(context: &str, err: io::Error) -> Error {
    Error::Io(io::Error::new(err.kind(), format!("{context}: {err}")))
}

fn read_status(response: impl Read) -> Result<u16> {
    let mut line = Vec::new();
    BufReader::new(response.take(MAX_RESPONSE_BYTES))
        .read_until(b'\n', &mut line)
        .map_err(|err| io_error("could not read TLS telemetry response", err))?;
    let status = line.strip_suffix(b"\r\n").and_then(|line| {
        line.strip_prefix(b"HTTP/1.1 ")
            .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
    });
    let Some([a @ b'0'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', b' ', reason @ ..]) = status
    else {
        return invalid("malformed HTTP response status line");
    };
    if reason
        .iter()
        .any(|&byte| (byte < b' ' && byte != b'\t') || byte == 0x7f)
    {
        return invalid("malformed HTTP response status line");
    }
    let code = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
    if !(200..300).contains(&code) {
        return invalid(format!("telemetry receiver returned HTTP {code:03}"));
    }
    Ok(code)
}

#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: Option<PinVerifier>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if let Some(pins) = &self.pins {
            let hash = spki_sha256_hex(end_entity.as_ref());
            pins.verify(hash.as_deref())
                .map_err(|err| rustls::Error::General(err.to_string()))?;
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn spki_sha256_hex(cert: &[u8]) -> Option<String> {
    Some(
        Sha256::digest(leaf_spki(cert)?)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

fn leaf_spki(mut der: &[u8]) -> Option<&[u8]> {
    let (_, mut cert) = take_tlv(&mut der, 0x30)?;
    if !der.is_empty() {
        return None;
    }
    let (_, mut tbs) = take_tlv(&mut cert, 0x30)?;
    take_tlv(&mut cert, 0x30)?; // signatureAlgorithm
    take_tlv(&mut cert, 0x03)?; // signatureValue
    if !cert.is_empty() {
        return None;
    }
    if tbs.first() == Some(&0xa0) {
        take_tlv(&mut tbs, 0xa0)?; // optional explicit version
    }
    // serialNumber, signature, issuer, validity, subject
    for tag in [0x02, 0x30, 0x30, 0x30, 0x30] {
        take_tlv(&mut tbs, tag)?;
    }
    let (spki, _) = take_tlv(&mut tbs, 0x30)?;
    Some(spki)
}

/// Consume one expected DER TLV and return both its encoding and its value.
fn take_tlv<'a>(input: &mut &'a [u8], tag: u8) -> Option<(&'a [u8], &'a [u8])> {
    let rest = input.strip_prefix(&[tag])?;
    let (&first, rest) = rest.split_first()?;
    let (len, value) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > std::mem::size_of::<usize>() {
            return None;
        }
        let (encoded, value) = rest.split_at_checked(count)?;
        if encoded[0] == 0 {
            return None;
        }
        let len = encoded
            .iter()
            .fold(0_usize, |len, &byte| (len << 8) | usize::from(byte));
        if len < 128 {
            return None;
        }
        (len, value)
    };
    let (value, rest) = value.split_at_checked(len)?;
    let encoded = &input[..input.len() - rest.len()];
    *input = rest;
    Some((encoded, value))
}

#[cfg(test)]
mod tests;
