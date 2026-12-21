//! TLS transport design + client stub for opt-in telemetry.
//!
//! Status: design/stub only. This module performs **no network I/O**.
//! `TlsTransport::post` validates the endpoint and policy, then fails
//! closed with an explicit "not wired yet" error rather than ever
//! falling back to plaintext. Nothing here is referenced by the image,
//! installer, first-boot, or any timer; telemetry stays disabled by
//! default with no default endpoint (see `docs/telemetry.md`).
//!
//! Production wiring (separate review) is expected to fill in the
//! handshake behind this same API with rustls: TLS 1.2 floor (1.3
//! preferred), SNI + hostname verification against system roots,
//! ALPN `http/1.1`, no client certificates, no redirects, no retries,
//! 5s connect/read/write timeouts, 4 KiB response cap, and SPKI
//! pinning via [`PinVerifier`] when pins are configured.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{Error, Result, Transport};

pub const DEFAULT_HTTPS_PORT: u16 = 443;
pub const MAX_ENDPOINT_BYTES: usize = 512;
pub const MAX_PINS: usize = 4;
/// SHA-256 hex length. Pins are hex, matching the crate's install-id
/// style, so config stays copy-pasteable without a base64 dependency.
pub const PIN_HEX_LEN: usize = 64;

fn invalid<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Invalid(m.into()))
}

// ---------------------------------------------------------------- endpoint

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    Dns,
    Ipv4,
    Ipv6,
}

/// A strictly validated `https://` endpoint. Construction is the only
/// way in, so a `TlsEndpoint` value is proof the checks below passed:
/// https scheme only, no userinfo/query/fragment, ASCII DNS name
/// (punycode pre-encoded) or IP literal, sane port and base path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsEndpoint {
    host: String,
    host_kind: HostKind,
    port: u16,
    base_path: String,
}

impl TlsEndpoint {
    pub fn parse(endpoint: &str) -> Result<Self> {
        if endpoint.is_empty() || endpoint.len() > MAX_ENDPOINT_BYTES {
            return invalid("endpoint is empty or too long");
        }
        if !endpoint.is_ascii()
            || endpoint
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return invalid("endpoint must be printable ASCII (punycode for IDN)");
        }
        // https only on the TLS path. Plain http stays loopback-only in
        // `validate_endpoint`/`HttpTransport` and is never upgraded or
        // downgraded implicitly.
        let Some(rest) = endpoint.strip_prefix("https://") else {
            return invalid("tls endpoint must start with https://");
        };
        if rest.contains(['@', '?', '#', '\\']) {
            return invalid("endpoint must not contain userinfo, query, or fragment");
        }
        let (authority, base_path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return invalid("endpoint host is empty");
        }
        validate_base_path(base_path)?;
        let (host, host_kind, port) = parse_authority(authority)?;
        Ok(Self {
            host,
            host_kind,
            port,
            base_path: base_path.to_owned(),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn host_kind(&self) -> HostKind {
        self.host_kind
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    /// SNI / hostname-verification name. IP literals get no SNI; the
    /// certificate must then carry the IP as a SAN.
    pub fn sni(&self) -> Option<&str> {
        match self.host_kind {
            HostKind::Dns => Some(&self.host),
            HostKind::Ipv4 | HostKind::Ipv6 => None,
        }
    }

    /// HTTP `Host` authority: brackets for IPv6, port only when
    /// non-default.
    pub fn authority(&self) -> String {
        let host = match self.host_kind {
            HostKind::Ipv6 => format!("[{}]", self.host),
            HostKind::Dns | HostKind::Ipv4 => self.host.clone(),
        };
        if self.port == DEFAULT_HTTPS_PORT {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Join the configured base path with a fixed API path such as
    /// `/v1/telemetry`. API paths are crate constants, never user input.
    pub fn request_path(&self, api_path: &str) -> String {
        format!("{}{api_path}", self.base_path)
    }
}

fn parse_authority(authority: &str) -> Result<(String, HostKind, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        // Bracketed IPv6 literal, optionally :port.
        let Some((inside, tail)) = rest.split_once(']') else {
            return invalid("unterminated IPv6 literal");
        };
        let addr: Ipv6Addr = inside
            .parse()
            .map_err(|_| Error::Invalid("invalid IPv6 literal".into()))?;
        let port = parse_port_tail(tail)?;
        return Ok((addr.to_string(), HostKind::Ipv6, port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, parse_port(p)?),
        None => (authority, DEFAULT_HTTPS_PORT),
    };
    if host.is_empty() {
        return invalid("endpoint host is empty");
    }
    if let Ok(addr) = host.parse::<Ipv4Addr>() {
        return Ok((addr.to_string(), HostKind::Ipv4, port));
    }
    // All-numeric dotted forms that are not valid IPv4 (e.g. 999.1.1.1,
    // 127.1) must not slip through as DNS names.
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return invalid("invalid IPv4 literal");
    }
    validate_dns_name(host)?;
    Ok((host.to_ascii_lowercase(), HostKind::Dns, port))
}

fn parse_port_tail(tail: &str) -> Result<u16> {
    match tail.strip_prefix(':') {
        Some(p) => parse_port(p),
        None if tail.is_empty() => Ok(DEFAULT_HTTPS_PORT),
        None => invalid("unexpected data after IPv6 literal"),
    }
}

fn parse_port(text: &str) -> Result<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return invalid("endpoint port must be numeric");
    }
    // No leading zeros: "0443" is ambiguous in some parsers.
    if text.len() > 1 && text.starts_with('0') {
        return invalid("endpoint port must not have leading zeros");
    }
    match text.parse::<u16>() {
        Ok(0) | Err(_) => invalid("endpoint port must be 1..=65535"),
        Ok(p) => Ok(p),
    }
}

fn validate_dns_name(host: &str) -> Result<()> {
    if host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return invalid("invalid DNS name");
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return invalid("invalid DNS label length");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return invalid("DNS label must not start or end with a hyphen");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return invalid("DNS label has invalid characters");
        }
    }
    Ok(())
}

fn validate_base_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    if path == "/" || path.ends_with('/') {
        return invalid("endpoint base path must not be / or end with /");
    }
    for segment in path.split('/').skip(1) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return invalid("endpoint base path has an empty or dot segment");
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~'))
        {
            return invalid("endpoint base path has invalid characters");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- pinning

/// One SPKI pin: lowercase hex SHA-256 of the certificate's
/// SubjectPublicKeyInfo. Pinning the SPKI (not the whole cert) lets a
/// receiver renew its certificate with the same key without breaking
/// clients; rotating the key requires publishing the next pin first.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpkiPin(String);

impl SpkiPin {
    pub fn parse(text: &str) -> Result<Self> {
        let pin = text.trim().to_ascii_lowercase();
        if pin.len() != PIN_HEX_LEN || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return invalid("tls pin must be 64 hex chars (SHA-256 of SPKI)");
        }
        Ok(Self(pin))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Configured pins. Empty means "system roots + hostname verification
/// only" (the self-hosted default). Non-empty means fail-closed:
/// the presented SPKI must match one pin, on top of normal chain and
/// hostname verification — pinning never replaces either.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinSet {
    pins: Vec<SpkiPin>,
}

impl PinSet {
    pub fn new(pins: Vec<SpkiPin>) -> Result<Self> {
        if pins.len() > MAX_PINS {
            return invalid("too many tls pins (max 4: current, backup, next, spare)");
        }
        let mut seen: Vec<&str> = Vec::new();
        for pin in &pins {
            if seen.contains(&pin.as_str()) {
                return invalid("duplicate tls pin");
            }
            seen.push(pin.as_str());
        }
        Ok(Self { pins })
    }

    /// Parse the proposed config value: comma-separated hex pins,
    /// e.g. `tls_pins=<hex>,<hex>`. Empty value means no pinning.
    pub fn parse_config_value(value: &str) -> Result<Self> {
        if value.trim().is_empty() {
            return Ok(Self::default());
        }
        let pins = value
            .split(',')
            .map(SpkiPin::parse)
            .collect::<Result<Vec<_>>>()?;
        Self::new(pins)
    }

    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    pub fn len(&self) -> usize {
        self.pins.len()
    }

    /// Serialize back to the `tls_pins=` config value (empty = no pinning).
    pub fn to_config_value(&self) -> String {
        self.pins
            .iter()
            .map(SpkiPin::as_str)
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn contains(&self, spki_sha256_hex: &str) -> bool {
        let candidate = spki_sha256_hex.trim().to_ascii_lowercase();
        self.pins.iter().any(|p| p.as_str() == candidate)
    }

    /// A single pin bricks the client on key rotation, so sending
    /// requires a backup pin unless the operator explicitly accepts
    /// that risk in policy.
    pub fn check_rotation_safety(&self, allow_single_pin: bool) -> Result<()> {
        if self.pins.len() == 1 && !allow_single_pin {
            return invalid(
                "tls pinning requires at least 2 pins (current + backup) \
                 so key rotation cannot brick telemetry",
            );
        }
        Ok(())
    }
}

/// Pure pin-check logic, separated from any TLS stack so it is unit
/// testable now and reusable as the rustls verifier hook later.
/// Chain building and hostname verification happen before this is
/// consulted; a pin match never rescues an invalid chain.
#[derive(Debug, Clone, Default)]
pub struct PinVerifier {
    pins: PinSet,
}

impl PinVerifier {
    pub fn new(pins: PinSet) -> Self {
        Self { pins }
    }

    /// `presented_spki_sha256_hex` is `None` when the stack could not
    /// extract an SPKI — with pins configured that fails closed.
    pub fn verify(&self, presented_spki_sha256_hex: Option<&str>) -> Result<()> {
        if self.pins.is_empty() {
            return Ok(());
        }
        match presented_spki_sha256_hex {
            Some(hex) if self.pins.contains(hex) => Ok(()),
            Some(_) => invalid("tls pin mismatch; refusing to send"),
            None => invalid("tls pin configured but no SPKI presented; refusing to send"),
        }
    }
}

// ---------------------------------------------------------------- policy/stub

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinTlsVersion {
    /// Floor for production. TLS 1.3 is preferred when offered;
    /// anything below 1.2 is never negotiated.
    V1_2,
}

#[derive(Debug, Clone, Default)]
pub struct TlsPolicy {
    pub pins: PinSet,
    /// Explicit operator opt-in to the bricking risk of one pin.
    pub allow_single_pin: bool,
}

impl TlsPolicy {
    pub fn validate_for_send(&self) -> Result<()> {
        self.pins.check_rotation_safety(self.allow_single_pin)
    }

    pub fn min_version(&self) -> MinTlsVersion {
        MinTlsVersion::V1_2
    }
}

/// Which transport an endpoint selects. Selection is explicit so an
/// https endpoint can never silently route to the plaintext transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Tls,
    LoopbackHttp,
}

pub fn select_transport(endpoint: &str) -> Result<TransportKind> {
    if endpoint.starts_with("https://") {
        TlsEndpoint::parse(endpoint)?;
        return Ok(TransportKind::Tls);
    }
    // Reuse the existing gate: http is loopback-only, everything else
    // is rejected. No scheme-relative or scheme-less endpoints.
    crate::validate_endpoint(endpoint)?;
    Ok(TransportKind::LoopbackHttp)
}

/// TLS client stub. Validates endpoint + policy exactly as the real
/// transport will, then refuses: the handshake is not wired yet, and
/// refusing beats any plaintext fallback. Opt-in/disabled gating
/// stays in `send_payload`/`send_delete`, which run before this.
#[derive(Debug, Clone, Default)]
pub struct TlsTransport {
    policy: TlsPolicy,
}

impl TlsTransport {
    pub fn new(policy: TlsPolicy) -> Self {
        Self { policy }
    }
}

impl Transport for TlsTransport {
    fn post(&self, endpoint: &str, path: &str, _body: &str) -> Result<u16> {
        let parsed = TlsEndpoint::parse(endpoint)?;
        self.policy.validate_for_send()?;
        if !matches!(path, "/v1/telemetry" | "/v1/delete") {
            return invalid("unknown telemetry api path");
        }
        let _request_path = parsed.request_path(path);
        invalid(
            "tls transport is a design stub and is not wired yet; \
             refusing plaintext fallback",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PIN_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn parses_https_dns_default_port() {
        let e = TlsEndpoint::parse("https://Telemetry.Example.org").unwrap();
        assert_eq!(e.host(), "telemetry.example.org");
        assert_eq!(e.port(), 443);
        assert_eq!(e.sni(), Some("telemetry.example.org"));
        assert_eq!(e.authority(), "telemetry.example.org");
        assert_eq!(e.request_path("/v1/telemetry"), "/v1/telemetry");
    }

    #[test]
    fn parses_explicit_port_and_base_path() {
        let e = TlsEndpoint::parse("https://example.org:8443/ingest").unwrap();
        assert_eq!(e.port(), 8443);
        assert_eq!(e.authority(), "example.org:8443");
        assert_eq!(e.request_path("/v1/delete"), "/ingest/v1/delete");
    }

    #[test]
    fn parses_ip_literals_without_sni() {
        let v4 = TlsEndpoint::parse("https://192.0.2.10").unwrap();
        assert_eq!(v4.host_kind(), HostKind::Ipv4);
        assert_eq!(v4.sni(), None);
        let v6 = TlsEndpoint::parse("https://[2001:db8::1]:8443").unwrap();
        assert_eq!(v6.host_kind(), HostKind::Ipv6);
        assert_eq!(v6.sni(), None);
        assert_eq!(v6.authority(), "[2001:db8::1]:8443");
    }

    #[test]
    fn rejects_non_https_and_malformed_endpoints() {
        for bad in [
            "http://telemetry.example.org",
            "http://127.0.0.1:8797",
            "ftp://telemetry.example.org",
            "telemetry.example.org",
            "https://",
            "https:///path",
            "https://user@telemetry.example.org",
            "https://telemetry.example.org?x=1",
            "https://telemetry.example.org#frag",
            "https://telemetry.example.org:0",
            "https://telemetry.example.org:0443",
            "https://telemetry.example.org:99999",
            "https://telemetry_example.org",
            "https://-bad.example.org",
            "https://bad-.example.org",
            "https://999.1.1.1",
            "https://127.1",
            "https://example.org/",
            "https://example.org//ingest",
            "https://example.org/../ingest",
            "https://example.org/ingest/",
            "https://exa mple.org",
        ] {
            assert!(TlsEndpoint::parse(bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn pin_parsing_and_config_value() {
        assert!(SpkiPin::parse(PIN_A).is_ok());
        assert!(SpkiPin::parse(&PIN_A.to_uppercase()).is_ok());
        assert!(SpkiPin::parse("abcd").is_err());
        assert!(SpkiPin::parse(&"g".repeat(64)).is_err());
        let set = PinSet::parse_config_value(&format!("{PIN_A},{PIN_B}")).unwrap();
        assert!(set.contains(PIN_A));
        assert!(PinSet::parse_config_value("").unwrap().is_empty());
        assert!(PinSet::parse_config_value(&format!("{PIN_A},{PIN_A}")).is_err());
    }

    #[test]
    fn pin_verifier_fails_closed() {
        let unpinned = PinVerifier::new(PinSet::default());
        assert!(unpinned.verify(None).is_ok());
        let pinned =
            PinVerifier::new(PinSet::parse_config_value(&format!("{PIN_A},{PIN_B}")).unwrap());
        assert!(pinned.verify(Some(PIN_B)).is_ok());
        assert!(pinned.verify(Some(&"c".repeat(64))).is_err());
        assert!(pinned.verify(None).is_err());
    }

    #[test]
    fn single_pin_requires_explicit_override() {
        let one = PinSet::parse_config_value(PIN_A).unwrap();
        assert!(one.check_rotation_safety(false).is_err());
        assert!(one.check_rotation_safety(true).is_ok());
        let two = PinSet::parse_config_value(&format!("{PIN_A},{PIN_B}")).unwrap();
        assert!(two.check_rotation_safety(false).is_ok());
    }

    #[test]
    fn stub_validates_then_refuses_without_network() {
        let t = TlsTransport::default();
        // Valid https: explicit not-wired refusal, never plaintext.
        let err = t
            .post("https://telemetry.example.org", "/v1/telemetry", "{}")
            .unwrap_err();
        assert!(err.to_string().contains("not wired"));
        // http (even loopback) never enters the TLS transport.
        assert!(t
            .post("http://127.0.0.1:8797", "/v1/telemetry", "{}")
            .is_err());
        assert!(t
            .post("https://telemetry.example.org", "/v1/other", "{}")
            .is_err());
    }

    #[test]
    fn transport_selection_is_explicit() {
        assert_eq!(
            select_transport("https://telemetry.example.org").unwrap(),
            TransportKind::Tls
        );
        assert_eq!(
            select_transport("http://127.0.0.1:8797").unwrap(),
            TransportKind::LoopbackHttp
        );
        assert!(select_transport("http://telemetry.example.org").is_err());
        assert!(select_transport("https://user@example.org").is_err());
    }
}
