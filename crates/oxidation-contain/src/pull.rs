//! OCI image pull + keyless cosign verify-before-unpack glue.
//!
//! Alpha rules (docs/pure-containers.md): verify by digest,
//! identity pinned to the expected workflow/repo, verify
//! **before** fetching/unpacking layers, refuse on failure.
//! Unsigned images only with an explicit allow-unsigned opt-in,
//! never silently. This module is the orchestration core:
//! reference parsing, registry manifest/index fetch over an
//! [`HttpTransport`], anonymous Bearer token flow, redirect
//! handling, platform selection, cosign invocation contract, and
//! content-addressed blob storage with size + SHA-256
//! verification of every config/layer.
//!
//! Zero-dependency on purpose (in-tree SHA-256 + bounded JSON):
//! the real HTTPS transport (rustls, same pins as
//! oxidation-telemetry) is behind the `https` feature, and the
//! cosign CLI invocation is behind a [`CommandRunner`] so tests
//! assert the exact argv without a cosign binary. Honest gap:
//! shipped Pure must not depend on the Go cosign CLI; the
//! contract here is the interface a `sigstore`-crate verifier
//! has to satisfy, and cosign CLI is donor/dev proof only.
//! Unpacking layers is the `unpack` module's job, not this
//! one's: pull stops at verified blobs in the store.

use std::path::{Path, PathBuf};

use crate::json::{self, Value};
use crate::sha256;

pub const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";

const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

// --- image reference -------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reference {
    Tag(String),
    Digest(String), // sha256:<64 lower hex>
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageRef {
    /// e.g. docker.io, ghcr.io, localhost:5000
    pub registry: String,
    /// e.g. library/busybox, chrispan0/oxidation
    pub repository: String,
    pub reference: Reference,
}

impl ImageRef {
    /// Parse `busybox`, `busybox:1.36`, `docker.io/library/busybox`,
    /// `ghcr.io/chrispan0/oxidation:latest`,
    /// `ghcr.io/chrispan0/oxidation@sha256:<hex>`. No scheme, no
    /// credentials, no uppercase repository: ambiguous input is an
    /// error, never a guess.
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if input.is_empty()
            || input.contains("://")
            || input.contains(char::is_whitespace)
            || input.contains('@') && input.matches('@').count() > 1
        {
            return Err(format!("invalid image reference: {input:?}"));
        }
        let (name, reference) = if let Some((name, digest)) = input.split_once('@') {
            validate_digest(digest)?;
            (name, Reference::Digest(digest.to_string()))
        } else {
            // Tag colon only counts after the last slash (a colon
            // before it is a registry port).
            let last_slash = input.rfind('/');
            match input.rfind(':') {
                Some(colon) if last_slash.is_none_or(|s| colon > s) => {
                    let (name, tag) = input.split_at(colon);
                    let tag = &tag[1..];
                    validate_tag(tag)?;
                    (name, Reference::Tag(tag.to_string()))
                }
                _ => (input, Reference::Tag("latest".into())),
            }
        };
        let mut parts = name.split('/');
        let first = parts.next().unwrap_or("");
        let (registry, repository) =
            if first.contains('.') || first.contains(':') || first == "localhost" {
                let rest: Vec<&str> = parts.collect();
                if rest.is_empty() {
                    return Err(format!("image reference has no repository: {input:?}"));
                }
                (first.to_string(), rest.join("/"))
            } else {
                // Docker Hub shorthand.
                let repo = if name.contains('/') {
                    name.to_string()
                } else {
                    format!("library/{name}")
                };
                ("docker.io".to_string(), repo)
            };
        validate_registry(&registry)?;
        validate_repository(&repository)?;
        Ok(Self {
            registry,
            repository,
            reference,
        })
    }

    /// Host actually spoken to: Docker Hub's registry endpoint is
    /// registry-1.docker.io, not docker.io.
    pub fn registry_host(&self) -> &str {
        if self.registry == "docker.io" {
            "registry-1.docker.io"
        } else {
            &self.registry
        }
    }

    pub fn canonical(&self) -> String {
        match &self.reference {
            Reference::Tag(tag) => format!("{}/{}:{}", self.registry, self.repository, tag),
            Reference::Digest(d) => format!("{}/{}@{}", self.registry, self.repository, d),
        }
    }

    /// Reference pinned to a resolved manifest digest: the only
    /// form cosign verification is ever asked about (tags move).
    pub fn at_digest(&self, digest: &str) -> String {
        format!("{}/{}@{}", self.registry, self.repository, digest)
    }

    fn reference_str(&self) -> &str {
        match &self.reference {
            Reference::Tag(t) => t,
            Reference::Digest(d) => d,
        }
    }
}

fn validate_digest(digest: &str) -> Result<(), String> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(format!("unsupported digest (sha256 only): {digest:?}"));
    };
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(format!("malformed sha256 digest: {digest:?}"));
    }
    Ok(())
}

fn validate_tag(tag: &str) -> Result<(), String> {
    let ok = !tag.is_empty()
        && tag.len() <= 128
        && tag
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(format!("invalid tag: {tag:?}"))
    }
}

fn validate_registry(registry: &str) -> Result<(), String> {
    let (host, port) = match registry.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
        _ => (registry, None),
    };
    // A digit string is not a port: localhost:99999 (or a
    // 30-digit "port") must fail here by name, not later as an
    // opaque connect/URL error against a registry that cannot
    // exist. Port 0 is not a listenable registry either.
    if let Some(port) = port {
        match port.parse::<u32>() {
            Ok(1..=65535) => {}
            _ => return Err(format!("invalid registry port: {registry:?}")),
        }
    }
    let ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-']);
    if ok {
        Ok(())
    } else {
        Err(format!("invalid registry: {registry:?}"))
    }
}

fn validate_repository(repository: &str) -> Result<(), String> {
    let ok = !repository.is_empty()
        && repository.split('/').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
                && part
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        });
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid repository (lowercase [a-z0-9._/-] only): {repository:?}"
        ))
    }
}

// --- descriptors / manifests ----------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

fn parse_descriptor(v: &Value, what: &str) -> Result<Descriptor, String> {
    let digest = v
        .get("digest")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{what}: missing digest"))?
        .to_string();
    validate_digest(&digest).map_err(|e| format!("{what}: {e}"))?;
    let size = v
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{what}: missing/invalid size"))?;
    let media_type = v
        .get("mediaType")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Ok(Descriptor {
        media_type,
        digest,
        size,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
}

pub fn parse_manifest(body: &[u8]) -> Result<Manifest, String> {
    let v = json::parse(body).map_err(|e| format!("manifest JSON: {e}"))?;
    if v.get("schemaVersion").and_then(Value::as_u64) != Some(2) {
        return Err("manifest: schemaVersion is not 2".into());
    }
    let config = parse_descriptor(
        v.get("config").ok_or("manifest: missing config")?,
        "manifest config",
    )?;
    let layers = v
        .get("layers")
        .and_then(Value::as_array)
        .ok_or("manifest: missing layers array")?
        .iter()
        .enumerate()
        .map(|(i, l)| parse_descriptor(l, &format!("manifest layer {i}")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Manifest { config, layers })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub descriptor: Descriptor,
    pub os: String,
    pub arch: String,
    pub variant: String,
    /// BuildKit attestation manifests ride the index with
    /// platform unknown/unknown; never select one as the image.
    pub is_attestation: bool,
}

pub fn parse_index(body: &[u8]) -> Result<Vec<IndexEntry>, String> {
    let v = json::parse(body).map_err(|e| format!("index JSON: {e}"))?;
    if v.get("schemaVersion").and_then(Value::as_u64) != Some(2) {
        return Err("index: schemaVersion is not 2".into());
    }
    let manifests = v
        .get("manifests")
        .and_then(Value::as_array)
        .ok_or("index: missing manifests array")?;
    manifests
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let descriptor = parse_descriptor(m, &format!("index entry {i}"))?;
            let platform = m.get("platform");
            let field = |key: &str| {
                platform
                    .and_then(|p| p.get(key))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            let is_attestation = m
                .get("annotations")
                .and_then(|a| a.get("vnd.docker.reference.type"))
                .and_then(Value::as_str)
                == Some("attestation-manifest");
            Ok(IndexEntry {
                descriptor,
                os: field("os"),
                arch: field("architecture"),
                variant: field("variant"),
                is_attestation,
            })
        })
        .collect()
}

pub fn select_platform<'a>(
    entries: &'a [IndexEntry],
    os: &str,
    arch: &str,
) -> Result<&'a IndexEntry, String> {
    entries
        .iter()
        .find(|e| !e.is_attestation && e.os == os && e.arch == arch)
        .ok_or_else(|| {
            let available: Vec<String> = entries
                .iter()
                .filter(|e| !e.is_attestation)
                .map(|e| format!("{}/{}", e.os, e.arch))
                .collect();
            format!(
                "no manifest for {os}/{arch} in index (available: {})",
                available.join(", ")
            )
        })
}

fn is_index_media_type(media_type: &str) -> bool {
    media_type.contains("image.index") || media_type.contains("manifest.list")
}

// --- HTTP transport ---------------------------------------------------

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Response head for a streamed GET: body went to the sink.
#[derive(Clone, Debug)]
pub struct StreamResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub bytes_written: u64,
}

impl StreamResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One GET, no redirect/auth handling: that logic lives in the
/// puller so it is testable against a mock. Implementations must
/// speak HTTPS only and verify certificates.
pub trait HttpTransport {
    fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, String>;

    /// Stream the response body to `sink`, refusing more than
    /// `max_bytes`. The default buffers through `get` (mocks,
    /// small bodies); the real HTTPS transport overrides it so
    /// multi-GB layers never sit in memory. On error the sink
    /// may hold a partial body: callers discard it.
    fn get_streaming(
        &mut self,
        request: &HttpRequest,
        sink: &mut dyn std::io::Write,
        max_bytes: u64,
    ) -> Result<StreamResponse, String> {
        let response = self.get(request)?;
        if response.body.len() as u64 > max_bytes {
            return Err(format!(
                "response body {} bytes exceeds cap {max_bytes}",
                response.body.len()
            ));
        }
        sink.write_all(&response.body)
            .map_err(|e| format!("write streamed body: {e}"))?;
        Ok(StreamResponse {
            status: response.status,
            headers: response.headers,
            bytes_written: response.body.len() as u64,
        })
    }
}

fn url_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b))
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Parse `Bearer realm="...",service="...",scope="..."`.
fn parse_bearer_challenge(header: &str) -> Option<Vec<(String, String)>> {
    let rest = header.strip_prefix("Bearer ")?;
    let mut pairs = Vec::new();
    for part in rest.split(',') {
        let (k, v) = part.trim().split_once('=')?;
        pairs.push((k.trim().to_string(), v.trim().trim_matches('"').to_string()));
    }
    Some(pairs)
}

// --- cosign contract --------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosignPolicy {
    /// e.g. `https://github.com/chrispan0/oxidation/.github/workflows/.*`
    pub identity_regexp: String,
    /// e.g. `https://token.actions.githubusercontent.com`
    pub oidc_issuer: String,
}

impl CosignPolicy {
    fn validate(&self) -> Result<(), String> {
        if self.identity_regexp.trim().is_empty() {
            return Err("cosign identity regexp must not be empty".into());
        }
        if !self.oidc_issuer.starts_with("https://") {
            return Err("cosign OIDC issuer must be an https URL".into());
        }
        Ok(())
    }
}

/// Verify an image **by digest** against a pinned keyless
/// identity. Implementations must keep Rekor transparency-log
/// verification on; there is no policy knob to turn it off.
pub trait ImageVerifier {
    fn verify(&mut self, image_at_digest: &str, policy: &CosignPolicy) -> Result<(), String>;
}

#[derive(Clone, Debug)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

pub trait CommandRunner {
    fn run(&mut self, program: &str, args: &[String]) -> Result<CommandOutput, String>;
}

/// Directories a root run may take a bare-name verifier
/// (`cosign`) from, in order — the same fixed list the other
/// root helper resolvers use.
const TRUSTED_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Effective uid is root, from `/proc/self/status`; unreadable
/// or unparsable counts as root (fail closed).
fn euid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|uids| uids.split_whitespace().nth(1))
                .is_none_or(|euid| euid == "0")
        })
        .unwrap_or(true)
}

/// Resolve `program` to the path that will be exec'd. The
/// shipped `oxidation-contain-pull` runs this verifier, and a
/// root pull must never resolve `cosign` through the inherited
/// `PATH`: a spoofed `PATH` could substitute a fake verifier
/// that exits 0 and turn a signed pull into an unsigned one.
/// Root takes the first existing candidate in [`TRUSTED_DIRS`]
/// only and fails closed when none exists; a program already
/// carrying a path separator is the caller's explicit choice
/// and is used as given, and unprivileged runs keep the plain
/// `PATH` lookup (the donor/dev proof route). `exists` is the
/// filesystem seam for tests.
fn resolve_program(
    program: &str,
    root: bool,
    exists: impl Fn(&Path) -> bool,
) -> Result<String, String> {
    if program.contains('/') || !root {
        return Ok(program.to_owned());
    }
    TRUSTED_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(program))
        .find(|candidate| exists(candidate))
        .map(|candidate| candidate.to_string_lossy().into_owned())
        .ok_or_else(|| {
            format!(
                "{program} not found in trusted system directories ({}); \
                 refusing to resolve it from PATH as root",
                TRUSTED_DIRS.join(", ")
            )
        })
}

/// Real runner: std::process, captured output, no shell (argv
/// only, so identity regexps and refs are never shell-parsed).
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&mut self, program: &str, args: &[String]) -> Result<CommandOutput, String> {
        let root = euid_is_root();
        let resolved = resolve_program(program, root, |candidate| candidate.is_file())?;
        let mut command = std::process::Command::new(&resolved);
        if root {
            // Pin the child's PATH too: the verifier's own
            // helper lookups must not inherit a spoofed path.
            command.env("PATH", TRUSTED_PATH);
        }
        let output = command
            .args(args)
            .output()
            .map_err(|e| format!("run {program}: {e}"))?;
        Ok(CommandOutput {
            status: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Cosign CLI verifier. Donor/dev proof contract (measured
/// against GHCR 2026-12-24, docs/pure-containers.md); shipped
/// Pure replaces this with a sigstore-crate verifier behind the
/// same [`ImageVerifier`] trait, because cosign is Go.
pub struct CosignCliVerifier<R: CommandRunner> {
    pub runner: R,
    pub program: String,
}

impl<R: CommandRunner> CosignCliVerifier<R> {
    pub fn new(runner: R) -> Self {
        Self {
            runner,
            program: "cosign".into(),
        }
    }

    /// Exact argv, asserted by tests. Note what is absent: no
    /// `--insecure-ignore-tlog`, no `--insecure-ignore-sct`, no
    /// tag reference. Rekor verification stays on by default.
    pub fn argv(image_at_digest: &str, policy: &CosignPolicy) -> Vec<String> {
        vec![
            "verify".into(),
            "--certificate-identity-regexp".into(),
            policy.identity_regexp.clone(),
            "--certificate-oidc-issuer".into(),
            policy.oidc_issuer.clone(),
            image_at_digest.to_string(),
        ]
    }
}

impl<R: CommandRunner> ImageVerifier for CosignCliVerifier<R> {
    fn verify(&mut self, image_at_digest: &str, policy: &CosignPolicy) -> Result<(), String> {
        policy.validate()?;
        if !image_at_digest.contains("@sha256:") {
            return Err(format!(
                "refusing to verify non-digest reference: {image_at_digest}"
            ));
        }
        let args = Self::argv(image_at_digest, policy);
        let output = self.runner.run(&self.program, &args)?;
        if output.status == 0 {
            Ok(())
        } else {
            let detail: String = output.stderr.trim().chars().take(500).collect();
            Err(format!(
                "cosign verify failed (exit {}) for {image_at_digest}: {detail}",
                output.status
            ))
        }
    }
}

// --- puller -----------------------------------------------------------

#[derive(Clone, Debug)]
pub struct PullPolicy {
    pub allow_unsigned: bool,
    pub cosign: Option<CosignPolicy>,
    pub os: String,
    pub arch: String,
}

impl Default for PullPolicy {
    fn default() -> Self {
        Self {
            allow_unsigned: false,
            cosign: None,
            os: "linux".into(),
            arch: std::env::consts::ARCH.replace("x86_64", "amd64"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullReport {
    pub image: String,
    pub manifest_digest: String,
    pub config_digest: String,
    pub layer_digests: Vec<String>,
    /// True only when cosign verification actually ran and passed.
    pub verified: bool,
    pub total_bytes: u64,
}

pub struct Puller<T: HttpTransport, V: ImageVerifier> {
    pub transport: T,
    pub verifier: Option<V>,
    pub policy: PullPolicy,
    token: Option<String>,
}

impl<T: HttpTransport, V: ImageVerifier> Puller<T, V> {
    pub fn new(transport: T, verifier: Option<V>, policy: PullPolicy) -> Self {
        Self {
            transport,
            verifier,
            policy,
            token: None,
        }
    }

    /// Pull `reference` into `store` (blobs/sha256/<hex> +
    /// manifests/sha256-<hex>.json). Verification order is the
    /// security contract: policy checked before any network,
    /// manifest digest resolved, cosign verify by digest, only
    /// then config/layer blobs fetched and digest-checked.
    pub fn pull(&mut self, reference: &str, store: &Path) -> Result<PullReport, String> {
        let image = ImageRef::parse(reference)?;
        // Policy gate before network: unsigned without opt-in, or
        // a cosign policy with no verifier wired, never pull.
        match (&self.policy.cosign, self.policy.allow_unsigned) {
            (Some(policy), _) => {
                policy.validate()?;
                if self.verifier.is_none() {
                    return Err("cosign policy set but no verifier wired; refusing to pull".into());
                }
            }
            (None, false) => {
                return Err(format!(
                    "refusing to pull {} unsigned: set a cosign identity policy \
                     or pass the explicit allow-unsigned opt-in",
                    image.canonical()
                ));
            }
            (None, true) => {}
        }

        let (manifest_body, manifest_digest) = self.fetch_manifest(&image)?;
        let manifest = parse_manifest(&manifest_body)?;

        let verified = if let Some(policy) = self.policy.cosign.clone() {
            let at_digest = image.at_digest(&manifest_digest);
            self.verifier
                .as_mut()
                .expect("verifier checked above")
                .verify(&at_digest, &policy)?;
            true
        } else {
            false
        };

        let mut total_bytes = 0u64;
        let mut descriptors = vec![manifest.config.clone()];
        descriptors.extend(manifest.layers.iter().cloned());
        for descriptor in &descriptors {
            self.fetch_blob(&image, descriptor, store)?;
            total_bytes += descriptor.size;
        }
        // Manifest stored last: its presence means the blobs it
        // names are present and verified.
        let manifest_dir = store.join("manifests");
        std::fs::create_dir_all(&manifest_dir)
            .map_err(|e| format!("create {}: {e}", manifest_dir.display()))?;
        let hex = manifest_digest.strip_prefix("sha256:").expect("validated");
        let manifest_path = manifest_dir.join(format!("sha256-{hex}.json"));
        write_atomic(&manifest_path, &manifest_body)?;
        // Ref index last of all: compose resolves image names
        // through it, so it may only appear once manifest and
        // blobs are present and verified.
        write_ref_index(store, &image.canonical(), &manifest_digest, verified)?;

        Ok(PullReport {
            image: image.canonical(),
            manifest_digest,
            config_digest: manifest.config.digest.clone(),
            layer_digests: manifest.layers.iter().map(|l| l.digest.clone()).collect(),
            verified,
            total_bytes,
        })
    }

    fn fetch_manifest(&mut self, image: &ImageRef) -> Result<(Vec<u8>, String), String> {
        let url = format!(
            "https://{}/v2/{}/manifests/{}",
            image.registry_host(),
            image.repository,
            image.reference_str()
        );
        let response = self.get(&url, Some(MANIFEST_ACCEPT))?;
        if response.status != 200 {
            return Err(format!(
                "manifest fetch {}: HTTP {}",
                image.canonical(),
                response.status
            ));
        }
        if response.body.len() > MAX_MANIFEST_BYTES {
            return Err("manifest exceeds size cap".into());
        }
        let media_type = response
            .header("content-type")
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if is_index_media_type(&media_type) {
            let entries = parse_index(&response.body)?;
            let entry = select_platform(&entries, &self.policy.os, &self.policy.arch)?.clone();
            let child_url = format!(
                "https://{}/v2/{}/manifests/{}",
                image.registry_host(),
                image.repository,
                entry.descriptor.digest
            );
            let child = self.get(&child_url, Some(MANIFEST_ACCEPT))?;
            if child.status != 200 {
                return Err(format!(
                    "platform manifest fetch {}: HTTP {}",
                    entry.descriptor.digest, child.status
                ));
            }
            if child.body.len() > MAX_MANIFEST_BYTES {
                return Err("platform manifest exceeds size cap".into());
            }
            let digest = format!("sha256:{}", sha256::digest_hex(&child.body));
            if digest != entry.descriptor.digest {
                return Err(format!(
                    "platform manifest digest mismatch: index says {}, body hashes to {}",
                    entry.descriptor.digest, digest
                ));
            }
            if u64::try_from(child.body.len()).unwrap_or(u64::MAX) != entry.descriptor.size {
                return Err("platform manifest size mismatch vs index".into());
            }
            return Ok((child.body, digest));
        }
        let digest = format!("sha256:{}", sha256::digest_hex(&response.body));
        if let Reference::Digest(pinned) = &image.reference {
            if &digest != pinned {
                return Err(format!(
                    "manifest digest mismatch: pinned {pinned}, body hashes to {digest}"
                ));
            }
        }
        if let Some(header_digest) = response.header("docker-content-digest") {
            if header_digest.trim() != digest {
                return Err(format!(
                    "manifest digest mismatch: Docker-Content-Digest {header_digest}, \
                     body hashes to {digest}"
                ));
            }
        }
        Ok((response.body, digest))
    }

    fn fetch_blob(
        &mut self,
        image: &ImageRef,
        descriptor: &Descriptor,
        store: &Path,
    ) -> Result<PathBuf, String> {
        let hex = descriptor
            .digest
            .strip_prefix("sha256:")
            .expect("validated");
        let blob_dir = store.join("blobs").join("sha256");
        std::fs::create_dir_all(&blob_dir)
            .map_err(|e| format!("create {}: {e}", blob_dir.display()))?;
        let path = blob_dir.join(hex);
        if path.exists() && verify_stored_blob(store, descriptor).is_ok() {
            // Already stored and still hashes correctly
            // (streaming re-verification, never trusted blind).
            return Ok(path);
        }
        let url = format!(
            "https://{}/v2/{}/blobs/{}",
            image.registry_host(),
            image.repository,
            descriptor.digest
        );
        // Stream to a temp file in the blob dir, hashing as bytes
        // land; rename into place only after size + digest match.
        // A failed or interrupted pull leaves no partial blob at
        // the content-addressed path.
        let tmp = blob_dir.join(format!(".{hex}.tmp-{}", std::process::id()));
        let result = self.fetch_blob_streaming(&url, descriptor, &tmp);
        match result {
            Ok(()) => {
                std::fs::rename(&tmp, &path)
                    .map_err(|e| format!("rename blob to {}: {e}", path.display()))?;
                Ok(path)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    fn fetch_blob_streaming(
        &mut self,
        url: &str,
        descriptor: &Descriptor,
        tmp: &Path,
    ) -> Result<(), String> {
        use std::io::Write;
        let mut current = url.to_string();
        let mut auth_retried = false;
        for _ in 0..=MAX_REDIRECTS {
            let mut headers = vec![("User-Agent".into(), "oxidation-contain/alpha".into())];
            if let Some(token) = &self.token {
                if url_host(&current) == url_host(url) {
                    headers.push(("Authorization".into(), format!("Bearer {token}")));
                }
            }
            let file =
                std::fs::File::create(tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
            let mut sink = HashWriter {
                inner: file,
                hasher: sha256::Sha256::new(),
                bytes: 0,
            };
            let response = self.transport.get_streaming(
                &HttpRequest {
                    url: current.clone(),
                    headers,
                },
                &mut sink,
                descriptor.size,
            )?;
            match response.status {
                200 => {
                    sink.inner
                        .flush()
                        .map_err(|e| format!("flush blob temp: {e}"))?;
                    if sink.bytes != descriptor.size {
                        return Err(format!(
                            "blob {} size mismatch: descriptor {}, body {}",
                            descriptor.digest, descriptor.size, sink.bytes
                        ));
                    }
                    let digest = format!("sha256:{}", sha256::to_hex(&sink.hasher.finalize()));
                    if digest != descriptor.digest {
                        return Err(format!(
                            "blob digest mismatch: descriptor {}, body hashes to {digest}",
                            descriptor.digest
                        ));
                    }
                    return Ok(());
                }
                301 | 302 | 303 | 307 | 308 => {
                    let location = response
                        .header("location")
                        .ok_or("redirect without Location header")?
                        .to_string();
                    if !location.starts_with("https://") {
                        return Err(format!("refusing non-https redirect to {location}"));
                    }
                    current = location;
                }
                401 if !auth_retried => {
                    auth_retried = true;
                    let challenge = response
                        .header("www-authenticate")
                        .ok_or("401 without WWW-Authenticate")?
                        .to_string();
                    self.token = Some(self.fetch_token(&challenge)?);
                }
                status => {
                    return Err(format!("blob fetch {}: HTTP {status}", descriptor.digest));
                }
            }
            // Redirect/auth hop: the temp file is recreated at
            // the top of the next iteration, discarding whatever
            // body the hop carried.
        }
        Err(format!("too many redirects/auth retries for {url}"))
    }

    /// GET with anonymous Bearer token flow and https-only
    /// redirects. Authorization is stripped when a redirect
    /// crosses hosts (registry -> storage backend), so the token
    /// never leaks to the blob store.
    fn get(&mut self, url: &str, accept: Option<&str>) -> Result<HttpResponse, String> {
        let mut current = url.to_string();
        let mut auth_retried = false;
        for _ in 0..=MAX_REDIRECTS {
            let mut headers = vec![("User-Agent".into(), "oxidation-contain/alpha".into())];
            if let Some(accept) = accept {
                headers.push(("Accept".into(), accept.to_string()));
            }
            if let Some(token) = &self.token {
                if url_host(&current) == url_host(url) {
                    headers.push(("Authorization".into(), format!("Bearer {token}")));
                }
            }
            let response = self.transport.get(&HttpRequest {
                url: current.clone(),
                headers,
            })?;
            match response.status {
                301 | 302 | 303 | 307 | 308 => {
                    let location = response
                        .header("location")
                        .ok_or("redirect without Location header")?
                        .to_string();
                    if !location.starts_with("https://") {
                        return Err(format!("refusing non-https redirect to {location}"));
                    }
                    current = location;
                }
                401 if !auth_retried => {
                    auth_retried = true;
                    let challenge = response
                        .header("www-authenticate")
                        .ok_or("401 without WWW-Authenticate")?
                        .to_string();
                    self.token = Some(self.fetch_token(&challenge)?);
                }
                _ => return Ok(response),
            }
        }
        Err(format!("too many redirects/auth retries for {url}"))
    }

    fn fetch_token(&mut self, challenge: &str) -> Result<String, String> {
        let pairs = parse_bearer_challenge(challenge)
            .ok_or_else(|| format!("unsupported auth challenge: {challenge}"))?;
        let get = |key: &str| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        let realm = get("realm").ok_or("auth challenge missing realm")?;
        if !realm.starts_with("https://") {
            return Err(format!("refusing non-https token realm {realm}"));
        }
        let mut url = realm;
        let mut sep = '?';
        for key in ["service", "scope"] {
            if let Some(value) = get(key) {
                url.push(sep);
                sep = '&';
                url.push_str(key);
                url.push('=');
                url.push_str(&percent_encode(&value));
            }
        }
        let response = self.transport.get(&HttpRequest {
            url,
            headers: vec![("User-Agent".into(), "oxidation-contain/alpha".into())],
        })?;
        if response.status != 200 {
            return Err(format!("token fetch: HTTP {}", response.status));
        }
        let v = json::parse(&response.body).map_err(|e| format!("token JSON: {e}"))?;
        v.get("token")
            .and_then(Value::as_str)
            .or_else(|| v.get("access_token").and_then(Value::as_str))
            .map(str::to_string)
            .ok_or_else(|| "token response has no token/access_token".to_string())
    }
}

/// Write sink that hashes and counts as bytes stream through.
struct HashWriter {
    inner: std::fs::File,
    hasher: sha256::Sha256,
    bytes: u64,
}

impl std::io::Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn write_atomic(path: &Path, body: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))
}

// --- stored image index (compose lookup) -------------------------------

/// An image already in the store, resolved through the ref
/// index and re-verified against its manifest digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredImage {
    pub image: String,
    pub manifest_digest: String,
    pub verified: bool,
    pub manifest: Manifest,
}

fn ref_index_path(store: &Path, canonical: &str) -> PathBuf {
    let sanitised: String = canonical
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    store.join("refs").join(format!("{sanitised}.json"))
}

fn write_ref_index(
    store: &Path,
    canonical: &str,
    manifest_digest: &str,
    verified: bool,
) -> Result<(), String> {
    let path = ref_index_path(store, canonical);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let body = format!(
        "{{\"image\":\"{}\",\"manifest_digest\":\"{}\",\"verified\":{}}}",
        crate::compose::json_escape(canonical),
        crate::compose::json_escape(manifest_digest),
        verified
    );
    write_atomic(&path, body.as_bytes())
}

/// Resolve `reference` (any spelling ImageRef accepts) to a
/// stored image. The manifest body is re-hashed and must match
/// the digest the ref index names; a tampered store fails here,
/// before unpack.
pub fn load_stored_image(store: &Path, reference: &str) -> Result<StoredImage, String> {
    let image = ImageRef::parse(reference)?;
    let canonical = image.canonical();
    let path = ref_index_path(store, &canonical);
    let body = std::fs::read(&path).map_err(|_| {
        format!(
            "image {canonical} is not in the store at {}; pull it first (oxidation-contain-pull {reference})",
            store.display()
        )
    })?;
    let value = json::parse(&body).map_err(|e| format!("ref index {}: {e}", path.display()))?;
    let manifest_digest = value
        .get("manifest_digest")
        .and_then(Value::as_str)
        .ok_or("ref index: missing manifest_digest")?
        .to_string();
    validate_digest(&manifest_digest)?;
    let verified = matches!(value.get("verified"), Some(Value::Bool(true)));
    let hex = manifest_digest.strip_prefix("sha256:").expect("validated");
    let manifest_path = store.join("manifests").join(format!("sha256-{hex}.json"));
    let manifest_body = std::fs::read(&manifest_path)
        .map_err(|e| format!("read stored manifest {}: {e}", manifest_path.display()))?;
    if manifest_body.len() > MAX_MANIFEST_BYTES {
        return Err("stored manifest exceeds size cap".into());
    }
    let actual = format!("sha256:{}", sha256::digest_hex(&manifest_body));
    if actual != manifest_digest {
        return Err(format!(
            "stored manifest digest mismatch: ref index says {manifest_digest}, body hashes to {actual}; refusing"
        ));
    }
    Ok(StoredImage {
        image: canonical,
        manifest_digest,
        verified,
        manifest: parse_manifest(&manifest_body)?,
    })
}

/// Path of a stored blob after streaming size + SHA-256
/// re-verification. Compose calls this for config and every
/// layer immediately before unpack, so a blob corrupted after
/// pull never reaches the extractor.
pub fn verify_stored_blob(store: &Path, descriptor: &Descriptor) -> Result<PathBuf, String> {
    use std::io::Read;
    validate_digest(&descriptor.digest)?;
    let hex = descriptor
        .digest
        .strip_prefix("sha256:")
        .expect("validated");
    let path = store.join("blobs").join("sha256").join(hex);
    let mut file = std::fs::File::open(&path)
        .map_err(|e| format!("open stored blob {}: {e}", descriptor.digest))?;
    let mut hasher = sha256::Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read stored blob {}: {e}", descriptor.digest))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    if total != descriptor.size {
        return Err(format!(
            "stored blob {} size mismatch: descriptor {}, file {total}",
            descriptor.digest, descriptor.size
        ));
    }
    let actual = format!("sha256:{}", sha256::to_hex(&hasher.finalize()));
    if actual != descriptor.digest {
        return Err(format!(
            "stored blob digest mismatch: descriptor {}, file hashes to {actual}; refusing to unpack",
            descriptor.digest
        ));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    // Fixture image: config + one layer, real digests computed
    // from the fixture bytes so verification is genuine.
    const CONFIG: &[u8] = br#"{"architecture":"amd64","os":"linux"}"#;
    const LAYER: &[u8] = b"fake-layer-tar-bytes-for-fixture";

    fn digest_of(bytes: &[u8]) -> String {
        format!("sha256:{}", sha256::digest_hex(bytes))
    }

    fn manifest_body() -> Vec<u8> {
        format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{}","size":{}}}]}}"#,
            digest_of(CONFIG),
            CONFIG.len(),
            digest_of(LAYER),
            LAYER.len()
        )
        .into_bytes()
    }

    fn index_body(manifest: &[u8]) -> Vec<u8> {
        format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{}","size":{},"platform":{{"architecture":"arm64","os":"linux"}}}},{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{}","size":{},"platform":{{"architecture":"amd64","os":"linux"}}}},{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{}","size":3,"platform":{{"architecture":"unknown","os":"unknown"}},"annotations":{{"vnd.docker.reference.type":"attestation-manifest"}}}}]}}"#,
            digest_of(b"arm-manifest"),
            12,
            digest_of(manifest),
            manifest.len(),
            digest_of(b"att")
        )
        .into_bytes()
    }

    struct MockRegistry {
        routes: HashMap<String, HttpResponse>,
        requested: Vec<String>,
        require_auth: bool,
    }

    impl MockRegistry {
        fn busybox() -> Self {
            let manifest = manifest_body();
            let mut routes = HashMap::new();
            fn add(
                routes: &mut HashMap<String, HttpResponse>,
                url: String,
                status: u16,
                ct: &str,
                body: Vec<u8>,
            ) {
                routes.insert(
                    url,
                    HttpResponse {
                        status,
                        headers: vec![("Content-Type".into(), ct.into())],
                        body,
                    },
                );
            }
            add(
                &mut routes,
                "https://registry-1.docker.io/v2/library/busybox/manifests/latest".into(),
                200,
                "application/vnd.oci.image.index.v1+json",
                index_body(&manifest),
            );
            add(
                &mut routes,
                format!(
                    "https://registry-1.docker.io/v2/library/busybox/manifests/{}",
                    digest_of(&manifest)
                ),
                200,
                "application/vnd.oci.image.manifest.v1+json",
                manifest,
            );
            add(
                &mut routes,
                format!(
                    "https://registry-1.docker.io/v2/library/busybox/blobs/{}",
                    digest_of(CONFIG)
                ),
                200,
                "application/octet-stream",
                CONFIG.to_vec(),
            );
            // Layer redirects cross-host to a storage backend.
            routes.insert(
                format!(
                    "https://registry-1.docker.io/v2/library/busybox/blobs/{}",
                    digest_of(LAYER)
                ),
                HttpResponse {
                    status: 307,
                    headers: vec![(
                        "Location".into(),
                        "https://storage.example.net/layer?sig=fixture".into(),
                    )],
                    body: Vec::new(),
                },
            );
            add(
                &mut routes,
                "https://storage.example.net/layer?sig=fixture".into(),
                200,
                "application/octet-stream",
                LAYER.to_vec(),
            );
            Self {
                routes,
                requested: Vec::new(),
                require_auth: false,
            }
        }
    }

    impl HttpTransport for MockRegistry {
        fn get(&mut self, request: &HttpRequest) -> Result<HttpResponse, String> {
            self.requested.push(request.url.clone());
            if self.require_auth
                && request.url.contains("registry-1.docker.io")
                && !request
                    .headers
                    .iter()
                    .any(|(k, v)| k == "Authorization" && v == "Bearer fixture-token")
            {
                return Ok(HttpResponse {
                    status: 401,
                    headers: vec![(
                        "WWW-Authenticate".into(),
                        "Bearer realm=\"https://auth.docker.io/token\",service=\"registry.docker.io\",scope=\"repository:library/busybox:pull\""
                            .into(),
                    )],
                    body: Vec::new(),
                });
            }
            if request.url.starts_with("https://auth.docker.io/token") {
                assert!(
                    request
                        .url
                        .contains("scope=repository%3Alibrary%2Fbusybox%3Apull"),
                    "scope must be percent-encoded: {}",
                    request.url
                );
                return Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: br#"{"token":"fixture-token"}"#.to_vec(),
                });
            }
            // Cross-host redirect must not carry the token.
            if request.url.contains("storage.example.net") {
                assert!(
                    !request.headers.iter().any(|(k, _)| k == "Authorization"),
                    "token leaked to storage host"
                );
            }
            self.routes
                .get(&request.url)
                .cloned()
                .ok_or_else(|| format!("mock registry: no route {}", request.url))
        }
    }

    struct FakeRunner {
        status: i32,
        calls: Vec<(String, Vec<String>)>,
    }

    impl CommandRunner for FakeRunner {
        fn run(&mut self, program: &str, args: &[String]) -> Result<CommandOutput, String> {
            self.calls.push((program.to_string(), args.to_vec()));
            Ok(CommandOutput {
                status: self.status,
                stdout: String::new(),
                stderr: if self.status == 0 {
                    String::new()
                } else {
                    "no matching signatures".into()
                },
            })
        }
    }

    fn temp_store(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oxidation-contain-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn root_resolves_cosign_from_trusted_dirs_only() {
        assert_eq!(TRUSTED_PATH, TRUSTED_DIRS.join(":"));
        assert_eq!(
            resolve_program("cosign", true, |candidate| {
                candidate == Path::new("/usr/bin/cosign")
            })
            .unwrap(),
            "/usr/bin/cosign"
        );
        // No trusted candidate as root: fail closed, never PATH,
        // so a fake verifier cannot approve an unsigned pull.
        assert!(resolve_program("cosign", true, |_| false).is_err());
        // Explicit path is the caller's choice; unprivileged
        // bare name keeps the plain PATH lookup (dev proof).
        assert_eq!(
            resolve_program("/opt/cosign", true, |_| false).unwrap(),
            "/opt/cosign"
        );
        assert_eq!(
            resolve_program("cosign", false, |_| false).unwrap(),
            "cosign"
        );
    }

    fn cosign_policy() -> CosignPolicy {
        CosignPolicy {
            identity_regexp: "https://github.com/chrispan0/oxidation/.github/workflows/.*".into(),
            oidc_issuer: "https://token.actions.githubusercontent.com".into(),
        }
    }

    #[test]
    fn reference_parsing() {
        let r = ImageRef::parse("busybox").unwrap();
        assert_eq!(r.canonical(), "docker.io/library/busybox:latest");
        assert_eq!(r.registry_host(), "registry-1.docker.io");
        let r = ImageRef::parse("ghcr.io/chrispan0/oxidation:v1.1.0").unwrap();
        assert_eq!(r.registry, "ghcr.io");
        assert_eq!(r.repository, "chrispan0/oxidation");
        let r = ImageRef::parse("localhost:5000/team/app").unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.repository, "team/app");
        let d = digest_of(b"x");
        let r = ImageRef::parse(&format!("ghcr.io/chrispan0/oxidation@{d}")).unwrap();
        assert_eq!(r.reference, Reference::Digest(d));
        for bad in [
            "",
            "https://ghcr.io/x/y",
            "UPPER/repo",
            "ghcr.io/UPPER",
            "busybox@sha256:xyz",
            "busybox:-bad-tag",
            "ghcr.io/",
            "repo with space",
            "localhost:0/team/app",
            "localhost:65536/team/app",
            "localhost:99999999999999999999/team/app",
        ] {
            assert!(ImageRef::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn pull_index_platform_blobs_and_store() {
        let store = temp_store("pull-ok");
        let mut puller: Puller<MockRegistry, CosignCliVerifier<FakeRunner>> = Puller::new(
            MockRegistry::busybox(),
            None,
            PullPolicy {
                allow_unsigned: true,
                ..PullPolicy::default()
            },
        );
        // Pin arch so the test is host-independent.
        puller.policy.arch = "amd64".into();
        let report = puller.pull("busybox", &store).unwrap();
        assert_eq!(report.image, "docker.io/library/busybox:latest");
        assert_eq!(report.manifest_digest, digest_of(&manifest_body()));
        assert!(!report.verified, "unsigned opt-in is not verification");
        assert_eq!(report.layer_digests, vec![digest_of(LAYER)]);
        let layer_path = store
            .join("blobs/sha256")
            .join(digest_of(LAYER).strip_prefix("sha256:").unwrap());
        assert_eq!(std::fs::read(layer_path).unwrap(), LAYER);
        assert!(store
            .join("manifests")
            .join(format!(
                "sha256-{}.json",
                report.manifest_digest.strip_prefix("sha256:").unwrap()
            ))
            .exists());
        // Compose lookup: ref index resolves, manifest and
        // blobs re-verify from the store alone.
        let stored = load_stored_image(&store, "busybox").unwrap();
        assert_eq!(stored.manifest_digest, report.manifest_digest);
        assert!(!stored.verified);
        assert_eq!(stored.manifest.layers.len(), 1);
        verify_stored_blob(&store, &stored.manifest.layers[0]).unwrap();
        assert!(load_stored_image(&store, "alpine").is_err());
        // Second pull reuses verified stored blobs: no blob GETs.
        let before = puller.transport.requested.len();
        puller.pull("busybox", &store).unwrap();
        let second: Vec<&String> = puller.transport.requested[before..].iter().collect();
        assert!(
            second.iter().all(|u| u.contains("/manifests/")),
            "stored blobs must not refetch: {second:?}"
        );
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn pull_with_anonymous_token_flow() {
        let store = temp_store("pull-auth");
        let mut registry = MockRegistry::busybox();
        registry.require_auth = true;
        let mut puller: Puller<MockRegistry, CosignCliVerifier<FakeRunner>> = Puller::new(
            registry,
            None,
            PullPolicy {
                allow_unsigned: true,
                arch: "amd64".into(),
                ..PullPolicy::default()
            },
        );
        puller.pull("busybox:latest", &store).unwrap();
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn unsigned_without_opt_in_refuses_before_network() {
        let store = temp_store("pull-unsigned");
        let mut puller: Puller<MockRegistry, CosignCliVerifier<FakeRunner>> =
            Puller::new(MockRegistry::busybox(), None, PullPolicy::default());
        let err = puller.pull("busybox", &store).unwrap_err();
        assert!(err.contains("unsigned"), "got: {err}");
        assert!(
            puller.transport.requested.is_empty(),
            "policy gate must run before any network"
        );
    }

    #[test]
    fn cosign_verify_by_digest_before_blob_fetch() {
        let store = temp_store("pull-cosign-ok");
        let verifier = CosignCliVerifier::new(FakeRunner {
            status: 0,
            calls: Vec::new(),
        });
        let mut puller = Puller::new(
            MockRegistry::busybox(),
            Some(verifier),
            PullPolicy {
                cosign: Some(cosign_policy()),
                arch: "amd64".into(),
                ..PullPolicy::default()
            },
        );
        let report = puller.pull("busybox", &store).unwrap();
        assert!(report.verified);
        let calls = &puller.verifier.as_ref().unwrap().runner.calls;
        assert_eq!(calls.len(), 1);
        let (program, args) = &calls[0];
        assert_eq!(program, "cosign");
        assert_eq!(
            args,
            &vec![
                "verify".to_string(),
                "--certificate-identity-regexp".into(),
                "https://github.com/chrispan0/oxidation/.github/workflows/.*".into(),
                "--certificate-oidc-issuer".into(),
                "https://token.actions.githubusercontent.com".into(),
                format!("docker.io/library/busybox@{}", digest_of(&manifest_body())),
            ]
        );
        assert!(
            !args.iter().any(|a| a.contains("insecure")),
            "Rekor/tlog verification must stay on: {args:?}"
        );
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn cosign_failure_aborts_before_any_blob_fetch() {
        let store = temp_store("pull-cosign-fail");
        let verifier = CosignCliVerifier::new(FakeRunner {
            status: 12,
            calls: Vec::new(),
        });
        let mut puller = Puller::new(
            MockRegistry::busybox(),
            Some(verifier),
            PullPolicy {
                cosign: Some(cosign_policy()),
                arch: "amd64".into(),
                ..PullPolicy::default()
            },
        );
        let err = puller.pull("busybox", &store).unwrap_err();
        assert!(err.contains("cosign verify failed"), "got: {err}");
        assert!(
            puller
                .transport
                .requested
                .iter()
                .all(|u| u.contains("/manifests/")),
            "no blob may be fetched before verification passes: {:?}",
            puller.transport.requested
        );
        assert!(!store.join("blobs").exists(), "nothing stored on failure");
    }

    #[test]
    fn layer_digest_mismatch_is_rejected() {
        let store = temp_store("pull-bad-layer");
        let mut registry = MockRegistry::busybox();
        // Corrupt the stored layer bytes at the storage host:
        // same length, wrong hash.
        registry.routes.insert(
            "https://storage.example.net/layer?sig=fixture".into(),
            HttpResponse {
                status: 200,
                headers: vec![],
                body: vec![b'X'; LAYER.len()],
            },
        );
        let mut puller: Puller<MockRegistry, CosignCliVerifier<FakeRunner>> = Puller::new(
            registry,
            None,
            PullPolicy {
                allow_unsigned: true,
                arch: "amd64".into(),
                ..PullPolicy::default()
            },
        );
        let err = puller.pull("busybox", &store).unwrap_err();
        assert!(err.contains("digest mismatch"), "got: {err}");
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn wrong_platform_and_attestation_selection() {
        let entries = parse_index(&index_body(&manifest_body())).unwrap();
        assert_eq!(entries.len(), 3);
        let picked = select_platform(&entries, "linux", "amd64").unwrap();
        assert_eq!(picked.descriptor.digest, digest_of(&manifest_body()));
        assert!(select_platform(&entries, "linux", "riscv64").is_err());
        assert!(select_platform(&entries, "unknown", "unknown").is_err());
    }

    #[test]
    fn cosign_argv_contract_and_refusals() {
        let mut verifier = CosignCliVerifier::new(FakeRunner {
            status: 0,
            calls: Vec::new(),
        });
        // Tag references are refused: tags move.
        assert!(verifier
            .verify("ghcr.io/chrispan0/oxidation:latest", &cosign_policy())
            .is_err());
        // Empty identity / non-https issuer refused before exec.
        let bad = CosignPolicy {
            identity_regexp: " ".into(),
            oidc_issuer: "https://token.actions.githubusercontent.com".into(),
        };
        assert!(verifier
            .verify(&format!("ghcr.io/x/y@{}", digest_of(b"m")), &bad)
            .is_err());
        assert!(verifier.runner.calls.is_empty());
    }
}
