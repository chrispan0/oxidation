//! `oxpkg extra`: signed package manager for extra tools on Oxidation Pure.
//!
//! Chris's 2026-12-25 decision: Pure gets an oxpkg package manager for
//! extra tools (the OS itself stays a signed A/B image; this never
//! touches the rootfs). Extra tools live in a content-addressed store
//! with generation profiles, Nix-style, under a writable root
//! (default `/var/lib/oxpkg/extra`):
//!
//! ```text
//! <root>/store/sha256/<xx>/<hash>.<mode>   immutable payload objects
//! <root>/generations/<n>/profile.txt       packages in that generation
//! <root>/generations/<n>/manifests/<name>.txt
//! <root>/generations/<n>/bin/<tool>        symlink into the store
//! <root>/current -> generations/<n>        atomic symlink swap
//! ```
//!
//! Trust model (no unsigned packages, ever):
//! - A repository is a directory with a signed `index.txt` and
//!   `packages/<name>/<version>/manifest.txt` plus payload files.
//! - Both the index and every package manifest are Ed25519-signed
//!   canonical line formats (same pattern as oxidation-pure update
//!   manifests: the signature covers every byte before `signature=`).
//! - The index pins each manifest by SHA-256; the manifest pins every
//!   payload file by SHA-256 and size. Install verifies index
//!   signature -> manifest hash -> manifest signature -> payload
//!   hashes, in that order, before anything is linked into a profile.
//! - The trusted public key comes from `--pubkey`, `$OXPKG_EXTRA_PUBKEY`,
//!   or `/etc/oxidation/oxpkg.pub`. If none is available, install and
//!   verify refuse: there is no unsigned or trust-on-first-use path.
//!   The file may list several keys (one hex key per line) for
//!   rotation overlap; the index and every manifest in one
//!   transaction must verify under the *same* listed key.
//! - Network fetch (`--repo-url https://...`, see `extra_net`):
//!   HTTPS only, no credentials ever sent, redirects https-only.
//!   The signed index is fetched and verified *before* any manifest
//!   or payload request; manifests are hash-checked against the
//!   index and signature-verified before payloads are requested;
//!   payloads are size/hash-verified before they are stored.
//!   Verified bytes are cached under `--cache` (default
//!   `<root>/cache`); `--offline` installs from that cache only and
//!   re-verifies everything. An online fetch failure never falls
//!   back to the cache silently (that would let a network attacker
//!   pin a host to an old signed index): offline use is explicit.
//!   Indexes may carry a `serial=` (monotonic; a lower serial than
//!   the cached index is refused) and `expires=` (unix seconds).
//! - Payload paths are restricted to `bin/`, `share/`, `libexec/`
//!   (no `etc/`, no `lib/` loader tricks, no traversal, no symlinks),
//!   modes to 644/755. Packages run no install scripts: files only.
//!
//! Transactions: install/remove build a brand-new generation directory
//! and atomically swap the `current` symlink. A failed install leaves
//! `current` untouched. Rollback swaps `current` back to an earlier
//! generation; newer generations are kept, so rollback is reversible
//! with `rollback --to <n>`. Store objects are never deleted by
//! install/remove/rollback (garbage collection is a later, separate
//! command; alpha keeps every object so rollback always works).

use crate::extra_net::{self, Transport, Url};
use ed25519_dalek::ed25519::signature::Signer as _;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use sha2::Digest as _;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

const PACKAGE_HEADER: &str = "oxidation-oxpkg-package v1";
const INDEX_HEADER: &str = "oxidation-oxpkg-index v1";
const PROFILE_HEADER: &str = "oxidation-oxpkg-profile v1";
const ALLOWED_TOP: [&str; 3] = ["bin", "share", "libexec"];
/// Fetch caps, enforced while reading (see extra_net). Payloads are
/// additionally held to the exact size in their signed manifest.
const INDEX_MAX_BYTES: u64 = 4 * 1024 * 1024;
const MANIFEST_MAX_BYTES: u64 = 1024 * 1024;
const PAYLOAD_MAX_BYTES: u64 = 1024 * 1024 * 1024;

pub const EXTRA_USAGE: &str = "\
oxpkg extra - signed extra-tool packages for Oxidation Pure (alpha)

USAGE:
  oxpkg extra install [--repo DIR | --repo-url URL] [--offline]
                      [--cache DIR] [--root DIR] [--pubkey FILE] <name>[=<version>]...
  oxpkg extra remove  [--root DIR] <name>...
  oxpkg extra list    [--root DIR]
  oxpkg extra list --available [--repo DIR | --repo-url URL] [--offline]
                      [--cache DIR] [--pubkey FILE]
  oxpkg extra verify  [--root DIR] [--pubkey FILE]
  oxpkg extra rollback [--root DIR] [--to <generation>]
  oxpkg extra keygen --out-prefix PATH        (maintainer: new signing key)
  oxpkg extra pack --src DIR --name NAME --version VER [--arch ARCH]
                   [--depends a,b] --signing-key FILE --repo DIR
  oxpkg extra index --repo DIR --signing-key FILE [--serial N]

Defaults: --root $OXPKG_EXTRA_ROOT or /var/lib/oxpkg/extra,
--repo $OXPKG_EXTRA_REPO or /var/lib/oxpkg/repo,
--repo-url $OXPKG_EXTRA_REPO_URL (https only; overrides --repo),
--cache $OXPKG_EXTRA_CACHE or <root>/cache,
--pubkey $OXPKG_EXTRA_PUBKEY or /etc/oxidation/oxpkg.pub
(one hex key per line; several keys = rotation overlap).
--offline with --repo-url installs from the verified cache only;
online failures never fall back to the cache silently.
Install/verify refuse without a trusted public key: unsigned
packages are never installed. See docs/oxpkg-extra.md.";

// ---------- small helpers ----------

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.trim().as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&sha2::Sha256::digest(bytes))
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

pub fn valid_extra_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.' | '+')
        })
        && !name.contains("..")
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
        && !version.contains("..")
}

fn valid_arch(arch: &str) -> bool {
    matches!(arch, "any" | "x86_64" | "aarch64")
}

/// Payload path rules: relative, normal components only, under an
/// allowed top-level directory, never the manifest itself. The
/// spelling must be canonical (no empty, "." or ".." segments):
/// activation counts raw '/' for the relative store symlink depth
/// and keys duplicate/conflict checks on the raw string, so a
/// "bin//x" or "bin/./x" spelling would link one level too high
/// and bypass a "bin/x" conflict.
fn valid_payload_path(path: &str) -> bool {
    if path.is_empty()
        || path.contains('\\')
        || path == "manifest.txt"
        || path
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return false;
    }
    let p = Path::new(path);
    let mut comps = p.components();
    let Some(Component::Normal(top)) = comps.next() else {
        return false;
    };
    if !ALLOWED_TOP.iter().any(|t| top == *t) {
        return false;
    }
    let mut count = 1usize;
    for comp in comps {
        if !matches!(comp, Component::Normal(_)) {
            return false;
        }
        count += 1;
    }
    count >= 2
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '/'))
}

/// Dotted-numeric version comparison (`1.10.0` > `1.9.0`); non-numeric
/// segments fall back to lexical order so the result is total.
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let mut ai = a.split(['.', '-', '+']);
    let mut bi = b.split(['.', '-', '+']);
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(xn), Ok(yn)) => xn.cmp(&yn),
                    _ => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

// ---------- signed canonical documents ----------

/// Split `text` into the signed part and verify the trailing
/// `signature=<hex>` line. Missing/short/forged signatures all fail.
fn verify_signed<'a>(text: &'a str, key: &VerifyingKey, what: &str) -> Result<&'a str, String> {
    let (signed, sig_line) = text
        .rsplit_once("signature=")
        .ok_or_else(|| format!("{what} has no signature line: unsigned {what} refused"))?;
    let sig_hex = sig_line.trim();
    if sig_hex.contains(char::is_whitespace) {
        return Err(format!("{what} signature line has trailing data"));
    }
    let sig_bytes = hex_decode(sig_hex).ok_or_else(|| format!("{what} signature is not hex"))?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| format!("{what} signature is not 64 bytes"))?;
    key.verify_strict(signed.as_bytes(), &Signature::from_bytes(&sig_array))
        .map_err(|_| format!("{what} signature verification failed"))?;
    Ok(signed)
}

fn sign_canonical(canonical: &str, key: &SigningKey) -> String {
    let signature = key.sign(canonical.as_bytes());
    format!(
        "{canonical}signature={}\n",
        hex_encode(&signature.to_bytes())
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub mode: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageManifest {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub depends: Vec<String>,
    pub files: Vec<FileEntry>,
}

impl PackageManifest {
    fn canonical(&self) -> String {
        let mut out = format!(
            "{PACKAGE_HEADER}\nname={}\nversion={}\narch={}\n",
            self.name, self.version, self.arch
        );
        for dep in &self.depends {
            out.push_str(&format!("depends={dep}\n"));
        }
        for file in &self.files {
            out.push_str(&format!(
                "file={} sha256={} size={} mode={:o}\n",
                file.path, file.sha256, file.size, file.mode
            ));
        }
        out
    }

    fn validate(&self) -> Result<(), String> {
        if !valid_extra_name(&self.name) {
            return Err(format!("invalid package name {:?}", self.name));
        }
        if !valid_version(&self.version) {
            return Err(format!("invalid version {:?}", self.version));
        }
        if !valid_arch(&self.arch) {
            return Err(format!("invalid arch {:?}", self.arch));
        }
        if self.files.is_empty() {
            return Err(format!("package {} has no files", self.name));
        }
        let mut seen = std::collections::BTreeSet::new();
        for dep in &self.depends {
            if !valid_extra_name(dep) || dep == &self.name {
                return Err(format!("invalid dependency {dep:?}"));
            }
        }
        for file in &self.files {
            if !valid_payload_path(&file.path) {
                return Err(format!("unsafe payload path {:?}", file.path));
            }
            if !seen.insert(file.path.clone()) {
                return Err(format!("duplicate payload path {:?}", file.path));
            }
            if !is_sha256_hex(&file.sha256) {
                return Err(format!("bad sha256 for {:?}", file.path));
            }
            if !matches!(file.mode, 0o644 | 0o755) {
                return Err(format!("bad mode {:o} for {:?}", file.mode, file.path));
            }
            if (file.path.starts_with("bin/") || file.path.starts_with("libexec/"))
                && file.mode != 0o755
            {
                return Err(format!("{:?} must be mode 755", file.path));
            }
        }
        Ok(())
    }

    fn parse_signed(text: &str, key: &VerifyingKey) -> Result<PackageManifest, String> {
        let signed = verify_signed(text, key, "package manifest")?;
        Self::parse_body(signed)
    }

    /// Structural parse without signature check. Only for manifests
    /// already vetted at install time and stored inside a generation
    /// (list/remove/rollback); never for repository input.
    fn parse_body(signed: &str) -> Result<PackageManifest, String> {
        let mut lines = signed.lines();
        if lines.next() != Some(PACKAGE_HEADER) {
            return Err("bad package manifest header".into());
        }
        let (mut name, mut version, mut arch) = (None, None, None);
        let mut depends = Vec::new();
        let mut files = Vec::new();
        for line in lines {
            if let Some(v) = line.strip_prefix("name=") {
                if name.replace(v.to_string()).is_some() {
                    return Err("duplicate name= in manifest".into());
                }
            } else if let Some(v) = line.strip_prefix("version=") {
                if version.replace(v.to_string()).is_some() {
                    return Err("duplicate version= in manifest".into());
                }
            } else if let Some(v) = line.strip_prefix("arch=") {
                if arch.replace(v.to_string()).is_some() {
                    return Err("duplicate arch= in manifest".into());
                }
            } else if let Some(v) = line.strip_prefix("depends=") {
                depends.push(v.to_string());
            } else if let Some(rest) = line.strip_prefix("file=") {
                let mut parts = rest.split_whitespace();
                let path = parts.next().ok_or("file line missing path")?.to_string();
                let sha256 = parts
                    .next()
                    .and_then(|p| p.strip_prefix("sha256="))
                    .ok_or("file line missing sha256")?
                    .to_string();
                let size: u64 = parts
                    .next()
                    .and_then(|p| p.strip_prefix("size="))
                    .and_then(|s| s.parse().ok())
                    .ok_or("file line missing size")?;
                let mode = parts
                    .next()
                    .and_then(|p| p.strip_prefix("mode="))
                    .and_then(|s| u32::from_str_radix(s, 8).ok())
                    .ok_or("file line missing mode")?;
                if parts.next().is_some() {
                    return Err(format!("file line has extra fields: {line:?}"));
                }
                files.push(FileEntry {
                    path,
                    sha256,
                    size,
                    mode,
                });
            } else if !line.is_empty() {
                return Err(format!("unknown manifest line {line:?}"));
            }
        }
        depends.sort();
        depends.dedup();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let manifest = PackageManifest {
            name: name.ok_or("manifest missing name")?,
            version: version.ok_or("manifest missing version")?,
            arch: arch.ok_or("manifest missing arch")?,
            depends,
            files,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub name: String,
    pub version: String,
    pub manifest_sha256: String,
}

fn index_canonical(entries: &[IndexEntry], serial: Option<u64>) -> String {
    let mut out = format!("{INDEX_HEADER}\n");
    if let Some(serial) = serial {
        out.push_str(&format!("serial={serial}\n"));
    }
    for entry in entries {
        out.push_str(&format!(
            "package={} version={} manifest_sha256={}\n",
            entry.name, entry.version, entry.manifest_sha256
        ));
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIndex {
    pub entries: Vec<IndexEntry>,
    /// Monotonic publication serial, when the index carries one.
    pub serial: Option<u64>,
    /// Expiry (unix seconds), when the index carries one.
    pub expires: Option<u64>,
}

fn parse_index_signed(text: &str, key: &VerifyingKey) -> Result<SignedIndex, String> {
    let signed = verify_signed(text, key, "repository index")?;
    parse_index_body(signed)
}

/// Structural index parse without signature check. Only for an
/// index already verified by `parse_index_signed`; never call
/// this on repository input directly (see the public
/// `parse_index_body_unverified` wrapper).
fn parse_index_body(signed: &str) -> Result<SignedIndex, String> {
    let mut lines = signed.lines();
    if lines.next() != Some(INDEX_HEADER) {
        return Err("bad index header".into());
    }
    let mut entries = Vec::new();
    // Set lookup for duplicates: scanning `entries` per line
    // made a large (but in-cap) index quadratic to parse.
    let mut seen: std::collections::BTreeSet<(String, String)> = std::collections::BTreeSet::new();
    let (mut serial, mut expires) = (None, None);
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some(v) = line.strip_prefix("serial=") {
            if serial.is_some() {
                return Err("duplicate serial= in index".into());
            }
            serial = Some(v.parse().map_err(|_| "bad serial= in index")?);
            continue;
        }
        if let Some(v) = line.strip_prefix("expires=") {
            if expires.is_some() {
                return Err("duplicate expires= in index".into());
            }
            expires = Some(v.parse().map_err(|_| "bad expires= in index")?);
            continue;
        }
        let rest = line
            .strip_prefix("package=")
            .ok_or_else(|| format!("unknown index line {line:?}"))?;
        let mut parts = rest.split_whitespace();
        let name = parts.next().ok_or("index line missing name")?.to_string();
        let version = parts
            .next()
            .and_then(|p| p.strip_prefix("version="))
            .ok_or("index line missing version")?
            .to_string();
        let manifest_sha256 = parts
            .next()
            .and_then(|p| p.strip_prefix("manifest_sha256="))
            .ok_or("index line missing manifest_sha256")?
            .to_string();
        if !valid_extra_name(&name) || !valid_version(&version) || !is_sha256_hex(&manifest_sha256)
        {
            return Err(format!("invalid index entry {line:?}"));
        }
        if !seen.insert((name.clone(), version.clone())) {
            return Err(format!("duplicate index entry for {name} {version}"));
        }
        entries.push(IndexEntry {
            name,
            version,
            manifest_sha256,
        });
    }
    Ok(SignedIndex {
        entries,
        serial,
        expires,
    })
}

/// Try each trusted key in turn; the first that verifies the index
/// is pinned for the whole transaction (manifests must verify
/// under the same key, so a rotation-overlap key list cannot be
/// mixed-and-matched by a hostile repository).
fn parse_index_any_key(
    text: &str,
    keys: &[VerifyingKey],
) -> Result<(SignedIndex, VerifyingKey), String> {
    let mut last_err = "no trusted public key".to_string();
    for key in keys {
        match parse_index_signed(text, key) {
            Ok(index) => return Ok((index, *key)),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

// ---------- public pure parsers (fuzz surface) ----------
//
// These wrappers are the library surface the fuzz crate drives.
// They are pure: no filesystem, no network, no clock. Size caps
// stay with the caller (the fetch/read layer enforces
// INDEX_MAX_BYTES / MANIFEST_MAX_BYTES before parsing), and
// UTF-8 validation likewise happens before a `&str` exists.

/// Verify and parse a signed repository index under one trusted
/// Ed25519 public key (raw 32 bytes, as listed by `parse_pubkeys`).
pub fn parse_signed_index(text: &str, pubkey: &[u8; 32]) -> Result<SignedIndex, String> {
    let key =
        VerifyingKey::from_bytes(pubkey).map_err(|_| "invalid ed25519 public key".to_string())?;
    parse_index_signed(text, &key)
}

/// Verify and parse a signed package manifest under one trusted
/// Ed25519 public key (raw 32 bytes, as listed by `parse_pubkeys`).
pub fn parse_signed_manifest(text: &str, pubkey: &[u8; 32]) -> Result<PackageManifest, String> {
    let key =
        VerifyingKey::from_bytes(pubkey).map_err(|_| "invalid ed25519 public key".to_string())?;
    PackageManifest::parse_signed(text, &key)
}

/// Structural index parse **without** signature verification.
///
/// This exists so the fuzz target can reach the body parser (a
/// signature gate would reject mutated inputs before the parser
/// runs) and for indexes already vetted elsewhere. It must never
/// be used to trust repository input: use `parse_signed_index`.
pub fn parse_index_body_unverified(text: &str) -> Result<SignedIndex, String> {
    parse_index_body(text)
}

/// Structural manifest parse **without** signature verification.
///
/// Same contract as `parse_index_body_unverified`: fuzzing and
/// already-vetted stored manifests only, never repository input.
/// Use `parse_signed_manifest` for anything untrusted.
pub fn parse_manifest_body_unverified(text: &str) -> Result<PackageManifest, String> {
    PackageManifest::parse_body(text)
}

fn check_index_freshness(index: &SignedIndex, cached_serial: Option<u64>) -> Result<(), String> {
    // Once a serial has been cached, an index with no serial at
    // all (signed before the serial feature, or on a pre-epoch
    // clock) is a rollback too: accepting it would also overwrite
    // the cache and erase the pin for every later fetch. With no
    // cached pin (first contact, local repo, --offline) a
    // serial-less index stays acceptable for legacy repositories.
    match (index.serial, cached_serial) {
        (Some(serial), Some(cached)) if serial < cached => {
            return Err(format!(
                "repository index serial {serial} is older than the cached serial {cached}: refusing a rolled-back index"
            ));
        }
        (None, Some(cached)) => {
            return Err(format!(
                "repository index has no serial but the cached serial is {cached}: refusing a rolled-back index"
            ));
        }
        _ => {}
    }
    if let Some(expires) = index.expires {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > expires {
            return Err(format!(
                "repository index expired at {expires} (now {now}): refusing"
            ));
        }
    }
    Ok(())
}

// ---------- keys ----------

fn verifying_key_from_hex(hex: &str) -> Result<VerifyingKey, String> {
    let bytes = hex_decode(hex).ok_or("public key is not hex")?;
    let array: [u8; 32] = bytes.try_into().map_err(|_| "public key is not 32 bytes")?;
    VerifyingKey::from_bytes(&array).map_err(|_| "invalid ed25519 public key".to_string())
}

/// Trusted keys file format: one hex Ed25519 public key per
/// line, blank lines and `#` comments ignored. Several keys =
/// rotation overlap (see docs/oxpkg-key-ceremony.md); revocation
/// is removing the line, delivered with the next signed OS
/// image. Pure text parse; an all-blank/comment file yields an
/// empty list and the caller decides whether that is fatal
/// (`load_pubkeys` refuses it).
/// Most trusted keys one file may list. Rotation overlap needs
/// a handful; each listed key is tried against the index
/// signature, so an uncapped list is uncapped verification
/// work chosen by whoever wrote the file.
const MAX_TRUSTED_KEYS: usize = 16;

pub fn parse_pubkeys(text: &str) -> Result<Vec<[u8; 32]>, String> {
    let mut keys = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if keys.len() >= MAX_TRUSTED_KEYS {
            return Err(format!(
                "trusted public key file lists more than {MAX_TRUSTED_KEYS} keys; refusing"
            ));
        }
        keys.push(verifying_key_from_hex(line)?.to_bytes());
    }
    Ok(keys)
}

fn load_pubkeys(path: &Path) -> Result<Vec<VerifyingKey>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "cannot read trusted public key {}: {e} (unsigned packages are refused)",
            path.display()
        )
    })?;
    let keys: Vec<VerifyingKey> = parse_pubkeys(&text)?
        .iter()
        .map(|bytes| {
            VerifyingKey::from_bytes(bytes).map_err(|_| "invalid ed25519 public key".to_string())
        })
        .collect::<Result<_, _>>()?;
    if keys.is_empty() {
        return Err(format!(
            "trusted public key file {} contains no keys (unsigned packages are refused)",
            path.display()
        ));
    }
    Ok(keys)
}

fn load_signing_key(path: &Path) -> Result<SigningKey, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("cannot stat signing key {}: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "signing key {} is group/world accessible (mode {:o}); chmod 600 it first",
                path.display(),
                mode & 0o777
            ));
        }
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read signing key {}: {e}", path.display()))?;
    let bytes = hex_decode(text.trim()).ok_or("signing key is not hex")?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key is not 32 bytes")?;
    Ok(SigningKey::from_bytes(&array))
}

// ---------- store and generations ----------

#[derive(Clone, Debug)]
pub struct Config {
    pub root: PathBuf,
    pub repo: PathBuf,
    /// `https://` repository base URL; when set it overrides `repo`
    /// (the local directory is then only the maintainer-side tree).
    pub repo_url: Option<String>,
    /// Verified-download cache (mirrors the repository layout).
    pub cache: PathBuf,
    /// With `repo_url`: use the cache only, never the network.
    pub offline: bool,
    pub pubkeys: Vec<VerifyingKey>,
}

impl Config {
    fn repo_base_url(&self) -> Result<Option<Url>, String> {
        match &self.repo_url {
            Some(text) => Ok(Some(Url::parse_base(text)?)),
            None => Ok(None),
        }
    }
}

struct Lock {
    path: PathBuf,
}

impl Lock {
    fn acquire(root: &Path) -> Result<Lock, String> {
        std::fs::create_dir_all(root)
            .map_err(|e| format!("cannot create root {}: {e}", root.display()))?;
        let path = root.join(".lock");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut file = opts.open(&path).map_err(|e| {
            format!(
                "cannot lock {} ({e}); another oxpkg extra process may be running, \
                 or a stale lock remains after a crash",
                path.display()
            )
        })?;
        use std::io::Write as _;
        let _ = writeln!(file, "{}", std::process::id());
        Ok(Lock { path })
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn store_object_path(root: &Path, sha256: &str, mode: u32) -> PathBuf {
    root.join("store")
        .join("sha256")
        .join(&sha256[..2])
        .join(format!("{sha256}.{mode:o}"))
}

/// Insert verified bytes into the content-addressed store. Existing
/// objects are re-hashed; a corrupt object is an error, never silently
/// overwritten (rollback may depend on it).
fn store_put(root: &Path, bytes: &[u8], mode: u32) -> Result<String, String> {
    let digest = sha256_hex(bytes);
    let path = store_object_path(root, &digest, mode);
    if path.exists() {
        let existing = std::fs::read(&path)
            .map_err(|e| format!("cannot read store object {}: {e}", path.display()))?;
        if sha256_hex(&existing) != digest {
            return Err(format!(
                "store object {} is corrupt (hash mismatch)",
                path.display()
            ));
        }
        return Ok(digest);
    }
    let dir = path.parent().ok_or("store path has no parent")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(".tmp-{}-{digest}", std::process::id()));
    std::fs::write(&tmp, bytes).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // Immutable in the store: read-only (plus exec for tools).
        let store_mode = if mode == 0o755 { 0o555 } else { 0o444 };
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(store_mode))
            .map_err(|e| format!("cannot chmod {}: {e}", tmp.display()))?;
    }
    match std::fs::rename(&tmp, &path) {
        Ok(()) => Ok(digest),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            if path.exists() {
                Ok(digest) // lost a race with an identical object
            } else {
                Err(format!("cannot store object {}: {e}", path.display()))
            }
        }
    }
}

fn generations(root: &Path) -> Vec<u64> {
    let mut out = Vec::new();
    if let Ok(read) = std::fs::read_dir(root.join("generations")) {
        for entry in read.flatten() {
            if let Some(n) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u64>().ok())
            {
                if entry.path().is_dir() {
                    out.push(n);
                }
            }
        }
    }
    out.sort_unstable();
    out
}

fn current_generation(root: &Path) -> Option<u64> {
    let target = std::fs::read_link(root.join("current")).ok()?;
    target.file_name()?.to_str()?.parse().ok()
}

fn swap_current(root: &Path, generation: u64) -> Result<(), String> {
    let tmp = root.join(format!(".current.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    #[cfg(unix)]
    std::os::unix::fs::symlink(format!("generations/{generation}"), &tmp)
        .map_err(|e| format!("cannot create current symlink: {e}"))?;
    #[cfg(not(unix))]
    return Err("oxpkg extra requires a unix host".into());
    #[cfg(unix)]
    std::fs::rename(&tmp, root.join("current"))
        .map_err(|e| format!("cannot swap current generation: {e}"))
}

#[derive(Clone, Debug)]
struct InstalledPackage {
    manifest: PackageManifest,
    manifest_text: String,
    manifest_sha256: String,
}

/// Load a generation's profile and stored manifests. Structural parse
/// only; signature re-verification is `verify`'s job (it has the key).
fn load_generation(root: &Path, generation: u64) -> Result<Vec<InstalledPackage>, String> {
    let dir = root.join("generations").join(generation.to_string());
    let profile = std::fs::read_to_string(dir.join("profile.txt"))
        .map_err(|e| format!("cannot read generation {generation} profile: {e}"))?;
    let mut lines = profile.lines();
    if lines.next() != Some(PROFILE_HEADER) {
        return Err(format!("generation {generation} profile header is bad"));
    }
    let mut packages = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let rest = line
            .strip_prefix("package=")
            .ok_or_else(|| format!("unknown profile line {line:?}"))?;
        let mut parts = rest.split_whitespace();
        let name = parts.next().ok_or("profile line missing name")?.to_string();
        let version = parts
            .next()
            .and_then(|p| p.strip_prefix("version="))
            .ok_or("profile line missing version")?
            .to_string();
        let manifest_sha256 = parts
            .next()
            .and_then(|p| p.strip_prefix("manifest_sha256="))
            .ok_or("profile line missing manifest_sha256")?
            .to_string();
        if !valid_extra_name(&name) {
            return Err(format!("invalid profile package name {name:?}"));
        }
        let manifest_text =
            std::fs::read_to_string(dir.join("manifests").join(format!("{name}.txt")))
                .map_err(|e| format!("cannot read stored manifest for {name}: {e}"))?;
        if sha256_hex(manifest_text.as_bytes()) != manifest_sha256 {
            return Err(format!(
                "stored manifest for {name} does not match profile hash"
            ));
        }
        // Strip the signature line for the structural parse.
        let body = manifest_text
            .rsplit_once("signature=")
            .map(|(body, _)| body)
            .ok_or_else(|| format!("stored manifest for {name} has no signature"))?;
        let manifest = PackageManifest::parse_body(body)?;
        if manifest.name != name || manifest.version != version {
            return Err(format!("stored manifest for {name} disagrees with profile"));
        }
        packages.push(InstalledPackage {
            manifest,
            manifest_text,
            manifest_sha256,
        });
    }
    packages.sort_by(|a, b| a.manifest.name.cmp(&b.manifest.name));
    Ok(packages)
}

fn current_packages(root: &Path) -> Result<Vec<InstalledPackage>, String> {
    match current_generation(root) {
        Some(generation) => load_generation(root, generation),
        None => Ok(Vec::new()),
    }
}

/// Build a new generation from `packages` and atomically make it
/// current. On any error the previous `current` is untouched.
fn activate(root: &Path, packages: &[InstalledPackage]) -> Result<u64, String> {
    // File-path conflicts across packages are refused before writing.
    let mut owners: BTreeMap<&str, &str> = BTreeMap::new();
    for package in packages {
        for file in &package.manifest.files {
            if let Some(other) = owners.insert(file.path.as_str(), package.manifest.name.as_str()) {
                return Err(format!(
                    "file conflict: {} is provided by both {other} and {}",
                    file.path, package.manifest.name
                ));
            }
        }
    }
    let next = generations(root).last().copied().unwrap_or(0) + 1;
    let gens_dir = root.join("generations");
    std::fs::create_dir_all(&gens_dir)
        .map_err(|e| format!("cannot create {}: {e}", gens_dir.display()))?;
    let tmp = gens_dir.join(format!(".tmp-{next}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let build = |tmp: &Path| -> Result<(), String> {
        std::fs::create_dir_all(tmp.join("manifests"))
            .map_err(|e| format!("cannot create generation: {e}"))?;
        let mut profile = format!("{PROFILE_HEADER}\n");
        for package in packages {
            profile.push_str(&format!(
                "package={} version={} manifest_sha256={}\n",
                package.manifest.name, package.manifest.version, package.manifest_sha256
            ));
            std::fs::write(
                tmp.join("manifests")
                    .join(format!("{}.txt", package.manifest.name)),
                &package.manifest_text,
            )
            .map_err(|e| format!("cannot write stored manifest: {e}"))?;
            for file in &package.manifest.files {
                let object = store_object_path(root, &file.sha256, file.mode);
                if !object.exists() {
                    return Err(format!(
                        "store object missing for {} {} ({})",
                        package.manifest.name, file.path, file.sha256
                    ));
                }
                let link = tmp.join(&file.path);
                if let Some(parent) = link.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
                }
                // Relative link: bin/x -> ../../../store/... so the
                // whole root can be moved without breaking tools.
                let ups = file.path.matches('/').count() + 2;
                let mut target = PathBuf::new();
                for _ in 0..ups {
                    target.push("..");
                }
                target.push("store");
                target.push("sha256");
                target.push(&file.sha256[..2]);
                target.push(format!("{}.{:o}", file.sha256, file.mode));
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &link)
                    .map_err(|e| format!("cannot link {}: {e}", link.display()))?;
                #[cfg(not(unix))]
                return Err("oxpkg extra requires a unix host".into());
            }
        }
        std::fs::write(tmp.join("profile.txt"), profile)
            .map_err(|e| format!("cannot write profile: {e}"))?;
        Ok(())
    };
    if let Err(e) = build(&tmp) {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    let dest = gens_dir.join(next.to_string());
    std::fs::rename(&tmp, &dest).map_err(|e| format!("cannot finalize generation {next}: {e}"))?;
    swap_current(root, next)?;
    Ok(next)
}

// ---------- repository operations ----------

/// Write verified bytes into the cache atomically. Callers only
/// pass bytes that have already passed signature/hash checks, so
/// the cache never holds unverified repository content.
fn cache_put(cache: &Path, relative: &str, bytes: &[u8]) -> Result<(), String> {
    let path = cache.join(relative);
    let dir = path.parent().ok_or("cache path has no parent")?;
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create cache dir {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(".tmp-{}-{}", std::process::id(), sha256_hex(bytes)));
    std::fs::write(&tmp, bytes)
        .map_err(|e| format!("cannot write cache {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| format!("cannot publish cache {}: {e}", path.display()))
}

fn cache_get(cache: &Path, relative: &str) -> Result<Vec<u8>, String> {
    let path = cache.join(relative);
    let meta = std::fs::symlink_metadata(&path).map_err(|e| {
        format!(
            "offline: {} is not in the verified cache ({e});              run once online to populate it",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "cache entry {} is not a regular file",
            path.display()
        ));
    }
    std::fs::read(&path).map_err(|e| format!("cannot read cache {}: {e}", path.display()))
}

/// Serial of the cached index, if a cached index exists and
/// verifies under a trusted key. A corrupt/unverifiable cache
/// yields `None` (the freshly verified index replaces it); it can
/// never *lower* the bar, only lose the anti-rollback check.
fn cached_index_serial(config: &Config) -> Option<u64> {
    let bytes = std::fs::read(config.cache.join("index.txt")).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    parse_index_any_key(&text, &config.pubkeys)
        .ok()
        .and_then(|(index, _)| index.serial)
}

/// Fetch (or read locally / from cache) and verify the signed
/// index. This always happens before any manifest or payload is
/// requested, and the returned key is pinned for the transaction.
fn load_index(
    config: &Config,
    transport: &mut Option<Box<dyn Transport>>,
) -> Result<(SignedIndex, VerifyingKey), String> {
    let keys = require_keys(config)?;
    let Some(base) = config.repo_base_url()? else {
        let path = config.repo.join("index.txt");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read repository index {}: {e}", path.display()))?;
        let (index, key) = parse_index_any_key(&text, &keys)?;
        check_index_freshness(&index, None)?;
        return Ok((index, key));
    };
    if config.offline {
        let bytes = cache_get(&config.cache, "index.txt")?;
        let text = String::from_utf8(bytes)
            .map_err(|_| "cached repository index is not UTF-8".to_string())?;
        let (index, key) = parse_index_any_key(&text, &keys)?;
        check_index_freshness(&index, None)?;
        return Ok((index, key));
    }
    let cached_serial = cached_index_serial(config);
    let url = base.join("index.txt")?;
    let bytes = extra_net::fetch(transport_mut(transport)?, &url, INDEX_MAX_BYTES).map_err(|e| {
        format!(
            "{e} (no silent fallback to the cache; re-run with --offline to use the last verified index explicitly)"
        )
    })?;
    let text = String::from_utf8(bytes).map_err(|_| "repository index is not UTF-8".to_string())?;
    // Verify before caching and before any further request.
    let (index, key) = parse_index_any_key(&text, &keys)?;
    check_index_freshness(&index, cached_serial)?;
    cache_put(&config.cache, "index.txt", text.as_bytes())?;
    Ok((index, key))
}

/// Lazily build the production HTTPS transport. Local-repo and
/// offline installs never construct it (and never touch the
/// network); tests inject their own transport instead.
fn transport_mut(transport: &mut Option<Box<dyn Transport>>) -> Result<&mut dyn Transport, String> {
    if transport.is_none() {
        *transport = Some(extra_net::production_transport()?);
    }
    Ok(transport.as_deref_mut().expect("transport just set"))
}

fn pick_entry<'a>(
    entries: &'a [IndexEntry],
    name: &str,
    version: Option<&str>,
) -> Result<&'a IndexEntry, String> {
    let mut candidates: Vec<&IndexEntry> = entries
        .iter()
        .filter(|e| e.name == name && version.is_none_or(|v| e.version == v))
        .collect();
    candidates.sort_by(|a, b| version_cmp(&a.version, &b.version));
    candidates.last().copied().ok_or_else(|| match version {
        Some(v) => format!("package {name}={v} not in signed index"),
        None => format!("package {name} not in signed index"),
    })
}

/// Read one repository file from the local tree, the verified
/// cache (`--offline`), or HTTPS. `relative` is always built from
/// validated name/version/payload-path segments. Network bytes
/// are returned unverified; the caller verifies, then caches via
/// `cache_put` — unverified bytes never enter the cache.
fn repo_file(
    config: &Config,
    base: Option<&Url>,
    transport: &mut Option<Box<dyn Transport>>,
    relative: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    match base {
        None => {
            let path = config.repo.join(relative);
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!("{} is not a regular file", path.display()));
            }
            if meta.len() > max_bytes {
                return Err(format!("{} exceeds {max_bytes} byte cap", path.display()));
            }
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))
        }
        Some(_) if config.offline => {
            let bytes = cache_get(&config.cache, relative)?;
            if bytes.len() as u64 > max_bytes {
                return Err(format!("cached {relative} exceeds {max_bytes} byte cap"));
            }
            Ok(bytes)
        }
        Some(base) => {
            let url = base.join(relative)?;
            extra_net::fetch(transport_mut(transport)?, &url, max_bytes)
        }
    }
}

/// Fetch and fully verify one package from the repository, storing
/// its payloads. Order is the trust chain: manifest hash against
/// the signed index -> manifest signature (same key as the index)
/// -> payload size/hash. Payloads are not requested until the
/// manifest verifies. Nothing is linked into a profile here.
fn fetch_package(
    config: &Config,
    base: Option<&Url>,
    transport: &mut Option<Box<dyn Transport>>,
    key: &VerifyingKey,
    entry: &IndexEntry,
) -> Result<InstalledPackage, String> {
    let prefix = format!("packages/{}/{}", entry.name, entry.version);
    let manifest_bytes = repo_file(
        config,
        base,
        transport,
        &format!("{prefix}/manifest.txt"),
        MANIFEST_MAX_BYTES,
    )
    .map_err(|e| {
        format!(
            "cannot fetch manifest for {} {}: {e}",
            entry.name, entry.version
        )
    })?;
    let manifest_text = String::from_utf8(manifest_bytes)
        .map_err(|_| format!("manifest for {} {} is not UTF-8", entry.name, entry.version))?;
    let manifest_sha256 = sha256_hex(manifest_text.as_bytes());
    if manifest_sha256 != entry.manifest_sha256 {
        return Err(format!(
            "manifest for {} {} does not match signed index hash",
            entry.name, entry.version
        ));
    }
    let manifest = PackageManifest::parse_signed(&manifest_text, key)?;
    if manifest.name != entry.name || manifest.version != entry.version {
        return Err(format!(
            "manifest identity {} {} disagrees with index {} {}",
            manifest.name, manifest.version, entry.name, entry.version
        ));
    }
    if manifest.arch != "any" && manifest.arch != std::env::consts::ARCH {
        return Err(format!(
            "package {} {} is for {}, this host is {}",
            manifest.name,
            manifest.version,
            manifest.arch,
            std::env::consts::ARCH
        ));
    }
    if base.is_some() && !config.offline {
        cache_put(
            &config.cache,
            &format!("{prefix}/manifest.txt"),
            manifest_text.as_bytes(),
        )?;
    }
    for file in &manifest.files {
        if file.size > PAYLOAD_MAX_BYTES {
            return Err(format!(
                "payload {} {} declares {} bytes, over the {PAYLOAD_MAX_BYTES} cap",
                manifest.name, file.path, file.size
            ));
        }
        let relative = format!("{prefix}/{}", file.path);
        let bytes = repo_file(config, base, transport, &relative, file.size)
            .map_err(|e| format!("cannot fetch payload {} {}: {e}", manifest.name, file.path))?;
        if bytes.len() as u64 != file.size || sha256_hex(&bytes) != file.sha256 {
            return Err(format!(
                "payload {} {} hash/size mismatch: refusing tampered package",
                manifest.name, file.path
            ));
        }
        if base.is_some() && !config.offline {
            cache_put(&config.cache, &relative, &bytes)?;
        }
        store_put(&config.root, &bytes, file.mode)?;
    }
    Ok(InstalledPackage {
        manifest,
        manifest_text,
        manifest_sha256,
    })
}

fn require_keys(config: &Config) -> Result<Vec<VerifyingKey>, String> {
    if config.pubkeys.is_empty() {
        return Err("no trusted public key (--pubkey, $OXPKG_EXTRA_PUBKEY, or \
             /etc/oxidation/oxpkg.pub): unsigned packages are refused"
            .to_string());
    }
    Ok(config.pubkeys.clone())
}

pub fn install(config: &Config, specs: &[String]) -> Result<String, String> {
    let mut transport: Option<Box<dyn Transport>> = None;
    install_with_transport(config, specs, &mut transport)
}

fn install_with_transport(
    config: &Config,
    specs: &[String],
    transport: &mut Option<Box<dyn Transport>>,
) -> Result<String, String> {
    if specs.is_empty() {
        return Err("install: expected at least one package name".into());
    }
    let base = config.repo_base_url()?;
    let (index, key) = load_index(config, transport)?;
    let entries = &index.entries;
    let _lock = Lock::acquire(&config.root)?;
    let existing = current_packages(&config.root)?;
    let mut by_name: BTreeMap<String, InstalledPackage> = existing
        .into_iter()
        .map(|p| (p.manifest.name.clone(), p))
        .collect();

    // Resolve requested packages plus transitive dependencies.
    // Dependencies already installed are kept as-is (no silent upgrade).
    let mut queue: Vec<(String, Option<String>, bool)> = Vec::new();
    for spec in specs {
        let (name, version) = match spec.split_once('=') {
            Some((n, v)) => (n.to_string(), Some(v.to_string())),
            None => (spec.clone(), None),
        };
        if !valid_extra_name(&name) || version.as_deref().is_some_and(|v| !valid_version(v)) {
            return Err(format!("invalid package spec {spec:?}"));
        }
        queue.push((name, version, true));
    }
    let mut resolved: Vec<String> = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    while let Some((name, version, requested)) = queue.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if !requested && by_name.contains_key(&name) {
            continue;
        }
        let entry = pick_entry(entries, &name, version.as_deref())?.clone();
        if by_name
            .get(&name)
            .is_some_and(|p| p.manifest.version == entry.version)
        {
            resolved.push(format!("{name} {} already installed", entry.version));
            continue;
        }
        let package = fetch_package(config, base.as_ref(), transport, &key, &entry)?;
        for dep in &package.manifest.depends {
            queue.push((dep.clone(), None, false));
        }
        resolved.push(format!(
            "install {} {} ({} files)",
            package.manifest.name,
            package.manifest.version,
            package.manifest.files.len()
        ));
        by_name.insert(name, package);
    }
    // Dependency closure check against the final profile.
    for package in by_name.values() {
        for dep in &package.manifest.depends {
            if !by_name.contains_key(dep) {
                return Err(format!(
                    "package {} depends on {dep}, which is not installed or in the index",
                    package.manifest.name
                ));
            }
        }
    }
    let packages: Vec<InstalledPackage> = by_name.into_values().collect();
    let generation = activate(&config.root, &packages)?;
    resolved.sort();
    Ok(format!(
        "{}\ngeneration {generation} is now current ({} packages)",
        resolved.join("\n"),
        packages.len()
    ))
}

pub fn remove(config: &Config, names: &[String]) -> Result<String, String> {
    if names.is_empty() {
        return Err("remove: expected at least one package name".into());
    }
    let _lock = Lock::acquire(&config.root)?;
    let existing = current_packages(&config.root)?;
    for name in names {
        if !existing.iter().any(|p| &p.manifest.name == name) {
            return Err(format!("package {name} is not installed"));
        }
    }
    let remaining: Vec<InstalledPackage> = existing
        .into_iter()
        .filter(|p| !names.contains(&p.manifest.name))
        .collect();
    for package in &remaining {
        for dep in &package.manifest.depends {
            if names.contains(dep) {
                return Err(format!(
                    "cannot remove {dep}: {} depends on it",
                    package.manifest.name
                ));
            }
        }
    }
    let generation = activate(&config.root, &remaining)?;
    Ok(format!(
        "removed {}\ngeneration {generation} is now current ({} packages)",
        names.join(", "),
        remaining.len()
    ))
}

pub fn list(config: &Config, available: bool) -> Result<String, String> {
    let mut transport: Option<Box<dyn Transport>> = None;
    list_with_transport(config, available, &mut transport)
}

fn list_with_transport(
    config: &Config,
    available: bool,
    transport: &mut Option<Box<dyn Transport>>,
) -> Result<String, String> {
    if available {
        // Index only: listing never downloads manifests or payloads.
        let (index, _key) = load_index(config, transport)?;
        let mut entries = index.entries;
        entries.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| version_cmp(&a.version, &b.version))
        });
        if entries.is_empty() {
            return Ok("signed index is empty".into());
        }
        return Ok(entries
            .iter()
            .map(|e| format!("{} {}", e.name, e.version))
            .collect::<Vec<_>>()
            .join("\n"));
    }
    let Some(generation) = current_generation(&config.root) else {
        return Ok("no extra packages installed (no generation yet)".into());
    };
    let packages = load_generation(&config.root, generation)?;
    if packages.is_empty() {
        return Ok(format!("generation {generation}: no packages"));
    }
    let mut out = format!("generation {generation} (current):");
    for package in &packages {
        out.push_str(&format!(
            "\n{} {}",
            package.manifest.name, package.manifest.version
        ));
    }
    Ok(out)
}

pub fn verify(config: &Config) -> Result<String, String> {
    let keys = require_keys(config)?;
    let Some(generation) = current_generation(&config.root) else {
        return Err("nothing installed: no current generation to verify".into());
    };
    let packages = load_generation(&config.root, generation)?;
    let gen_dir = config.root.join("generations").join(generation.to_string());
    let mut files = 0usize;
    for package in &packages {
        // Re-verify the stored manifest signature, not just its
        // hash, under any currently trusted key (rotation overlap).
        let reparsed = keys
            .iter()
            .find_map(|key| PackageManifest::parse_signed(&package.manifest_text, key).ok())
            .ok_or_else(|| {
                format!(
                    "stored manifest for {} does not verify under any trusted key",
                    package.manifest.name
                )
            })?;
        if reparsed != package.manifest {
            return Err(format!(
                "stored manifest for {} changed after signing",
                package.manifest.name
            ));
        }
        for file in &package.manifest.files {
            let object = store_object_path(&config.root, &file.sha256, file.mode);
            let bytes = std::fs::read(&object).map_err(|e| {
                format!(
                    "store object for {} {} unreadable: {e}",
                    package.manifest.name, file.path
                )
            })?;
            if bytes.len() as u64 != file.size || sha256_hex(&bytes) != file.sha256 {
                return Err(format!(
                    "store object corrupt for {} {}",
                    package.manifest.name, file.path
                ));
            }
            let linked = std::fs::read(gen_dir.join(&file.path)).map_err(|e| {
                format!(
                    "profile file {} {} unreadable: {e}",
                    package.manifest.name, file.path
                )
            })?;
            if sha256_hex(&linked) != file.sha256 {
                return Err(format!(
                    "profile file {} {} does not match manifest hash",
                    package.manifest.name, file.path
                ));
            }
            files += 1;
        }
    }
    Ok(format!(
        "verify ok: generation {generation}, {} packages, {files} files, \
         signatures and hashes valid",
        packages.len()
    ))
}

pub fn rollback(config: &Config, to: Option<u64>) -> Result<String, String> {
    let _lock = Lock::acquire(&config.root)?;
    let current =
        current_generation(&config.root).ok_or("no current generation: nothing to roll back")?;
    let target = match to {
        Some(n) => {
            if n == current {
                return Err(format!("generation {n} is already current"));
            }
            if !generations(&config.root).contains(&n) {
                return Err(format!("generation {n} does not exist"));
            }
            n
        }
        None => generations(&config.root)
            .into_iter()
            .rev()
            .find(|n| *n < current)
            .ok_or("no earlier generation to roll back to")?,
    };
    // Prove the target profile is readable before swapping to it.
    let packages = load_generation(&config.root, target)?;
    swap_current(&config.root, target)?;
    Ok(format!(
        "rolled back: generation {current} -> {target} ({} packages); \
         generation {current} is kept (rollback --to {current} undoes this)",
        packages.len()
    ))
}

// ---------- maintainer operations ----------

fn collect_source_files(src: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to pack symlink {}",
                path.strip_prefix(src).unwrap_or(&path).display()
            ));
        }
        if meta.is_dir() {
            collect_source_files(src, &path, out)?;
        } else if meta.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn pack(
    src: &Path,
    name: &str,
    version: &str,
    arch: &str,
    depends: &[String],
    signing_key: &SigningKey,
    repo: &Path,
) -> Result<String, String> {
    if !valid_extra_name(name) || !valid_version(version) || !valid_arch(arch) {
        return Err(format!(
            "invalid name/version/arch: {name} {version} {arch}"
        ));
    }
    let dest = repo.join("packages").join(name).join(version);
    if dest.exists() {
        return Err(format!(
            "{} already exists: published versions are immutable, bump the version",
            dest.display()
        ));
    }
    let mut source_files = Vec::new();
    collect_source_files(src, src, &mut source_files)?;
    if source_files.is_empty() {
        return Err(format!("no files under {}", src.display()));
    }
    let mut files = Vec::new();
    let mut payloads: Vec<(String, Vec<u8>)> = Vec::new();
    for path in &source_files {
        let rel = path
            .strip_prefix(src)
            .map_err(|_| "source file outside src")?
            .to_string_lossy()
            .replace('\\', "/");
        if !valid_payload_path(&rel) {
            return Err(format!(
                "payload path {rel:?} not allowed (bin/, share/, libexec/ only)"
            ));
        }
        let bytes =
            std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            let raw = std::fs::metadata(path)
                .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
                .permissions()
                .mode();
            if raw & 0o111 != 0 {
                0o755
            } else {
                0o644
            }
        };
        #[cfg(not(unix))]
        let mode = 0o644;
        files.push(FileEntry {
            path: rel.clone(),
            sha256: sha256_hex(&bytes),
            size: bytes.len() as u64,
            mode,
        });
        payloads.push((rel, bytes));
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut depends = depends.to_vec();
    depends.sort();
    depends.dedup();
    let manifest = PackageManifest {
        name: name.to_string(),
        version: version.to_string(),
        arch: arch.to_string(),
        depends,
        files,
    };
    manifest.validate()?;
    let manifest_text = sign_canonical(&manifest.canonical(), signing_key);
    for (rel, bytes) in &payloads {
        let out_path = dest.join(rel);
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        std::fs::write(&out_path, bytes)
            .map_err(|e| format!("cannot write {}: {e}", out_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = manifest
                .files
                .iter()
                .find(|f| &f.path == rel)
                .map_or(0o644, |f| f.mode);
            let _ = std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(mode));
        }
    }
    std::fs::create_dir_all(&dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
    std::fs::write(dest.join("manifest.txt"), &manifest_text)
        .map_err(|e| format!("cannot write manifest: {e}"))?;
    Ok(format!(
        "packed {name} {version} ({} files) into {}; run `oxpkg extra index` to publish",
        manifest.files.len(),
        dest.display()
    ))
}

#[cfg(test)]
pub fn build_index(repo: &Path, signing_key: &SigningKey) -> Result<String, String> {
    build_index_serial(repo, signing_key, None)
}

pub fn build_index_serial(
    repo: &Path,
    signing_key: &SigningKey,
    serial: Option<u64>,
) -> Result<String, String> {
    let packages_dir = repo.join("packages");
    let mut entries = Vec::new();
    let names = std::fs::read_dir(&packages_dir)
        .map_err(|e| format!("cannot read {}: {e}", packages_dir.display()))?;
    for name_entry in names.flatten() {
        if !name_entry.path().is_dir() {
            continue;
        }
        let versions = std::fs::read_dir(name_entry.path())
            .map_err(|e| format!("cannot read {}: {e}", name_entry.path().display()))?;
        for version_entry in versions.flatten() {
            if !version_entry.path().is_dir() {
                continue;
            }
            let manifest_path = version_entry.path().join("manifest.txt");
            let text = std::fs::read_to_string(&manifest_path)
                .map_err(|e| format!("cannot read {}: {e}", manifest_path.display()))?;
            // Only index packages signed by this key: the index must
            // never vouch for a manifest the key did not sign.
            let manifest = PackageManifest::parse_signed(&text, &signing_key.verifying_key())
                .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
            entries.push(IndexEntry {
                name: manifest.name,
                version: manifest.version,
                manifest_sha256: sha256_hex(text.as_bytes()),
            });
        }
    }
    entries.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| version_cmp(&a.version, &b.version))
    });
    // Default serial: publication time. Clients refuse a serial
    // lower than their cached one, so a replayed old index cannot
    // pin them to old packages. Maintainers may pin --serial for
    // reproducible rehearsals; it must never go backwards.
    let serial = serial.or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs())
    });
    let text = sign_canonical(&index_canonical(&entries, serial), signing_key);
    let tmp = repo.join(format!(".index.tmp-{}", std::process::id()));
    std::fs::write(&tmp, text).map_err(|e| format!("cannot write index: {e}"))?;
    std::fs::rename(&tmp, repo.join("index.txt"))
        .map_err(|e| format!("cannot publish index: {e}"))?;
    Ok(format!(
        "signed index written: {} package versions, serial {}",
        entries.len(),
        serial
            .map(|s| s.to_string())
            .unwrap_or_else(|| "none".into())
    ))
}

pub fn keygen(out_prefix: &Path) -> Result<String, String> {
    let key_path = out_prefix.with_extension("key");
    let pub_path = out_prefix.with_extension("pub");
    if key_path.exists() || pub_path.exists() {
        return Err(format!(
            "{} or {} already exists: refusing to overwrite a signing key",
            key_path.display(),
            pub_path.display()
        ));
    }
    use std::io::Read as _;
    let mut seed = Vec::with_capacity(32);
    std::fs::File::open("/dev/urandom")
        .and_then(|f| f.take(32).read_to_end(&mut seed))
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    let array: [u8; 32] = seed
        .try_into()
        .map_err(|_| "short read from /dev/urandom")?;
    let signing = SigningKey::from_bytes(&array);
    std::fs::write(&key_path, format!("{}\n", hex_encode(&array)))
        .map_err(|e| format!("cannot write {}: {e}", key_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot chmod {}: {e}", key_path.display()))?;
    }
    std::fs::write(
        &pub_path,
        format!("{}\n", hex_encode(signing.verifying_key().as_bytes())),
    )
    .map_err(|e| format!("cannot write {}: {e}", pub_path.display()))?;
    Ok(format!(
        "signing key {} (keep offline, mode 600)\npublic key {} (ship as /etc/oxidation/oxpkg.pub)",
        key_path.display(),
        pub_path.display()
    ))
}

// ---------- CLI ----------

fn opt_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn positionals(args: &[String]) -> Vec<String> {
    const FLAGS_WITH_VALUE: [&str; 12] = [
        "--root",
        "--repo",
        "--repo-url",
        "--cache",
        "--pubkey",
        "--to",
        "--src",
        "--name",
        "--version",
        "--arch",
        "--depends",
        "--serial",
    ];
    const FLAGS_WITH_VALUE2: [&str; 2] = ["--signing-key", "--out-prefix"];
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if FLAGS_WITH_VALUE.contains(&arg.as_str()) || FLAGS_WITH_VALUE2.contains(&arg.as_str()) {
            i += 2;
        } else if arg == "--available" || arg == "--offline" {
            i += 1;
        } else {
            out.push(arg.clone());
            i += 1;
        }
    }
    out
}

fn config_from_args(args: &[String]) -> Result<Config, String> {
    let root = opt_value(args, "--root")
        .or_else(|| std::env::var("OXPKG_EXTRA_ROOT").ok())
        .unwrap_or_else(|| "/var/lib/oxpkg/extra".into());
    let repo = opt_value(args, "--repo")
        .or_else(|| std::env::var("OXPKG_EXTRA_REPO").ok())
        .unwrap_or_else(|| "/var/lib/oxpkg/repo".into());
    let repo_url =
        opt_value(args, "--repo-url").or_else(|| std::env::var("OXPKG_EXTRA_REPO_URL").ok());
    if let Some(url) = &repo_url {
        // Validate (https only, no credentials/query) up front so a
        // bad URL fails before any lock or network activity.
        Url::parse_base(url)?;
    }
    let cache = opt_value(args, "--cache")
        .or_else(|| std::env::var("OXPKG_EXTRA_CACHE").ok())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(&root).join("cache"));
    let offline = args.iter().any(|a| a == "--offline");
    let pubkey_path = opt_value(args, "--pubkey")
        .or_else(|| std::env::var("OXPKG_EXTRA_PUBKEY").ok())
        .unwrap_or_else(|| "/etc/oxidation/oxpkg.pub".into());
    // A missing default key is not an error here: list/remove/rollback
    // work without one, install/verify refuse via require_key. An
    // explicitly named key that cannot be read is an error.
    let explicit =
        opt_value(args, "--pubkey").is_some() || std::env::var_os("OXPKG_EXTRA_PUBKEY").is_some();
    let pubkeys = if Path::new(&pubkey_path).exists() || explicit {
        load_pubkeys(Path::new(&pubkey_path))?
    } else {
        Vec::new()
    };
    Ok(Config {
        root: PathBuf::from(root),
        repo: PathBuf::from(repo),
        repo_url,
        cache,
        offline,
        pubkeys,
    })
}

pub fn run(args: &[String]) -> (String, u8) {
    let Some(command) = args.first().map(String::as_str) else {
        return (EXTRA_USAGE.into(), 0);
    };
    let rest = &args[1..];
    let result: Result<String, String> = (|| match command {
        "install" => install(&config_from_args(rest)?, &positionals(rest)),
        "remove" => remove(&config_from_args(rest)?, &positionals(rest)),
        "list" => list(
            &config_from_args(rest)?,
            rest.iter().any(|a| a == "--available"),
        ),
        "verify" => verify(&config_from_args(rest)?),
        "rollback" => {
            let to = opt_value(rest, "--to")
                .map(|v| v.parse::<u64>().map_err(|_| format!("bad --to {v:?}")))
                .transpose()?;
            rollback(&config_from_args(rest)?, to)
        }
        "keygen" => {
            let prefix =
                opt_value(rest, "--out-prefix").ok_or("keygen: --out-prefix PATH required")?;
            keygen(Path::new(&prefix))
        }
        "pack" => {
            let src = opt_value(rest, "--src").ok_or("pack: --src DIR required")?;
            let name = opt_value(rest, "--name").ok_or("pack: --name NAME required")?;
            let version = opt_value(rest, "--version").ok_or("pack: --version VER required")?;
            let arch = opt_value(rest, "--arch").unwrap_or_else(|| "any".into());
            let depends: Vec<String> = opt_value(rest, "--depends")
                .map(|v| {
                    v.split(',')
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let key_path =
                opt_value(rest, "--signing-key").ok_or("pack: --signing-key FILE required")?;
            let repo = opt_value(rest, "--repo")
                .or_else(|| std::env::var("OXPKG_EXTRA_REPO").ok())
                .ok_or("pack: --repo DIR required")?;
            pack(
                Path::new(&src),
                &name,
                &version,
                &arch,
                &depends,
                &load_signing_key(Path::new(&key_path))?,
                Path::new(&repo),
            )
        }
        "index" => {
            let repo = opt_value(rest, "--repo")
                .or_else(|| std::env::var("OXPKG_EXTRA_REPO").ok())
                .ok_or("index: --repo DIR required")?;
            let key_path =
                opt_value(rest, "--signing-key").ok_or("index: --signing-key FILE required")?;
            let serial = opt_value(rest, "--serial")
                .map(|v| v.parse::<u64>().map_err(|_| format!("bad --serial {v:?}")))
                .transpose()?;
            build_index_serial(
                Path::new(&repo),
                &load_signing_key(Path::new(&key_path))?,
                serial,
            )
        }
        "--help" | "-h" | "help" => Ok(EXTRA_USAGE.into()),
        other => Err(format!("unknown extra command {other:?}\n\n{EXTRA_USAGE}")),
    })();
    match result {
        Ok(out) => (out, 0),
        Err(e) => (format!("oxpkg extra {command}: {e}"), 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oxpkg-extra-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Build a signed repo with hello-ox 1.0.0 + 2.0.0 and a
    /// dependency libhello, returning (base, config).
    fn fixture(tag: &str) -> (PathBuf, Config) {
        let base = temp_dir(tag);
        let repo = base.join("repo");
        let key = test_key();
        let make = |name: &str, version: &str, body: &str, depends: &[String]| {
            let src = base.join(format!("src-{name}-{version}"));
            std::fs::create_dir_all(src.join("bin")).unwrap();
            std::fs::create_dir_all(src.join("share").join(name)).unwrap();
            let tool = src.join("bin").join(name);
            std::fs::write(&tool, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            std::fs::write(
                src.join("share").join(name).join("README"),
                format!("{name} {version}\n"),
            )
            .unwrap();
            pack(&src, name, version, "any", depends, &key, &repo).unwrap();
        };
        make("libhello", "1.0.0", "#!/bin/sh\necho libhello\n", &[]);
        make(
            "hello-ox",
            "1.0.0",
            "#!/bin/sh\necho hello-ox 1.0.0\n",
            &["libhello".to_string()],
        );
        make(
            "hello-ox",
            "2.0.0",
            "#!/bin/sh\necho hello-ox 2.0.0\n",
            &["libhello".to_string()],
        );
        build_index(&repo, &key).unwrap();
        let config = Config {
            root: base.join("root"),
            repo,
            repo_url: None,
            cache: base.join("cache"),
            offline: false,
            pubkeys: vec![key.verifying_key()],
        };
        (base, config)
    }

    #[test]
    fn install_list_verify_upgrade_rollback_remove() {
        let (_base, config) = fixture("lifecycle");
        let out = install(&config, &["hello-ox=1.0.0".into()]).unwrap();
        assert!(out.contains("install hello-ox 1.0.0"), "{out}");
        assert!(out.contains("install libhello 1.0.0"), "{out}");
        let tool = config.root.join("current/bin/hello-ox");
        assert_eq!(
            std::fs::read_to_string(&tool).unwrap(),
            "#!/bin/sh\necho hello-ox 1.0.0\n"
        );
        let listed = list(&config, false).unwrap();
        assert!(listed.contains("hello-ox 1.0.0"), "{listed}");
        assert!(listed.contains("libhello 1.0.0"), "{listed}");
        assert!(verify(&config).unwrap().contains("verify ok"));
        // Content-addressed: object name is the payload hash.
        let digest = sha256_hex(b"#!/bin/sh\necho hello-ox 1.0.0\n");
        assert!(store_object_path(&config.root, &digest, 0o755).exists());

        install(&config, &["hello-ox".into()]).unwrap(); // newest = 2.0.0
        assert!(list(&config, false).unwrap().contains("hello-ox 2.0.0"));
        let out = rollback(&config, None).unwrap();
        assert!(out.contains("rolled back"), "{out}");
        assert!(list(&config, false).unwrap().contains("hello-ox 1.0.0"));
        assert!(verify(&config).unwrap().contains("verify ok"));

        // Dependency guard, then clean removal.
        assert!(remove(&config, &["libhello".into()]).is_err());
        remove(&config, &["hello-ox".into(), "libhello".into()]).unwrap();
        assert!(list(&config, false).unwrap().contains("no packages"));
    }

    #[test]
    fn unsigned_and_tampered_are_refused_and_current_untouched() {
        let (_base, config) = fixture("tamper");
        install(&config, &["hello-ox=1.0.0".into()]).unwrap();
        let generation_before = current_generation(&config.root);

        // No trusted key: refuse.
        let mut no_key = config.clone();
        no_key.pubkeys = Vec::new();
        assert!(install(&no_key, &["hello-ox".into()]).is_err());
        assert!(verify(&no_key).is_err());

        // Wrong key: index signature fails.
        let mut wrong = config.clone();
        wrong.pubkeys = vec![SigningKey::from_bytes(&[7u8; 32]).verifying_key()];
        assert!(install(&wrong, &["hello-ox".into()]).is_err());

        // Tampered payload after signing: hash mismatch.
        let payload = config.repo.join("packages/hello-ox/2.0.0/bin/hello-ox");
        std::fs::write(&payload, "#!/bin/sh\necho pwned\n").unwrap();
        let err = install(&config, &["hello-ox=2.0.0".into()]).unwrap_err();
        assert!(err.contains("hash/size mismatch"), "{err}");
        assert_eq!(current_generation(&config.root), generation_before);
        assert!(verify(&config).unwrap().contains("verify ok"));
    }

    #[test]
    fn unsigned_index_and_manifest_are_refused() {
        let (_base, config) = fixture("unsigned");
        let index_path = config.repo.join("index.txt");
        let signed = std::fs::read_to_string(&index_path).unwrap();
        let unsigned = signed.rsplit_once("signature=").unwrap().0.to_string();
        std::fs::write(&index_path, unsigned).unwrap();
        let err = install(&config, &["hello-ox".into()]).unwrap_err();
        assert!(err.contains("unsigned"), "{err}");
    }

    #[test]
    fn path_and_name_rules() {
        assert!(valid_payload_path("bin/hello-ox"));
        assert!(valid_payload_path("share/hello-ox/README"));
        assert!(!valid_payload_path("../etc/passwd"));
        assert!(!valid_payload_path("bin/../../etc/passwd"));
        assert!(!valid_payload_path("/bin/hello"));
        assert!(!valid_payload_path("etc/cron.d/x"));
        assert!(!valid_payload_path("lib/libc.so"));
        assert!(!valid_payload_path("manifest.txt"));
        // Non-canonical spellings of an allowed path must not pass:
        // activation counts raw '/' for the relative store symlink
        // depth and keys file-conflict checks on the raw string, so
        // "bin//x" / "bin/./x" would link one level too high and
        // bypass a "bin/x" conflict.
        assert!(!valid_payload_path("bin//hello-ox"));
        assert!(!valid_payload_path("bin/./hello-ox"));
        assert!(!valid_payload_path("bin/hello-ox/"));
        assert!(valid_payload_path("bin/.hello-ox"));
        assert!(valid_extra_name("hello-ox"));
        assert!(!valid_extra_name("../hello"));
        assert!(!valid_extra_name("-hello"));
        assert_eq!(version_cmp("1.10.0", "1.9.0"), std::cmp::Ordering::Greater);
    }

    // ---------- pure parser edge cases (fuzz surface) ----------
    //
    // The signed-document parsers are exposed for fuzzing
    // (parse_signed_* / parse_*_body_unverified / parse_pubkeys);
    // these pin the structural rules the fuzzer explores around:
    // duplicate singleton fields and duplicate index entries are
    // refused (never silent last-wins), truncated/oversized
    // fields fail closed, and signature metadata must be exact.

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn manifest_body() -> String {
        format!(
            "{PACKAGE_HEADER}\nname=hello-ox\nversion=1.0.0\narch=any\n\
             file=bin/hello-ox sha256={HASH} size=3 mode=755\n"
        )
    }

    fn index_body() -> String {
        format!(
            "{INDEX_HEADER}\nserial=7\n\
             package=hello-ox version=1.0.0 manifest_sha256={HASH}\n"
        )
    }

    #[test]
    fn parser_bodies_accept_canonical_and_reject_duplicates() {
        assert!(parse_manifest_body_unverified(&manifest_body()).is_ok());
        assert!(parse_index_body_unverified(&index_body()).is_ok());
        for dup in [
            format!("{}name=other\n", manifest_body()),
            format!("{}version=2.0.0\n", manifest_body()),
            format!("{}arch=x86_64\n", manifest_body()),
            // Duplicate payload path (already refused by validate).
            format!(
                "{}file=bin/hello-ox sha256={HASH} size=3 mode=755\n",
                manifest_body()
            ),
        ] {
            assert!(parse_manifest_body_unverified(&dup).is_err(), "{dup}");
        }
        for dup in [
            format!("{}serial=8\n", index_body()),
            format!("{}expires=1\nexpires=2\n", index_body()),
            // Same name+version twice, even with another hash:
            // pick_entry must never silently take the later line.
            format!(
                "{}package=hello-ox version=1.0.0 manifest_sha256={}\n",
                index_body(),
                "b".repeat(64)
            ),
        ] {
            assert!(parse_index_body_unverified(&dup).is_err(), "{dup}");
        }
        // Same name, different version is the normal multi-version
        // index and stays accepted.
        let multi = format!(
            "{}package=hello-ox version=2.0.0 manifest_sha256={HASH}\n",
            index_body()
        );
        assert_eq!(
            parse_index_body_unverified(&multi).unwrap().entries.len(),
            2
        );
    }

    #[test]
    fn parser_bodies_reject_truncated_and_oversized_fields() {
        for bad in [
            String::new(),
            PACKAGE_HEADER.to_string(),
            format!("{PACKAGE_HEADER}\nname=hello-ox\n"),
            // Truncated file line: missing size/mode.
            format!(
                "{PACKAGE_HEADER}\nname=hello-ox\nversion=1.0.0\narch=any\n\
                 file=bin/hello-ox sha256={HASH}\n"
            ),
            // Oversized size / mode numerals overflow their types.
            format!(
                "{PACKAGE_HEADER}\nname=hello-ox\nversion=1.0.0\narch=any\n\
                 file=bin/hello-ox sha256={HASH} size={} mode=755\n",
                "9".repeat(40)
            ),
            format!(
                "{PACKAGE_HEADER}\nname=hello-ox\nversion=1.0.0\narch=any\n\
                 file=bin/hello-ox sha256={HASH} size=3 mode={}\n",
                "7".repeat(40)
            ),
            // Name past the 64-char cap.
            format!(
                "{PACKAGE_HEADER}\nname={}\nversion=1.0.0\narch=any\n\
                 file=bin/hello-ox sha256={HASH} size=3 mode=755\n",
                "a".repeat(65)
            ),
            // Unknown line is never ignored.
            format!("{}surprise=1\n", manifest_body()),
        ] {
            assert!(parse_manifest_body_unverified(&bad).is_err(), "{bad}");
        }
        for bad in [
            String::new(),
            INDEX_HEADER.to_string() + "\nserial=" + &"9".repeat(40) + "\n",
            format!("{INDEX_HEADER}\npackage=hello-ox version=1.0.0\n"),
            format!("{INDEX_HEADER}\nunknown=1\n"),
        ] {
            assert!(parse_index_body_unverified(&bad).is_err(), "{bad}");
        }
        // Empty index (header only) is structurally valid; the
        // install path reports the package as absent.
        assert!(parse_index_body_unverified(&format!("{INDEX_HEADER}\n"))
            .unwrap()
            .entries
            .is_empty());
    }

    #[test]
    fn signed_parsers_require_exact_signature_metadata() {
        let key = test_key();
        let pubkey = key.verifying_key().to_bytes();
        let signed_index = sign_canonical(&index_body(), &key);
        let signed_manifest = sign_canonical(&manifest_body(), &key);
        assert!(parse_signed_index(&signed_index, &pubkey).is_ok());
        assert!(parse_signed_manifest(&signed_manifest, &pubkey).is_ok());
        // Wrong key, missing signature, truncated signature,
        // trailing data after the signature, and a body tampered
        // after signing all refuse.
        let wrong = SigningKey::from_bytes(&[7u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(parse_signed_index(&signed_index, &wrong).is_err());
        assert!(parse_signed_index(&index_body(), &pubkey).is_err());
        assert!(parse_signed_index(&signed_index[..signed_index.len() - 10], &pubkey).is_err());
        assert!(parse_signed_index(&format!("{signed_index}extra\n"), &pubkey).is_err());
        let tampered = signed_manifest.replace("version=1.0.0", "version=9.9.9");
        assert!(parse_signed_manifest(&tampered, &pubkey).is_err());
        // Non-hex and short signature values refuse before verify.
        assert!(parse_signed_index(&format!("{}signature=zz\n", index_body()), &pubkey).is_err());
        assert!(parse_signed_index(
            &format!("{}signature={}\n", index_body(), "ab".repeat(32)),
            &pubkey
        )
        .is_err());
    }

    #[test]
    fn pubkeys_parse_is_strict_per_line() {
        let key = test_key().verifying_key().to_bytes();
        let hex = hex_encode(&key);
        let text = format!("# rotation overlap\n\n{hex}\n  {hex}  \n");
        assert_eq!(parse_pubkeys(&text).unwrap(), vec![key, key]);
        assert!(parse_pubkeys("").unwrap().is_empty());
        assert!(parse_pubkeys("# only comments\n").unwrap().is_empty());
        for bad in [
            "zz".to_string(),
            hex[..62].to_string(),       // truncated key
            format!("{hex}00"),          // oversized key
            format!("{hex} trailing"),   // junk after key
            format!("{hex}\nnot-a-key"), // one bad line poisons all
        ] {
            assert!(parse_pubkeys(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pubkeys_and_index_duplicates_are_bounded() {
        let hex = hex_encode(&test_key().verifying_key().to_bytes());
        let at_cap = format!("{hex}\n").repeat(MAX_TRUSTED_KEYS);
        assert_eq!(parse_pubkeys(&at_cap).unwrap().len(), MAX_TRUSTED_KEYS);
        let over_cap = format!("{hex}\n").repeat(MAX_TRUSTED_KEYS + 1);
        let err = parse_pubkeys(&over_cap).unwrap_err();
        assert!(err.contains("more than"), "{err}");
        // A large index parses, and a duplicate at the very end
        // is still refused (set lookup, not a linear scan).
        let sha = "a".repeat(64);
        let mut body = String::from("oxidation-oxpkg-index v1\n");
        for i in 0..5000 {
            body.push_str(&format!(
                "package=pkg{i} version=1.0.0 manifest_sha256={sha}\n"
            ));
        }
        assert_eq!(parse_index_body(&body).unwrap().entries.len(), 5000);
        body.push_str(&format!(
            "package=pkg0 version=1.0.0 manifest_sha256={sha}\n"
        ));
        let err = parse_index_body(&body).unwrap_err();
        assert!(err.contains("duplicate index entry"), "{err}");
    }

    #[test]
    fn available_list_and_unknown_package() {
        let (_base, config) = fixture("available");
        let listed = list(&config, true).unwrap();
        assert!(listed.contains("hello-ox 1.0.0"), "{listed}");
        assert!(listed.contains("hello-ox 2.0.0"), "{listed}");
        assert!(install(&config, &["nope".into()]).is_err());
        assert!(rollback(&config, None).is_err());
    }
    // ---------- network fetch (local test server) ----------
    //
    // The production transport is HTTPS-only; these tests inject a
    // plain-TCP transport to a loopback server so the identical
    // redirect/cap/verify-before-blob code path runs over a real
    // socket. Nothing here weakens the shipped client: the test
    // transport exists only under #[cfg(test)].

    use std::io::{Read as _, Write as _};
    use std::sync::{Arc, Mutex};

    type ResponseSpec = (u16, Vec<(String, String)>, Vec<u8>, bool);

    #[derive(Clone)]
    struct TestServer {
        port: u16,
        routes: Arc<Mutex<BTreeMap<String, ResponseSpec>>>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl TestServer {
        fn start(routes: BTreeMap<String, ResponseSpec>) -> TestServer {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = TestServer {
                port,
                routes: Arc::new(Mutex::new(routes)),
                requests: Arc::new(Mutex::new(Vec::new())),
            };
            let thread_server = server.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let server = thread_server.clone();
                    std::thread::spawn(move || {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match stream.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                Err(_) => return,
                            }
                        }
                        let request = String::from_utf8_lossy(&buf).into_owned();
                        let path = request
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/")
                            .split('?')
                            .next()
                            .unwrap_or("/")
                            .to_string();
                        server.requests.lock().unwrap().push(request);
                        let spec = server
                            .routes
                            .lock()
                            .unwrap()
                            .get(&path)
                            .cloned()
                            .unwrap_or((404, Vec::new(), b"not found".to_vec(), false));
                        let (status, headers, body, chunked) = spec;
                        let mut head = format!("HTTP/1.1 {status} X\r\n");
                        for (name, value) in &headers {
                            head.push_str(&format!("{name}: {value}\r\n"));
                        }
                        if chunked {
                            head.push_str("Transfer-Encoding: chunked\r\n\r\n");
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(format!("{:x}\r\n", body.len()).as_bytes());
                            let _ = stream.write_all(&body);
                            let _ = stream.write_all(b"\r\n0\r\n\r\n");
                        } else {
                            head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(&body);
                        }
                        let _ = stream.flush();
                    });
                }
            });
            server
        }

        fn requested_paths(&self) -> Vec<String> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .map(|r| {
                    r.split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .split('?')
                        .next()
                        .unwrap_or("/")
                        .to_string()
                })
                .collect()
        }

        fn set(&self, path: &str, spec: ResponseSpec) {
            self.routes.lock().unwrap().insert(path.to_string(), spec);
        }
    }

    /// Plain-TCP transport to the loopback test server. The URL is
    /// still https:// (all URL/redirect rules apply); only the
    /// socket is unencrypted, and only in tests.
    struct LocalTransport;
    impl Transport for LocalTransport {
        fn get_once(
            &mut self,
            url: &Url,
            max_bytes: u64,
        ) -> Result<extra_net::HttpResponse, String> {
            let host = url.host().trim_matches(['[', ']']);
            let mut stream = std::net::TcpStream::connect((host, url.port()))
                .map_err(|e| format!("connect test server: {e}"))?;
            extra_net::write_request(&mut stream, url)?;
            extra_net::read_response(&mut stream, max_bytes)
        }
    }

    struct NoNetwork;
    impl Transport for NoNetwork {
        fn get_once(
            &mut self,
            url: &Url,
            _max_bytes: u64,
        ) -> Result<extra_net::HttpResponse, String> {
            Err(format!("network must not be used here: {}", url.redacted()))
        }
    }

    fn repo_routes(repo: &Path) -> BTreeMap<String, ResponseSpec> {
        fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, ResponseSpec>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                let rel = format!("{prefix}/{}", entry.file_name().to_string_lossy());
                if path.is_dir() {
                    walk(&path, &rel, out);
                } else {
                    out.insert(rel, (200, Vec::new(), std::fs::read(&path).unwrap(), false));
                }
            }
        }
        let mut routes = BTreeMap::new();
        walk(repo, "", &mut routes);
        routes
    }

    fn remote_config(config: &Config, port: u16) -> Config {
        let mut remote = config.clone();
        remote.repo_url = Some(format!("https://127.0.0.1:{port}"));
        remote
    }

    fn install_net(config: &Config, specs: &[String]) -> Result<String, String> {
        let mut transport: Option<Box<dyn Transport>> = Some(Box::new(LocalTransport));
        install_with_transport(config, specs, &mut transport)
    }

    #[test]
    fn network_install_verifies_index_before_blobs_and_caches() {
        let (_base, config) = fixture("net-install");
        let server = TestServer::start(repo_routes(&config.repo));
        let remote = remote_config(&config, server.port);
        let out = install_net(&remote, &["hello-ox=1.0.0".into()]).unwrap();
        assert!(out.contains("install hello-ox 1.0.0"), "{out}");
        assert_eq!(
            std::fs::read_to_string(config.root.join("current/bin/hello-ox")).unwrap(),
            "#!/bin/sh\necho hello-ox 1.0.0\n"
        );
        // Trust-chain order on the wire: signed index first, then
        // manifests, payloads only after their manifest.
        let paths = server.requested_paths();
        assert_eq!(
            paths.first().map(String::as_str),
            Some("/index.txt"),
            "{paths:?}"
        );
        let manifest_at = paths
            .iter()
            .position(|p| p == "/packages/hello-ox/1.0.0/manifest.txt")
            .unwrap();
        let payload_at = paths
            .iter()
            .position(|p| p == "/packages/hello-ox/1.0.0/bin/hello-ox")
            .unwrap();
        assert!(manifest_at < payload_at, "{paths:?}");
        // No credentials of any kind were sent.
        for request in server.requests.lock().unwrap().iter() {
            assert!(!request.contains("Authorization"), "{request}");
            assert!(!request.contains("Cookie"), "{request}");
        }
        // Verified bytes are cached; offline install into a fresh
        // root then works with the network hard-disabled.
        assert!(config.cache.join("index.txt").exists());
        let mut offline = remote.clone();
        offline.offline = true;
        offline.root = config.root.with_file_name("root-offline");
        let mut transport: Option<Box<dyn Transport>> = Some(Box::new(NoNetwork));
        let out =
            install_with_transport(&offline, &["hello-ox=1.0.0".into()], &mut transport).unwrap();
        assert!(out.contains("install hello-ox 1.0.0"), "{out}");
        assert!(verify(&offline).is_err() || verify(&config).is_ok());
    }

    #[test]
    fn network_unsigned_index_refused_before_any_blob() {
        let (_base, config) = fixture("net-unsigned");
        let mut routes = repo_routes(&config.repo);
        let signed = std::fs::read_to_string(config.repo.join("index.txt")).unwrap();
        let unsigned = signed.rsplit_once("signature=").unwrap().0.to_string();
        routes.insert(
            "/index.txt".into(),
            (200, Vec::new(), unsigned.into_bytes(), false),
        );
        let server = TestServer::start(routes);
        let remote = remote_config(&config, server.port);
        let err = install_net(&remote, &["hello-ox".into()]).unwrap_err();
        assert!(err.contains("unsigned"), "{err}");
        // Only the index was requested: no manifest/payload fetch
        // happens before index verification.
        assert_eq!(server.requested_paths(), vec!["/index.txt".to_string()]);
        assert!(current_generation(&config.root).is_none());
        assert!(!config.cache.join("index.txt").exists());
    }

    #[test]
    fn network_tampered_manifest_and_payload_refused() {
        let (_base, config) = fixture("net-tamper");
        let server = TestServer::start(repo_routes(&config.repo));
        let remote = remote_config(&config, server.port);
        install_net(&remote, &["hello-ox=1.0.0".into()]).unwrap();
        let generation_before = current_generation(&config.root);

        // Tampered payload over the wire: hash mismatch, current
        // untouched, tampered bytes never enter the cache.
        server.set(
            "/packages/hello-ox/2.0.0/bin/hello-ox",
            (200, Vec::new(), b"#!/bin/sh\necho pwned\n".to_vec(), false),
        );
        let err = install_net(&remote, &["hello-ox=2.0.0".into()]).unwrap_err();
        assert!(err.contains("hash/size mismatch"), "{err}");
        assert_eq!(current_generation(&config.root), generation_before);
        assert!(!config
            .cache
            .join("packages/hello-ox/2.0.0/bin/hello-ox")
            .exists());

        // Tampered manifest: index hash mismatch, and its payloads
        // are never requested.
        server.set(
            "/packages/hello-ox/2.0.0/manifest.txt",
            (200, Vec::new(), b"forged".to_vec(), false),
        );
        let before = server.requested_paths().len();
        let err = install_net(&remote, &["hello-ox=2.0.0".into()]).unwrap_err();
        assert!(err.contains("does not match signed index hash"), "{err}");
        let new_paths = &server.requested_paths()[before..];
        assert_eq!(
            new_paths,
            ["/index.txt", "/packages/hello-ox/2.0.0/manifest.txt"]
        );
        assert_eq!(current_generation(&config.root), generation_before);
    }

    #[test]
    fn network_redirect_rules_and_chunked_payload() {
        let (_base, config) = fixture("net-redirect");
        let mut routes = repo_routes(&config.repo);
        let index = routes.remove("/index.txt").unwrap();
        routes.insert("/mirror/index.txt".into(), index);
        routes.insert(
            "/index.txt".into(),
            (
                302,
                vec![("Location".into(), "/mirror/index.txt".into())],
                Vec::new(),
                false,
            ),
        );
        // Chunked payload framing works.
        let payload = routes
            .get_mut("/packages/hello-ox/1.0.0/bin/hello-ox")
            .unwrap();
        payload.3 = true;
        let server = TestServer::start(routes);
        let remote = remote_config(&config, server.port);
        install_net(&remote, &["hello-ox=1.0.0".into()]).unwrap();

        // Downgrade redirect is refused.
        server.set(
            "/index.txt",
            (
                302,
                vec![(
                    "Location".into(),
                    "http://127.0.0.1/mirror/index.txt".into(),
                )],
                Vec::new(),
                false,
            ),
        );
        let err = install_net(&remote, &["hello-ox=2.0.0".into()]).unwrap_err();
        assert!(err.contains("https"), "{err}");
    }

    #[test]
    fn network_online_failure_never_falls_back_to_cache() {
        let (_base, config) = fixture("net-nofallback");
        let server = TestServer::start(repo_routes(&config.repo));
        let remote = remote_config(&config, server.port);
        install_net(&remote, &["hello-ox=1.0.0".into()]).unwrap();
        // Server now fails; the cache could satisfy 2.0.0 only if
        // it were cached, and 1.0.0 is cached — either way an
        // online install must fail loudly, not silently go stale.
        server.set("/index.txt", (500, Vec::new(), b"boom".to_vec(), false));
        let err = install_net(&remote, &["hello-ox=1.0.0".into()]).unwrap_err();
        assert!(err.contains("--offline"), "{err}");
        // Explicit offline use of the verified cache works.
        let mut offline = remote.clone();
        offline.offline = true;
        offline.root = config.root.with_file_name("root-offline2");
        let mut transport: Option<Box<dyn Transport>> = Some(Box::new(NoNetwork));
        install_with_transport(&offline, &["hello-ox=1.0.0".into()], &mut transport).unwrap();
        // Offline with an empty cache is a clear error.
        let mut cold = offline.clone();
        cold.cache = config.cache.with_file_name("cache-empty");
        let mut transport: Option<Box<dyn Transport>> = Some(Box::new(NoNetwork));
        let err =
            install_with_transport(&cold, &["hello-ox=1.0.0".into()], &mut transport).unwrap_err();
        assert!(err.contains("verified cache"), "{err}");
    }

    #[test]
    fn network_index_serial_rollback_refused() {
        let (_base, config) = fixture("net-serial");
        build_index_serial(&config.repo, &test_key(), Some(100)).unwrap();
        let server = TestServer::start(repo_routes(&config.repo));
        let remote = remote_config(&config, server.port);
        let mut transport: Option<Box<dyn Transport>> = Some(Box::new(LocalTransport));
        list_with_transport(&remote, true, &mut transport).unwrap();
        // A replayed older (but validly signed) index is refused.
        build_index_serial(&config.repo, &test_key(), Some(50)).unwrap();
        server.set(
            "/index.txt",
            (
                200,
                Vec::new(),
                std::fs::read(config.repo.join("index.txt")).unwrap(),
                false,
            ),
        );
        let mut transport: Option<Box<dyn Transport>> = Some(Box::new(LocalTransport));
        let err = list_with_transport(&remote, true, &mut transport).unwrap_err();
        assert!(err.contains("rolled-back"), "{err}");
    }

    #[test]
    fn network_index_without_serial_refused_after_serial_cached() {
        let (_base, config) = fixture("net-serial-none");
        build_index_serial(&config.repo, &test_key(), Some(100)).unwrap();
        let server = TestServer::start(repo_routes(&config.repo));
        let remote = remote_config(&config, server.port);
        let mut transport: Option<Box<dyn Transport>> = Some(Box::new(LocalTransport));
        list_with_transport(&remote, true, &mut transport).unwrap();
        // A replayed older index with no serial= line at all (signed
        // before the serial feature, or on a pre-epoch clock) must
        // not slip past the anti-rollback pin, and must not erase
        // the cached serial-100 index it would replace.
        let serial_less = sign_canonical(&index_canonical(&[], None), &test_key());
        server.set(
            "/index.txt",
            (200, Vec::new(), serial_less.into_bytes(), false),
        );
        let mut transport: Option<Box<dyn Transport>> = Some(Box::new(LocalTransport));
        let err = list_with_transport(&remote, true, &mut transport).unwrap_err();
        assert!(err.contains("no serial"), "{err}");
        assert_eq!(cached_index_serial(&remote), Some(100));
        // No pin cached yet: a serial-less index is still accepted
        // (legacy repositories keep working on first contact).
        let fresh = SignedIndex {
            entries: Vec::new(),
            serial: None,
            expires: None,
        };
        assert!(check_index_freshness(&fresh, None).is_ok());
    }

    #[test]
    fn rotation_overlap_keys_and_mixed_key_refusal() {
        let (_base, config) = fixture("rotation");
        let new_key = SigningKey::from_bytes(&[9u8; 32]);
        // Repository re-packed/re-indexed under the new key, client
        // trusting [old, new] during overlap: installs fine.
        let repo2 = config.repo.with_file_name("repo2");
        let src = config.repo.with_file_name("src-hello-ox-1.0.0");
        pack(&src, "hello-ox", "1.0.0", "any", &[], &new_key, &repo2).unwrap();
        build_index(&repo2, &new_key).unwrap();
        let mut overlap = config.clone();
        overlap.repo = repo2.clone();
        overlap.pubkeys = vec![test_key().verifying_key(), new_key.verifying_key()];
        install(&overlap, &["hello-ox=1.0.0".into()]).unwrap();
        assert!(verify(&overlap).is_ok());

        // Mixed keys: index signed by old key listing a manifest
        // signed by the new key must refuse (same-key pinning),
        // even though both keys are trusted individually.
        let manifest_text =
            std::fs::read_to_string(repo2.join("packages/hello-ox/1.0.0/manifest.txt")).unwrap();
        let entry = IndexEntry {
            name: "hello-ox".into(),
            version: "1.0.0".into(),
            manifest_sha256: sha256_hex(manifest_text.as_bytes()),
        };
        let forged_index = sign_canonical(&index_canonical(&[entry], Some(1)), &test_key());
        std::fs::write(repo2.join("index.txt"), forged_index).unwrap();
        let mut mixed = overlap.clone();
        mixed.root = config.root.with_file_name("root-mixed");
        let err = install(&mixed, &["hello-ox=1.0.0".into()]).unwrap_err();
        assert!(err.contains("signature verification failed"), "{err}");
    }

    #[test]
    fn repo_url_validation_via_cli_config() {
        for bad in [
            "http://repo.example.com/oxpkg",
            "https://user:pass@repo.example.com/oxpkg",
            "https://repo.example.com/oxpkg?token=x",
        ] {
            let args: Vec<String> = vec![
                "--repo-url".into(),
                bad.into(),
                "--root".into(),
                "/tmp/oxpkg-test-root".into(),
            ];
            assert!(config_from_args(&args).is_err(), "accepted {bad}");
        }
        let args: Vec<String> = vec![
            "--repo-url".into(),
            "https://repo.example.com/oxpkg".into(),
            "--offline".into(),
            "--root".into(),
            "/tmp/oxpkg-test-root".into(),
        ];
        let config = config_from_args(&args).unwrap();
        assert!(config.offline);
        assert_eq!(config.cache, PathBuf::from("/tmp/oxpkg-test-root/cache"));
    }
}
