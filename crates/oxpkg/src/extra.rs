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

use ed25519_dalek::ed25519::signature::Signer as _;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use sha2::Digest as _;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

const PACKAGE_HEADER: &str = "oxidation-oxpkg-package v1";
const INDEX_HEADER: &str = "oxidation-oxpkg-index v1";
const PROFILE_HEADER: &str = "oxidation-oxpkg-profile v1";
const ALLOWED_TOP: [&str; 3] = ["bin", "share", "libexec"];

pub const EXTRA_USAGE: &str = "\
oxpkg extra - signed extra-tool packages for Oxidation Pure (alpha)

USAGE:
  oxpkg extra install [--repo DIR] [--root DIR] [--pubkey FILE] <name>[=<version>]...
  oxpkg extra remove  [--root DIR] <name>...
  oxpkg extra list    [--root DIR]
  oxpkg extra list --available [--repo DIR] [--pubkey FILE]
  oxpkg extra verify  [--root DIR] [--pubkey FILE]
  oxpkg extra rollback [--root DIR] [--to <generation>]
  oxpkg extra keygen --out-prefix PATH        (maintainer: new signing key)
  oxpkg extra pack --src DIR --name NAME --version VER [--arch ARCH]
                   [--depends a,b] --signing-key FILE --repo DIR
  oxpkg extra index --repo DIR --signing-key FILE

Defaults: --root $OXPKG_EXTRA_ROOT or /var/lib/oxpkg/extra,
--repo $OXPKG_EXTRA_REPO or /var/lib/oxpkg/repo,
--pubkey $OXPKG_EXTRA_PUBKEY or /etc/oxidation/oxpkg.pub.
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
/// allowed top-level directory, never the manifest itself.
fn valid_payload_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\\') || path == "manifest.txt" {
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
                name = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("version=") {
                version = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("arch=") {
                arch = Some(v.to_string());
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

fn index_canonical(entries: &[IndexEntry]) -> String {
    let mut out = format!("{INDEX_HEADER}\n");
    for entry in entries {
        out.push_str(&format!(
            "package={} version={} manifest_sha256={}\n",
            entry.name, entry.version, entry.manifest_sha256
        ));
    }
    out
}

fn parse_index_signed(text: &str, key: &VerifyingKey) -> Result<Vec<IndexEntry>, String> {
    let signed = verify_signed(text, key, "repository index")?;
    let mut lines = signed.lines();
    if lines.next() != Some(INDEX_HEADER) {
        return Err("bad index header".into());
    }
    let mut entries = Vec::new();
    for line in lines {
        if line.is_empty() {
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
        entries.push(IndexEntry {
            name,
            version,
            manifest_sha256,
        });
    }
    Ok(entries)
}

// ---------- keys ----------

fn verifying_key_from_hex(hex: &str) -> Result<VerifyingKey, String> {
    let bytes = hex_decode(hex).ok_or("public key is not hex")?;
    let array: [u8; 32] = bytes.try_into().map_err(|_| "public key is not 32 bytes")?;
    VerifyingKey::from_bytes(&array).map_err(|_| "invalid ed25519 public key".to_string())
}

fn load_pubkey(path: &Path) -> Result<VerifyingKey, String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "cannot read trusted public key {}: {e} (unsigned packages are refused)",
            path.display()
        )
    })?;
    verifying_key_from_hex(text.trim())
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
    pub pubkey: Option<VerifyingKey>,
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

fn load_index(repo: &Path, key: &VerifyingKey) -> Result<Vec<IndexEntry>, String> {
    let path = repo.join("index.txt");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read repository index {}: {e}", path.display()))?;
    parse_index_signed(&text, key)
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

/// Fetch and fully verify one package from the repository, storing its
/// payloads. Nothing is linked into a profile here.
fn fetch_package(
    config: &Config,
    key: &VerifyingKey,
    entry: &IndexEntry,
) -> Result<InstalledPackage, String> {
    let dir = config
        .repo
        .join("packages")
        .join(&entry.name)
        .join(&entry.version);
    let manifest_text = std::fs::read_to_string(dir.join("manifest.txt")).map_err(|e| {
        format!(
            "cannot read manifest for {} {}: {e}",
            entry.name, entry.version
        )
    })?;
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
    for file in &manifest.files {
        let path = dir.join(&file.path);
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat payload {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("payload {} is not a regular file", path.display()));
        }
        let bytes = std::fs::read(&path)
            .map_err(|e| format!("cannot read payload {}: {e}", path.display()))?;
        if bytes.len() as u64 != file.size || sha256_hex(&bytes) != file.sha256 {
            return Err(format!(
                "payload {} {} hash/size mismatch: refusing tampered package",
                manifest.name, file.path
            ));
        }
        store_put(&config.root, &bytes, file.mode)?;
    }
    Ok(InstalledPackage {
        manifest,
        manifest_text,
        manifest_sha256,
    })
}

fn require_key(config: &Config) -> Result<VerifyingKey, String> {
    config.pubkey.ok_or_else(|| {
        "no trusted public key (--pubkey, $OXPKG_EXTRA_PUBKEY, or \
         /etc/oxidation/oxpkg.pub): unsigned packages are refused"
            .to_string()
    })
}

pub fn install(config: &Config, specs: &[String]) -> Result<String, String> {
    if specs.is_empty() {
        return Err("install: expected at least one package name".into());
    }
    let key = require_key(config)?;
    let entries = load_index(&config.repo, &key)?;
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
        let entry = pick_entry(&entries, &name, version.as_deref())?.clone();
        if by_name
            .get(&name)
            .is_some_and(|p| p.manifest.version == entry.version)
        {
            resolved.push(format!("{name} {} already installed", entry.version));
            continue;
        }
        let package = fetch_package(config, &key, &entry)?;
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
    if available {
        let key = require_key(config)?;
        let mut entries = load_index(&config.repo, &key)?;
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
    let key = require_key(config)?;
    let Some(generation) = current_generation(&config.root) else {
        return Err("nothing installed: no current generation to verify".into());
    };
    let packages = load_generation(&config.root, generation)?;
    let gen_dir = config.root.join("generations").join(generation.to_string());
    let mut files = 0usize;
    for package in &packages {
        // Re-verify the stored manifest signature, not just its hash.
        let reparsed = PackageManifest::parse_signed(&package.manifest_text, &key)?;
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

pub fn build_index(repo: &Path, signing_key: &SigningKey) -> Result<String, String> {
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
    let text = sign_canonical(&index_canonical(&entries), signing_key);
    let tmp = repo.join(format!(".index.tmp-{}", std::process::id()));
    std::fs::write(&tmp, text).map_err(|e| format!("cannot write index: {e}"))?;
    std::fs::rename(&tmp, repo.join("index.txt"))
        .map_err(|e| format!("cannot publish index: {e}"))?;
    Ok(format!(
        "signed index written: {} package versions",
        entries.len()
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
    const FLAGS_WITH_VALUE: [&str; 9] = [
        "--root",
        "--repo",
        "--pubkey",
        "--to",
        "--src",
        "--name",
        "--version",
        "--arch",
        "--depends",
    ];
    const FLAGS_WITH_VALUE2: [&str; 2] = ["--signing-key", "--out-prefix"];
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if FLAGS_WITH_VALUE.contains(&arg.as_str()) || FLAGS_WITH_VALUE2.contains(&arg.as_str()) {
            i += 2;
        } else if arg == "--available" {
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
    let pubkey_path = opt_value(args, "--pubkey")
        .or_else(|| std::env::var("OXPKG_EXTRA_PUBKEY").ok())
        .unwrap_or_else(|| "/etc/oxidation/oxpkg.pub".into());
    // A missing default key is not an error here: list/remove/rollback
    // work without one, install/verify refuse via require_key. An
    // explicitly named key that cannot be read is an error.
    let explicit =
        opt_value(args, "--pubkey").is_some() || std::env::var_os("OXPKG_EXTRA_PUBKEY").is_some();
    let pubkey = if Path::new(&pubkey_path).exists() || explicit {
        Some(load_pubkey(Path::new(&pubkey_path))?)
    } else {
        None
    };
    Ok(Config {
        root: PathBuf::from(root),
        repo: PathBuf::from(repo),
        pubkey,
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
            build_index(Path::new(&repo), &load_signing_key(Path::new(&key_path))?)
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
            pubkey: Some(key.verifying_key()),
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
        no_key.pubkey = None;
        assert!(install(&no_key, &["hello-ox".into()]).is_err());
        assert!(verify(&no_key).is_err());

        // Wrong key: index signature fails.
        let mut wrong = config.clone();
        wrong.pubkey = Some(SigningKey::from_bytes(&[7u8; 32]).verifying_key());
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
        assert!(valid_extra_name("hello-ox"));
        assert!(!valid_extra_name("../hello"));
        assert!(!valid_extra_name("-hello"));
        assert_eq!(version_cmp("1.10.0", "1.9.0"), std::cmp::Ordering::Greater);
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
}
