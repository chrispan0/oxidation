//! Ed25519-signed update manifests.
//!
//! An update bundle is a directory: `manifest.txt` plus payload files
//! (`vmlinuz`, `initrd.img`, optionally `rootfs.img`). The manifest is a
//! canonical line format; the signature covers every byte before the
//! `signature=` line, so there is no JSON canonicalisation ambiguity:
//!
//! ```text
//! oxidation-pure-update v1
//! version=1.2.0
//! file=vmlinuz sha256=<hex> size=<bytes>
//! file=initrd.img sha256=<hex> size=<bytes>
//! signature=<ed25519 hex>
//! ```
//!
//! Trust model: the release public key is baked into the installed
//! system (`/etc/oxidation/update.pub`, written by the installer) and
//! the private key never leaves offline custody (same ceremony rules as
//! the Secure Boot key, separate key purpose). `oxidation-abupdate`
//! refuses unsigned, mis-signed, or hash-mismatched bundles before
//! touching the inactive slot. Transport (HTTPS via rustls, OCI, USB
//! stick) is deliberately not trusted: the signature is the trust.

use crate::{hex_decode, hex_encode, sha256_hex};
use ed25519_dalek::ed25519::signature::Signer as _;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadFile {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub version: String,
    pub files: Vec<PayloadFile>,
}

const HEADER: &str = "oxidation-pure-update v1";

/// Cap on the whole signed manifest text. A real bundle names a
/// handful of payloads; anything bigger is not a manifest and is
/// refused before the signature or body parsers allocate for it.
/// The bundle directory is untrusted transport (USB/HTTPS/OCI),
/// so this bounds work done before authentication.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Cap on payload entries (kernel, initrd, rootfs today).
pub const MAX_PAYLOAD_FILES: usize = 16;

impl Manifest {
    /// Canonical bytes that get signed (everything except signature line).
    pub fn canonical(&self) -> String {
        let mut out = format!("{HEADER}\nversion={}\n", self.version);
        for file in &self.files {
            out.push_str(&format!(
                "file={} sha256={} size={}\n",
                file.name, file.sha256, file.size
            ));
        }
        out
    }

    pub fn sign(&self, key: &SigningKey) -> String {
        let signature = key.sign(self.canonical().as_bytes());
        format!(
            "{}signature={}\n",
            self.canonical(),
            hex_encode(&signature.to_bytes())
        )
    }

    /// Parse and verify. Returns the manifest only if the signature is
    /// valid for `public_key` over the exact canonical bytes.
    pub fn parse_and_verify(text: &str, public_key: &VerifyingKey) -> Result<Manifest, String> {
        if text.len() > MAX_MANIFEST_BYTES {
            return Err(format!(
                "manifest is {} bytes, over the {MAX_MANIFEST_BYTES} byte cap; refusing",
                text.len()
            ));
        }
        // The signature is the final line, exactly as `sign` emits
        // it: anchored at a line start (a `signature=` substring
        // inside another value is not a signature line), 128
        // lowercase hex chars, one optional trailing newline, and
        // nothing after it. Trailing junk after the signature was
        // previously trimmed/ignored, which made two different
        // bundle files verify as the same manifest.
        let body = text.strip_suffix('\n').unwrap_or(text);
        let (signed_head, signature_hex) = body
            .rsplit_once("\nsignature=")
            .ok_or("manifest has no signature line")?;
        if signature_hex.len() != 128
            || !signature_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("manifest signature is not 128 lowercase hex chars".to_string());
        }
        let signed_part = format!("{signed_head}\n");
        let signature_bytes = hex_decode(signature_hex).ok_or("signature is not hex")?;
        let signature_array: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|_| "signature is not 64 bytes")?;
        let signature = Signature::from_bytes(&signature_array);
        public_key
            .verify_strict(signed_part.as_bytes(), &signature)
            .map_err(|_| "manifest signature verification failed")?;
        Self::parse_body_unverified(&signed_part)
    }

    /// Structural parse of the signed body (everything before the
    /// `signature=` line) WITHOUT verifying any signature. Exists
    /// for the fuzz target: a signature gate alone would reject
    /// mutated inputs before the body parser ever runs (same
    /// pattern as oxpkg's `*_body_unverified`). Never trust the
    /// result for an update decision; use
    /// [`Manifest::parse_and_verify`].
    ///
    /// Accepted bodies are exactly the canonical form `sign`
    /// emits: header, one `version=` line, then 1..=
    /// [`MAX_PAYLOAD_FILES`] `file=` lines with unique bare
    /// filenames, lowercase-hex SHA-256 digests, and canonical
    /// decimal sizes. Non-canonical spellings (extra blank lines
    /// or tokens, duplicate version lines, `size=+001`, uppercase
    /// digests) are refused even though a signature over them
    /// would verify, so the bytes that were signed are the only
    /// spelling of the manifest that exists. An empty file list
    /// is refused: applying it would flip the pending slot
    /// without writing any payload.
    pub fn parse_body_unverified(signed_part: &str) -> Result<Manifest, String> {
        if signed_part.len() > MAX_MANIFEST_BYTES {
            return Err("manifest body over the size cap; refusing".to_string());
        }
        let mut lines = signed_part.lines();
        if lines.next() != Some(HEADER) {
            return Err("bad manifest header".to_string());
        }
        let mut version = None;
        let mut files: Vec<PayloadFile> = Vec::new();
        for line in lines {
            if let Some(v) = line.strip_prefix("version=") {
                if version.is_some() {
                    return Err("manifest has duplicate version lines".to_string());
                }
                if v.is_empty()
                    || v.len() > 64
                    || !v.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+')
                    })
                {
                    return Err(format!("invalid manifest version {v:?}"));
                }
                version = Some(v.to_string());
            } else if let Some(rest) = line.strip_prefix("file=") {
                if files.len() >= MAX_PAYLOAD_FILES {
                    return Err(format!(
                        "manifest names more than {MAX_PAYLOAD_FILES} payload files"
                    ));
                }
                let mut parts = rest.split_whitespace();
                let name = parts.next().ok_or("file line missing name")?.to_string();
                // Payload names are bare filenames: no path traversal
                // into the ESP or slot directories.
                if name.is_empty()
                    || name == "."
                    || name == ".."
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                {
                    return Err(format!("unsafe payload name {name:?}"));
                }
                if files.iter().any(|f| f.name == name) {
                    // check_payload finds the first entry, so a
                    // duplicate's hash would never be checked.
                    return Err(format!("duplicate payload name {name:?}"));
                }
                let sha256 = parts
                    .next()
                    .and_then(|p| p.strip_prefix("sha256="))
                    .ok_or("file line missing sha256")?
                    .to_string();
                if sha256.len() != 64
                    || !sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(format!(
                        "payload {name} sha256 is not 64 lowercase hex chars"
                    ));
                }
                let size_text = parts
                    .next()
                    .and_then(|p| p.strip_prefix("size="))
                    .ok_or("file line missing size")?;
                let size: u64 = size_text
                    .parse()
                    .map_err(|_| "file line size is not a number".to_string())?;
                if parts.next().is_some() {
                    return Err(format!("file line for {name} has extra tokens"));
                }
                files.push(PayloadFile { name, sha256, size });
            } else {
                return Err(format!("unknown manifest line {line:?}"));
            }
        }
        let manifest = Manifest {
            version: version.ok_or("manifest missing version")?,
            files,
        };
        if manifest.files.is_empty() {
            return Err("manifest names no payload files".to_string());
        }
        // Canonical-form gate: spacing, line order, blank lines,
        // and number spellings must match `canonical()` exactly.
        if manifest.canonical() != signed_part {
            return Err("manifest is not in canonical form".to_string());
        }
        Ok(manifest)
    }

    /// Check a payload's bytes against its manifest entry.
    pub fn check_payload(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let entry = self
            .files
            .iter()
            .find(|f| f.name == name)
            .ok_or_else(|| format!("payload {name} not in manifest"))?;
        if entry.size != bytes.len() as u64 {
            return Err(format!(
                "payload {name} size mismatch: manifest {} actual {}",
                entry.size,
                bytes.len()
            ));
        }
        let digest = sha256_hex(bytes);
        if digest != entry.sha256 {
            return Err(format!("payload {name} sha256 mismatch"));
        }
        Ok(())
    }
}

/// Build a manifest from in-memory payloads.
pub fn build_manifest(version: &str, payloads: &[(&str, &[u8])]) -> Manifest {
    Manifest {
        version: version.to_string(),
        files: payloads
            .iter()
            .map(|(name, bytes)| PayloadFile {
                name: name.to_string(),
                sha256: sha256_hex(bytes),
                size: bytes.len() as u64,
            })
            .collect(),
    }
}

pub fn signing_key_from_hex(hex: &str) -> Result<SigningKey, String> {
    if hex.trim().len() != 64 {
        return Err("signing key is not 32 bytes".to_string());
    }
    let bytes = hex_decode(hex).ok_or("signing key is not hex")?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key is not 32 bytes")?;
    Ok(SigningKey::from_bytes(&array))
}

pub fn verifying_key_from_hex(hex: &str) -> Result<VerifyingKey, String> {
    if hex.trim().len() != 64 {
        return Err("public key is not 32 bytes".to_string());
    }
    let bytes = hex_decode(hex).ok_or("public key is not hex")?;
    let array: [u8; 32] = bytes.try_into().map_err(|_| "public key is not 32 bytes")?;
    VerifyingKey::from_bytes(&array).map_err(|_| "invalid ed25519 public key".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    #[test]
    fn sign_verify_round_trip_and_payload_check() {
        let manifest = build_manifest("1.2.0", &[("vmlinuz", b"kernel"), ("initrd.img", b"init")]);
        let text = manifest.sign(&test_key());
        let parsed = Manifest::parse_and_verify(&text, &test_key().verifying_key()).unwrap();
        assert_eq!(parsed, manifest);
        parsed.check_payload("vmlinuz", b"kernel").unwrap();
        assert!(parsed.check_payload("vmlinuz", b"tampered").is_err());
    }

    #[test]
    fn noncanonical_and_degenerate_bodies_are_rejected() {
        // Regression (run-0055 fuzz slice): the body parser
        // accepted spellings `sign` never emits -- duplicate
        // version (last won), extra tokens, blank lines,
        // uppercase digests, `size=+001` -- and degenerate
        // manifests (no payloads, duplicate payload names whose
        // second hash check_payload would never reach). All are
        // refused now, signed or not.
        let digest = "a".repeat(64);
        let good = format!("{HEADER}\nversion=1.2.0\nfile=vmlinuz sha256={digest} size=6\n");
        assert!(Manifest::parse_body_unverified(&good).is_ok());
        for bad in [
            format!("{HEADER}\nversion=1.2.0\n"),
            format!("{HEADER}\nversion=1.2.0\nversion=9.9.9\nfile=vmlinuz sha256={digest} size=6\n"),
            format!("{HEADER}\nversion=\nfile=vmlinuz sha256={digest} size=6\n"),
            format!("{HEADER}\nversion=1.2.0 x\nfile=vmlinuz sha256={digest} size=6\n"),
            format!("{HEADER}\n\nversion=1.2.0\nfile=vmlinuz sha256={digest} size=6\n"),
            format!("{HEADER}\nversion=1.2.0\nfile=vmlinuz sha256={digest} size=6 extra\n"),
            format!("{HEADER}\nversion=1.2.0\nfile=vmlinuz sha256={digest} size=+006\n"),
            format!("{HEADER}\nversion=1.2.0\nfile=vmlinuz sha256={} size=6\n", "A".repeat(64)),
            format!("{HEADER}\nversion=1.2.0\nfile=vmlinuz sha256=abcd size=6\n"),
            format!("{HEADER}\nversion=1.2.0\nfile=. sha256={digest} size=6\n"),
            format!("{HEADER}\nversion=1.2.0\nfile=vmlinuz sha256={digest} size=6\nfile=vmlinuz sha256={digest} size=6\n"),
            format!("{HEADER}\nfile=vmlinuz sha256={digest} size=6\nversion=1.2.0\n"),
        ] {
            assert!(
                Manifest::parse_body_unverified(&bad).is_err(),
                "accepted: {bad:?}"
            );
        }
        // Oversize body and too many payloads.
        assert!(Manifest::parse_body_unverified(&"x".repeat(MAX_MANIFEST_BYTES + 1)).is_err());
        let mut many = format!("{HEADER}\nversion=1.2.0\n");
        for i in 0..=MAX_PAYLOAD_FILES {
            many.push_str(&format!("file=f{i} sha256={digest} size=1\n"));
        }
        assert!(Manifest::parse_body_unverified(&many).is_err());
    }

    #[test]
    fn signature_line_must_be_final_and_exact() {
        let manifest = build_manifest("1.2.0", &[("vmlinuz", b"kernel")]);
        let text = manifest.sign(&test_key());
        let vk = test_key().verifying_key();
        assert!(Manifest::parse_and_verify(&text, &vk).is_ok());
        // No trailing newline is the one tolerated variant.
        assert!(Manifest::parse_and_verify(text.trim_end(), &vk).is_ok());
        for bad in [
            format!("{text}trailing\n"),
            format!("{text}\n"),
            text.replace("signature=", "signature= "),
            text.to_uppercase().replace("OXIDATION", "oxidation"),
        ] {
            assert!(
                Manifest::parse_and_verify(&bad, &vk).is_err(),
                "accepted: {bad:?}"
            );
        }
    }

    #[test]
    fn tampered_manifest_and_wrong_key_are_rejected() {
        let manifest = build_manifest("1.2.0", &[("vmlinuz", b"kernel")]);
        let text = manifest.sign(&test_key());
        let tampered = text.replace("1.2.0", "9.9.9");
        assert!(Manifest::parse_and_verify(&tampered, &test_key().verifying_key()).is_err());
        let other = SigningKey::from_bytes(&[7u8; 32]);
        assert!(Manifest::parse_and_verify(&text, &other.verifying_key()).is_err());
    }
}
