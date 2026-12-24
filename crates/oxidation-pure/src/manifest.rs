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
        let (signed_part, signature_line) = text
            .rsplit_once("signature=")
            .ok_or("manifest has no signature line")?;
        let signature_hex = signature_line.trim();
        let signature_bytes = hex_decode(signature_hex).ok_or("signature is not hex")?;
        let signature_array: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|_| "signature is not 64 bytes")?;
        let signature = Signature::from_bytes(&signature_array);
        public_key
            .verify_strict(signed_part.as_bytes(), &signature)
            .map_err(|_| "manifest signature verification failed")?;

        let mut lines = signed_part.lines();
        if lines.next() != Some(HEADER) {
            return Err("bad manifest header".to_string());
        }
        let mut version = None;
        let mut files = Vec::new();
        for line in lines {
            if let Some(v) = line.strip_prefix("version=") {
                version = Some(v.to_string());
            } else if let Some(rest) = line.strip_prefix("file=") {
                let mut parts = rest.split_whitespace();
                let name = parts.next().ok_or("file line missing name")?.to_string();
                // Payload names are bare filenames: no path traversal
                // into the ESP or slot directories.
                if name.contains('/') || name.contains('\\') || name.contains("..") {
                    return Err(format!("unsafe payload name {name:?}"));
                }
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
                files.push(PayloadFile { name, sha256, size });
            } else if !line.is_empty() {
                return Err(format!("unknown manifest line {line:?}"));
            }
        }
        Ok(Manifest {
            version: version.ok_or("manifest missing version")?,
            files,
        })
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
    let bytes = hex_decode(hex).ok_or("signing key is not hex")?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key is not 32 bytes")?;
    Ok(SigningKey::from_bytes(&array))
}

pub fn verifying_key_from_hex(hex: &str) -> Result<VerifyingKey, String> {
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
    fn tampered_manifest_and_wrong_key_are_rejected() {
        let manifest = build_manifest("1.2.0", &[("vmlinuz", b"kernel")]);
        let text = manifest.sign(&test_key());
        let tampered = text.replace("1.2.0", "9.9.9");
        assert!(Manifest::parse_and_verify(&tampered, &test_key().verifying_key()).is_err());
        let other = SigningKey::from_bytes(&[7u8; 32]);
        assert!(Manifest::parse_and_verify(&text, &other.verifying_key()).is_err());
    }
}
