//! oxidation-contain-pull: pull an OCI image into the
//! content-addressed store, verifying before any layer is
//! fetched. Alpha CLI over `oxidation_contain::pull`.
//!
//!   oxidation-contain-pull busybox --allow-unsigned
//!   oxidation-contain-pull ghcr.io/chrispan0/oxidation:latest \
//!     --cosign-identity-regexp 'https://github.com/chrispan0/oxidation/.github/workflows/.*' \
//!     --oidc-issuer https://token.actions.githubusercontent.com
//!
//! Unsigned pulls require the explicit flag and print a warning;
//! there is no silent unsigned path. Pull stops at verified
//! blobs: unpack/run is oxctl/youki territory, not this binary.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use oxidation_contain::https::HttpsTransport;
use oxidation_contain::pull::{CosignCliVerifier, CosignPolicy, PullPolicy, Puller, SystemRunner};

fn usage() -> ExitCode {
    eprintln!(
        "usage: oxidation-contain-pull <image> [--store DIR] [--allow-unsigned] \
         [--cosign-identity-regexp RE --oidc-issuer URL] [--os OS] [--arch ARCH]"
    );
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(image) = args.first().filter(|a| !a.starts_with('-')).cloned() else {
        return usage();
    };
    let mut store: Option<PathBuf> = None;
    let mut policy = PullPolicy::default();
    let mut identity: Option<String> = None;
    let mut issuer: Option<String> = None;
    let mut rest = args[1..].iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--store" => store = rest.next().map(PathBuf::from),
            "--allow-unsigned" => policy.allow_unsigned = true,
            "--cosign-identity-regexp" => identity = rest.next().cloned(),
            "--oidc-issuer" => issuer = rest.next().cloned(),
            "--os" => {
                if let Some(v) = rest.next() {
                    policy.os = v.clone();
                }
            }
            "--arch" => {
                if let Some(v) = rest.next() {
                    policy.arch = v.clone();
                }
            }
            other => {
                eprintln!("unknown argument: {other}");
                return usage();
            }
        }
    }
    match (identity, issuer) {
        (Some(identity_regexp), Some(oidc_issuer)) => {
            policy.cosign = Some(CosignPolicy {
                identity_regexp,
                oidc_issuer,
            });
        }
        (None, None) => {}
        _ => {
            eprintln!("--cosign-identity-regexp and --oidc-issuer must be given together");
            return usage();
        }
    }
    let store = store.unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".local/share/oxidation/containers")
    });
    if policy.cosign.is_none() && policy.allow_unsigned {
        eprintln!("warning: pulling {image} UNSIGNED (--allow-unsigned); no signature check");
    }
    // Policy gate before transport construction: in the shipped
    // rootfs there may be no CA bundle yet, and "TLS root store
    // empty" must not mask the unsigned-pull refusal (the puller
    // re-checks this before any network; this is the same gate,
    // earlier, so the operator sees the real reason).
    if policy.cosign.is_none() && !policy.allow_unsigned {
        eprintln!(
            "pull failed: refusing to pull {image} unsigned: set a cosign \
             identity policy or pass the explicit allow-unsigned opt-in"
        );
        return ExitCode::FAILURE;
    }
    let transport = match HttpsTransport::new() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("pull failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let verifier = CosignCliVerifier::new(SystemRunner);
    let mut puller = Puller::new(transport, Some(verifier), policy);
    match puller.pull(&image, &store) {
        Ok(report) => {
            println!("image: {}", report.image);
            println!("manifest: {}", report.manifest_digest);
            println!("config: {}", report.config_digest);
            for layer in &report.layer_digests {
                println!("layer: {layer}");
            }
            println!(
                "verified: {}",
                if report.verified {
                    "cosign keyless (identity + Rekor)"
                } else {
                    "NO - unsigned opt-in"
                }
            );
            println!("bytes: {}", report.total_bytes);
            println!("store: {}", store.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("pull failed: {e}");
            ExitCode::FAILURE
        }
    }
}
