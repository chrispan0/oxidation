//! Build a Pure initramfs (newc cpio, pure Rust) from the Rust init.
//!
//! ```text
//! oxidation-pure-mkinitrd --init oxidation-pure-init \
//!     [--cloudinit oxidation-cloudinit] [--seed-dir DIR] \
//!     [--slot-version 1.0.0] [--fail] --out initrd.img
//! ```
//!
//! `--fail` embeds a marker that makes init reboot immediately; it
//! exists to prove A/B rollback of a bad update in a VM.

use oxidation_pure::cpio::{build_newc, Entry, MODE_DIR, MODE_EXEC, MODE_FILE};
use std::path::PathBuf;

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = (|| -> Result<(), String> {
        let init = arg_value(&args, "--init").ok_or("--init required")?;
        let out = arg_value(&args, "--out").ok_or("--out required")?;
        let version = arg_value(&args, "--slot-version").unwrap_or_else(|| "0.0.0".to_string());
        let init_bytes = std::fs::read(&init).map_err(|e| e.to_string())?;
        let cloudinit_bytes = match arg_value(&args, "--cloudinit") {
            Some(path) => std::fs::read(&path).map_err(|e| e.to_string())?,
            None => Vec::new(),
        };
        let release = format!("oxidation-pure {version}\n");
        let fail = b"fail\n".to_vec();

        let mut owned: Vec<(String, u32, Vec<u8>)> = vec![
            ("dev".into(), MODE_DIR, Vec::new()),
            ("proc".into(), MODE_DIR, Vec::new()),
            ("sys".into(), MODE_DIR, Vec::new()),
            ("sysroot".into(), MODE_DIR, Vec::new()),
            ("etc".into(), MODE_DIR, Vec::new()),
            ("etc/oxidation".into(), MODE_DIR, Vec::new()),
            ("init".into(), MODE_EXEC, init_bytes),
            (
                "etc/oxidation/slot-release".into(),
                MODE_FILE,
                release.into_bytes(),
            ),
        ];
        if !cloudinit_bytes.is_empty() {
            owned.push(("oxidation-cloudinit".into(), MODE_EXEC, cloudinit_bytes));
        }
        if args.iter().any(|a| a == "--fail") {
            owned.push(("etc/oxidation/fail".into(), MODE_FILE, fail));
        }
        if let Some(seed_dir) = arg_value(&args, "--seed-dir") {
            let seed = PathBuf::from(seed_dir);
            owned.push(("seed".into(), MODE_DIR, Vec::new()));
            for name in ["meta-data", "user-data"] {
                let path = seed.join(name);
                if path.exists() {
                    owned.push((
                        format!("seed/{name}"),
                        MODE_FILE,
                        std::fs::read(&path).map_err(|e| e.to_string())?,
                    ));
                }
            }
        }
        let entries: Vec<Entry<'_>> = owned
            .iter()
            .map(|(name, mode, data)| Entry {
                name,
                mode: *mode,
                data,
            })
            .collect();
        let archive = build_newc(&entries)?;
        std::fs::write(&out, &archive).map_err(|e| e.to_string())?;
        println!(
            "OXIDATION_MKINITRD_OK out={} bytes={} version={}",
            out,
            archive.len(),
            version
        );
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!("oxidation-pure-mkinitrd: {e}");
        std::process::exit(1);
    }
}
