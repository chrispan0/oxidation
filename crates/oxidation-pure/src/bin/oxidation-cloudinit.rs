//! Oxidation Pure cloud-init subset CLI (see library module docs).
//!
//! ```text
//! oxidation-cloudinit apply --seed-dir /seed --root /
//! oxidation-cloudinit apply --oracle-file instance.json --root /
//! oxidation-cloudinit apply --oracle-fetch --root /
//! ```

use oxidation_pure::cloudinit;
use std::path::PathBuf;

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = (|| -> Result<(), String> {
        if args.first().map(String::as_str) != Some("apply") {
            return Err("usage: oxidation-cloudinit apply --seed-dir DIR|--oracle-file FILE|--oracle-fetch --root DIR".to_string());
        }
        let root = PathBuf::from(arg_value(&args, "--root").ok_or("--root required")?);
        let config = if let Some(seed) = arg_value(&args, "--seed-dir") {
            cloudinit::load_nocloud_seed(&PathBuf::from(seed))?
        } else if let Some(file) = arg_value(&args, "--oracle-file") {
            let text = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
            cloudinit::parse_oracle_metadata(&text)?
        } else if args.iter().any(|a| a == "--oracle-fetch") {
            cloudinit::fetch_oracle_metadata()?
        } else {
            return Err("one of --seed-dir, --oracle-file, --oracle-fetch is required".to_string());
        };
        let report = cloudinit::apply(&config, &root)?;
        println!(
            "OXIDATION_CLOUDINIT_OK hostname={} keys_injected={} users={}",
            report.hostname.as_deref().unwrap_or("-"),
            report.keys_injected,
            report.users.join(",")
        );
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!("oxidation-cloudinit: {e}");
        std::process::exit(1);
    }
}
