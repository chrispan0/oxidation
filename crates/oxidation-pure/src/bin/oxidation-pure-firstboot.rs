//! Oxidation Pure first-boot oneshot, run by oxidation-init before
//! networking and services: persistent-var identity (host key
//! generation, admin key seeding, daemon config). See
//! `oxidation_pure::firstboot` for the contract.
//!
//! Exit 0 prints one machine-readable line:
//! `OXIDATION_FIRSTBOOT_OK host_key=generated|existing
//! fingerprint=SHA256:... authorized_keys=N seeded=yes|no
//! hostname=NAME|- web_token=generated|existing`
//! Any failure exits 1; init then refuses to start SSH (fail closed)
//! rather than booting with an ephemeral or missing identity.

use oxidation_pure::firstboot::{run, FirstbootConfig};
use std::path::PathBuf;

fn main() {
    let mut var_dir = PathBuf::from("/var");
    let mut admin_user = "oxidation".to_string();
    let mut admin_uid = 1000u32;
    let mut admin_gid = 1000u32;
    let mut seed: Option<PathBuf> = Some(PathBuf::from(
        oxidation_pure::firstboot::SEED_AUTHORIZED_KEYS,
    ));
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| {
            iter.next().unwrap_or_else(|| {
                eprintln!("oxidation-pure-firstboot: {name} needs a value");
                std::process::exit(2);
            })
        };
        match arg.as_str() {
            "--var" => var_dir = PathBuf::from(value("--var")),
            "--admin-user" => admin_user = value("--admin-user"),
            "--admin-uid" => {
                admin_uid = value("--admin-uid").parse().unwrap_or_else(|_| {
                    eprintln!("oxidation-pure-firstboot: bad --admin-uid");
                    std::process::exit(2);
                })
            }
            "--admin-gid" => {
                admin_gid = value("--admin-gid").parse().unwrap_or_else(|_| {
                    eprintln!("oxidation-pure-firstboot: bad --admin-gid");
                    std::process::exit(2);
                })
            }
            "--seed-authorized-keys" => seed = Some(PathBuf::from(value("--seed-authorized-keys"))),
            "--no-seed" => seed = None,
            "--help" | "-h" => {
                println!(
                    "usage: oxidation-pure-firstboot [--var DIR] [--admin-user NAME] \
                     [--admin-uid N] [--admin-gid N] \
                     [--seed-authorized-keys FILE | --no-seed]"
                );
                return;
            }
            other => {
                eprintln!("oxidation-pure-firstboot: unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    let config = FirstbootConfig {
        var_dir,
        guest_var_prefix: PathBuf::from("/var"),
        admin_user,
        admin_uid,
        admin_gid,
        seed_authorized_keys: seed,
        seed_console_shadow: Some(PathBuf::from(
            oxidation_pure::firstboot::SEED_CONSOLE_SHADOW,
        )),
    };
    match run(&config) {
        Ok(report) => {
            println!(
                "OXIDATION_FIRSTBOOT_OK host_key={} fingerprint={} authorized_keys={} seeded={} console={} hostname={}",
                "OXIDATION_FIRSTBOOT_OK host_key={} fingerprint={} authorized_keys={} seeded={} hostname={} web_token={}",
                if report.host_key_generated {
                    "generated"
                } else {
                    "existing"
                },
                report.host_fingerprint,
                report.authorized_keys,
                if report.seeded_authorized_keys {
                    "yes"
                } else {
                    "no"
                },
                if report.console_password {
                    "password"
                } else {
                    "locked"
                },
                report.hostname.as_deref().unwrap_or("-"),
                if report.web_token_generated {
                    "generated"
                } else {
                    "existing"
                },
            );
        }
        Err(error) => {
            eprintln!("OXIDATION_FIRSTBOOT_FAIL {error}");
            std::process::exit(1);
        }
    }
}
