//! oxidation-wpa alpha binary.
//!
//! What works today: `probe` (wireless device inventory from sysfs)
//! and `selftest` (codec + handshake vectors, no hardware).
//! What does not: `connect` — the AF_NETLINK/AF_PACKET transport
//! needs the workspace syscall layer (`nix` pin already used by
//! oxidation-net) and a real AP interop run. It fails loud with
//! that reason instead of pretending. See docs/pure-wifi-wpa2.md.
#![forbid(unsafe_code)]

use std::process::ExitCode;

fn probe() -> ExitCode {
    let mut found = false;
    if let Ok(entries) = std::fs::read_dir("/sys/class/ieee80211") {
        for entry in entries.flatten() {
            println!("phy: {}", entry.file_name().to_string_lossy());
            found = true;
        }
    }
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let wireless =
                entry.path().join("wireless").exists() || entry.path().join("phy80211").exists();
            if wireless {
                let mac = std::fs::read_to_string(entry.path().join("address")).unwrap_or_default();
                println!("wireless interface: {name} mac={}", mac.trim());
                found = true;
            }
        }
    }
    if found {
        println!("nl80211 transport: not wired yet (alpha); see docs/pure-wifi-wpa2.md");
        ExitCode::SUCCESS
    } else {
        println!("no wireless device present (expected in a wired VM)");
        println!("handshake + nl80211 codec are covered by: cargo test -p oxidation-wpa");
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "probe".into());
    match arg.as_str() {
        "probe" => probe(),
        "selftest" => {
            // Exercise the public surface without hardware.
            let pmk = oxidation_wpa::Supplicant::derive_pmk(b"password", b"IEEE");
            let ok = pmk[..4] == [0xf4, 0x2c, 0x6f, 0xc5];
            let msg = oxidation_wpa::nl80211::build_get_family(1, "nl80211");
            let parsed = oxidation_wpa::nl80211::parse_message(&msg);
            if ok && parsed.is_some() {
                println!("selftest ok: PMK vector + nl80211 codec");
                ExitCode::SUCCESS
            } else {
                eprintln!("selftest FAILED");
                ExitCode::FAILURE
            }
        }
        "connect" => {
            eprintln!(
                "connect is not wired in alpha: needs AF_NETLINK/AF_PACKET transport \
                 (workspace nix pin) + AP interop proof. Refusing to pretend."
            );
            ExitCode::FAILURE
        }
        other => {
            eprintln!("usage: oxidation-wpa [probe|selftest|connect] (got {other})");
            ExitCode::FAILURE
        }
    }
}
