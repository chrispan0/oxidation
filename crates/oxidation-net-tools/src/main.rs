//! `oxidation-net-tools`: the guest's operator tools `clear`,
//! `ping`, `nslookup`, `host`, `ss`, `free`, `dmesg`, `lsblk`
//! and `lscpu` in one multicall binary, dispatched by
//! argv0 (the rootfs builders link the names to it, the
//! same pattern as oxctl's getenforce/sestatus symlinks). Run
//! under its own name it takes the tool as the first argument,
//! which is also how the host tests drive it.
//!
//! Why these three: the Dec 29 VM test of the signed alpha
//! found a login shell with no way to clear the screen, test
//! reachability, or query DNS; the same audit found no `host`
//! (BIND), no `ss` (iproute2) and no `free` (procps) either —
//! the first-hour questions "what is listening", "how much RAM
//! is free" and one-line DNS had no answer in-guest. The same
//! audit named `dmesg`, `lsblk` and `lscpu` (util-linux)
//! missing too: "what did the kernel say", "which disk is
//! which" and "what CPU is this" joined the multicall next.
//! coreutils/brush/find/grep/sed/
//! awk/tar ship, but clear is ncurses, ping is iputils and
//! nslookup is BIND, none of which Pure carries. All three are
//! implemented here in Rust with zero `unsafe` (workspace deny);
//! ping uses the unprivileged ICMP datagram socket, nslookup
//! reuses the in-tree DNS stub resolver.

mod clear;
mod dmesg;
mod free;
mod host;
mod lsblk;
mod lscpu;
mod nslookup;
mod ping;
mod resolv;
mod ss;

use std::path::Path;

const USAGE: &str = "Usage: oxidation-net-tools <clear|ping|nslookup|host|ss|free|dmesg|lsblk|lscpu> [args...]\n       clear|ping|nslookup|host|ss|free|dmesg|lsblk|lscpu [args...]   (via argv0 symlink)\n";

fn main() {
    let mut argv = std::env::args();
    let argv0 = argv.next().unwrap_or_default();
    let args: Vec<String> = argv.collect();
    let invoked_as = Path::new(&argv0)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();

    let code = match invoked_as.as_str() {
        "clear" => clear::run(&args),
        "ping" => ping::run(&args),
        "nslookup" => nslookup::run(&args),
        "host" => host::run(&args),
        "ss" => ss::run(&args),
        "free" => free::run(&args),
        "dmesg" => dmesg::run(&args),
        "lsblk" => lsblk::run(&args),
        "lscpu" => lscpu::run(&args),
        _ => match args.first().map(String::as_str) {
            Some("clear") => clear::run(&args[1..]),
            Some("ping") => ping::run(&args[1..]),
            Some("nslookup") => nslookup::run(&args[1..]),
            Some("host") => host::run(&args[1..]),
            Some("ss") => ss::run(&args[1..]),
            Some("free") => free::run(&args[1..]),
            Some("dmesg") => dmesg::run(&args[1..]),
            Some("lsblk") => lsblk::run(&args[1..]),
            Some("lscpu") => lscpu::run(&args[1..]),
            Some("-h" | "--help") => {
                print!("{USAGE}");
                0
            }
            Some("-V" | "--version") => {
                println!(
                    "oxidation-net-tools (Oxidation Pure) {}",
                    env!("CARGO_PKG_VERSION")
                );
                0
            }
            _ => {
                eprint!("{USAGE}");
                2
            }
        },
    };
    std::process::exit(code);
}
