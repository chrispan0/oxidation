//! Container payload proof binary: runs as the OCI bundle entrypoint
//! under youki inside a Pure-like rootfs.

fn main() {
    let release = std::fs::read_to_string("/etc/oxidation/slot-release")
        .unwrap_or_else(|_| "unknown".to_string());
    println!(
        "OXIDATION_YOUKI_OK uid={} pid={} release={}",
        rustix::process::getuid().as_raw(),
        std::process::id(),
        release.trim()
    );
}
