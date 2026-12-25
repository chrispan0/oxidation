//! Setuid-root helper: write a user namespace gid mapping after
//! checking it against /etc/subgid. Logic and rules: idmap module.
#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(oxidation_contain::idmap::run(
        oxidation_contain::idmap::IdKind::Gid,
        &args,
    ));
}
