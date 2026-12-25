//! Setuid-root helper: write a user namespace uid mapping after
//! checking it against /etc/subuid. Logic and rules: idmap module.
#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(oxidation_contain::idmap::run(
        oxidation_contain::idmap::IdKind::Uid,
        &args,
    ));
}
