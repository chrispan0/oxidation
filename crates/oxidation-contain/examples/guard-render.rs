//! Print the rootful-bridge guard + publish ruleset for audit:
//! `cargo run -p oxidation-contain --example guard-render | nft -c -f -`
//! (inside a user+net namespace for the check on a dev host).
use oxidation_contain::{render_nft_guard_publish, NetworkGuard, PublishRule};

fn main() {
    let publish = vec![
        PublishRule {
            host_ip: Some("127.0.0.1".into()),
            host_port: 18080,
            container_ip: "10.99.77.3".into(),
            container_port: 8080,
            protocol: "tcp".into(),
        },
        PublishRule {
            host_ip: None,
            host_port: 19999,
            container_ip: "10.99.77.3".into(),
            container_port: 9999,
            protocol: "udp".into(),
        },
    ];
    match render_nft_guard_publish(
        "oxidation_demo",
        "oxbr0",
        "10.99.77.1",
        &NetworkGuard::default(),
        &publish,
    ) {
        Ok(ruleset) => print!("{ruleset}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
