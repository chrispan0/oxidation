//! Rust network daemon prototype (rust-swaps #9): one validated config
//! model that renders both the incumbent NetworkManager form and the
//! systemd-networkd form, so a future netlink daemon can be compared
//! against the stack it would replace. This crate applies nothing: no
//! sockets, no netlink, no files written. NetworkManager remains the
//! shipped network stack until the parity gate in docs/rust-swaps.md.

use std::{error::Error, fmt, net::IpAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Dhcp,
    Static {
        address: IpAddr,
        prefix_len: u8,
        gateway: Option<IpAddr>,
        dns: Vec<IpAddr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub name: String,
    pub mode: Mode,
    pub mtu: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    BadInterfaceName(String),
    BadPrefixLen { prefix_len: u8, max: u8 },
    GatewayFamilyMismatch,
    BadMtu(u16),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadInterfaceName(n) => write!(f, "invalid interface name {n:?}"),
            Self::BadPrefixLen { prefix_len, max } => {
                write!(f, "prefix length {prefix_len} exceeds {max}")
            }
            Self::GatewayFamilyMismatch => {
                f.write_str("gateway address family differs from interface address")
            }
            Self::BadMtu(mtu) => write!(f, "MTU {mtu} outside 576..=9216"),
        }
    }
}

impl Error for ConfigError {}

impl InterfaceConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        // IFNAMSIZ is 16 including the NUL; names are also file names in
        // both renderers, so keep the charset conservative.
        let ok_name = !self.name.is_empty()
            && self.name.len() <= 15
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if !ok_name {
            return Err(ConfigError::BadInterfaceName(self.name.clone()));
        }
        if let Some(mtu) = self.mtu {
            if !(576..=9216).contains(&mtu) {
                return Err(ConfigError::BadMtu(mtu));
            }
        }
        if let Mode::Static {
            address,
            prefix_len,
            gateway,
            ..
        } = &self.mode
        {
            let max = if address.is_ipv4() { 32 } else { 128 };
            if *prefix_len > max {
                return Err(ConfigError::BadPrefixLen {
                    prefix_len: *prefix_len,
                    max,
                });
            }
            if let Some(gw) = gateway {
                if gw.is_ipv4() != address.is_ipv4() {
                    return Err(ConfigError::GatewayFamilyMismatch);
                }
            }
        }
        Ok(())
    }

    /// systemd-networkd `.network` rendering of the same model.
    pub fn render_networkd(&self) -> String {
        let mut out = format!("[Match]\nName={}\n\n[Network]\n", self.name);
        match &self.mode {
            Mode::Dhcp => out.push_str("DHCP=yes\n"),
            Mode::Static {
                address,
                prefix_len,
                gateway,
                dns,
            } => {
                out.push_str(&format!("Address={address}/{prefix_len}\n"));
                if let Some(gw) = gateway {
                    out.push_str(&format!("Gateway={gw}\n"));
                }
                for server in dns {
                    out.push_str(&format!("DNS={server}\n"));
                }
            }
        }
        if let Some(mtu) = self.mtu {
            out.push_str(&format!("\n[Link]\nMTUBytes={mtu}\n"));
        }
        out
    }

    /// NetworkManager keyfile rendering; `uuid` is supplied by the
    /// caller so rendering stays deterministic and testable.
    pub fn render_nm_keyfile(&self, uuid: &str) -> String {
        let mut out = format!(
            "[connection]\nid=oxidation-{}\nuuid={uuid}\ntype=ethernet\ninterface-name={}\n",
            self.name, self.name
        );
        match &self.mode {
            Mode::Dhcp => out.push_str("\n[ipv4]\nmethod=auto\n\n[ipv6]\nmethod=auto\n"),
            Mode::Static {
                address,
                prefix_len,
                gateway,
                dns,
            } => {
                let family = if address.is_ipv4() { "ipv4" } else { "ipv6" };
                out.push_str(&format!("\n[{family}]\nmethod=manual\n"));
                out.push_str(&format!("address1={address}/{prefix_len}"));
                if let Some(gw) = gateway {
                    out.push_str(&format!(",{gw}"));
                }
                out.push('\n');
                if !dns.is_empty() {
                    let list: Vec<String> = dns.iter().map(ToString::to_string).collect();
                    out.push_str(&format!("dns={};\n", list.join(";")));
                }
            }
        }
        if let Some(mtu) = self.mtu {
            out.push_str(&format!("\n[ethernet]\nmtu={mtu}\n"));
        }
        out
    }

    /// Dry-run apply plan. The dead-man rollback step is not optional:
    /// a network change that strands a remote host must revert itself
    /// unless confirmed reachable, which is the Stage 1 gate.
    pub fn apply_plan(&self) -> Vec<String> {
        vec![
            format!("snapshot current {} configuration", self.name),
            "arm dead-man rollback timer (120s)".to_string(),
            format!("apply {} configuration via netlink", self.name),
            "verify carrier, address, and default route".to_string(),
            "confirm reachability to cancel rollback".to_string(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn dhcp() -> InterfaceConfig {
        InterfaceConfig {
            name: "eth0".into(),
            mode: Mode::Dhcp,
            mtu: None,
        }
    }

    fn statik() -> InterfaceConfig {
        InterfaceConfig {
            name: "enp1s0".into(),
            mode: Mode::Static {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                prefix_len: 24,
                gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                dns: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))],
            },
            mtu: Some(1500),
        }
    }

    #[test]
    fn valid_configs_pass() {
        assert!(dhcp().validate().is_ok());
        assert!(statik().validate().is_ok());
    }

    #[test]
    fn bad_names_rejected() {
        for name in ["", "a/b", "way-too-long-name", "eth 0"] {
            let mut c = dhcp();
            c.name = name.into();
            assert!(matches!(
                c.validate(),
                Err(ConfigError::BadInterfaceName(_))
            ));
        }
    }

    #[test]
    fn bad_prefix_and_mtu_rejected() {
        let mut c = statik();
        if let Mode::Static { prefix_len, .. } = &mut c.mode {
            *prefix_len = 33;
        }
        assert!(matches!(
            c.validate(),
            Err(ConfigError::BadPrefixLen { .. })
        ));
        let mut c = dhcp();
        c.mtu = Some(100);
        assert!(matches!(c.validate(), Err(ConfigError::BadMtu(100))));
    }

    #[test]
    fn gateway_family_mismatch_rejected() {
        let mut c = statik();
        if let Mode::Static { gateway, .. } = &mut c.mode {
            *gateway = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
        }
        assert_eq!(c.validate(), Err(ConfigError::GatewayFamilyMismatch));
    }

    #[test]
    fn both_renderers_agree_on_static() {
        let c = statik();
        let networkd = c.render_networkd();
        assert!(networkd.contains("Address=192.0.2.10/24"));
        assert!(networkd.contains("Gateway=192.0.2.1"));
        assert!(networkd.contains("MTUBytes=1500"));
        let nm = c.render_nm_keyfile("00000000-0000-0000-0000-000000000001");
        assert!(nm.contains("method=manual"));
        assert!(nm.contains("address1=192.0.2.10/24,192.0.2.1"));
        assert!(nm.contains("dns=192.0.2.53;"));
    }

    #[test]
    fn dhcp_renders_auto_everywhere() {
        let c = dhcp();
        assert!(c.render_networkd().contains("DHCP=yes"));
        assert!(c.render_nm_keyfile("u").contains("method=auto"));
    }

    #[test]
    fn apply_plan_always_arms_rollback() {
        let plan = statik().apply_plan();
        assert!(plan.iter().any(|s| s.contains("dead-man rollback")));
        assert!(plan.iter().any(|s| s.contains("cancel rollback")));
    }
}
