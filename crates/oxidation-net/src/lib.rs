//! Oxidation Pure network stack: DHCPv4 client, DNS stub resolver
//! and rtnetlink link manager, all in Rust.
//!
//! Pure is a fully Rust userspace on a Linux kernel, so the network
//! path that appliance Oxidation borrowed from NetworkManager /
//! systemd-networkd / dhclient (all C) is owned here. Design rules:
//!
//! * codecs and state machines are pure and unit-tested with
//!   injected clocks/transports; system mutation is a separate,
//!   explicit step (`link::NetlinkExecutor`, resolv.conf rendering);
//! * zero `unsafe` in this crate; the one syscall dependency (`nix`,
//!   already in the workspace tree) is flagged in
//!   docs/pure-network-ssh.md;
//! * hostile-network inputs (DHCP replies, DNS answers) are
//!   validated before they can influence configuration.

pub mod dhcp;
pub mod dns;
pub mod link;
