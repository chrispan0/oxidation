//! Compose network guard: apply plan + direct nfnetlink encoding.
//!
//! The project bridge lives inside the holder's user+network
//! namespace (see `oxctl compose` net-holder), not in the host
//! network namespace, rootful and rootless alike. That is where
//! this guard is applied: the holder is root in its own userns
//! and owns that netns, so it holds CAP_NET_ADMIN over it in
//! both modes and no privileged helper or `nft` binary is
//! needed. Applying the same table in the host netns would be
//! inert (there is no `oxbr0` there) and must not be claimed as
//! enforcement; the host table (`inet oxidation_guard`, applied
//! by PID 1) is a different policy and is never touched here.
//!
//! Scope of the applied table: the forward + input chains of
//! [`crate::render_nft_guard_publish`] with no publish rules.
//! Published ports are proxied by the daemon over a unix socket,
//! so there is no forwarded publish traffic to accept and no
//! DNAT to install in the holder; the DNAT rendering remains
//! the auditable statement of the equivalent rootful
//! host-bridge policy, which compose does not use. What the
//! applied chains enforce, on top of the bridge having no
//! external interface at all:
//!
//! - forward: established/related out of the bridge, peer
//!   traffic per policy, no egress off-bridge unless opted in,
//!   unsolicited inbound to the bridge dropped.
//! - input: established/related replies to holder-initiated
//!   connections (the publish proxy backend), gateway DNS and
//!   ICMP echo per policy, everything else from the bridge to
//!   the holder dropped. Without the established accept the
//!   proxy backend's replies would be dropped by the input
//!   chain; that ordering is load-bearing.
//!
//! This module is pure: it validates a plan, renders the audit
//! ruleset, and encodes one atomic nfnetlink batch
//! (create-if-absent, delete, recreate, chains, rules) that the
//! caller sends over a NETLINK_NETFILTER socket in the holder
//! netns. Re-applying the batch replaces the table atomically,
//! so re-up is idempotent. Removal is the matching
//! create-if-absent + delete batch; in compose the table also
//! dies with the holder netns on `down`.
//!
//! Constants are the kernel UAPI (`linux/netfilter/nf_tables.h`,
//! `nfnetlink.h`), mirroring `oxidation-guard`'s backend. Only
//! the expressions this policy needs are encoded: meta, cmp,
//! payload, ct, bitwise, counter, immediate verdicts.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{render_nft_guard_publish_v6, NetworkGuard};

/// Guard table name inside the holder netns. Fixed, not
/// per-project: the netns is already per-project, so the name
/// cannot collide with another project or with the host guard.
pub const COMPOSE_GUARD_TABLE: &str = "oxidation_compose_guard";

// --- netlink / nfnetlink framing -------------------------------------
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 16;
const NFNL_MSG_BATCH_END: u16 = 17;
const NFPROTO_INET: u8 = 1;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_APPEND: u16 = 0x0800;
const NLA_F_NESTED: u16 = 0x8000;

// --- nftables message types (enum nf_tables_msg_types) ----------------
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;

// Hook numbers (enum nf_inet_hooks), verdicts, chain priority.
// Priority -10 matches the rendered ruleset: ahead of the
// default filter priority so a later default-priority chain in
// the holder netns cannot widen this policy.
const NF_INET_LOCAL_IN: u32 = 1;
const NF_INET_FORWARD: u32 = 2;
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;
const GUARD_PRIORITY: i32 = -10;

// nft_meta_keys values used below.
const META_IIFNAME: u32 = 6;
const META_OIFNAME: u32 = 7;
const META_NFPROTO: u32 = 15;
const META_L4PROTO: u32 = 16;

// nft_cmp_ops.
const CMP_EQ: u32 = 0;
const CMP_NEQ: u32 = 1;

// nft_payload_bases.
const PAYLOAD_NETWORK: u32 = 1;
const PAYLOAD_TRANSPORT: u32 = 2;

// ip_conntrack_info bits for ct state masks.
const CT_ESTABLISHED_RELATED: u32 = 0x6;

const REG1: u32 = 1; // NFT_REG_1, the one data register we use

/// Validated plan for applying the compose guard in one holder
/// netns. Construction validates every identifier and address
/// that reaches the encoder, so a project or service name can
/// never inject nft syntax or overflow an interface-name field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardApplyPlan {
    table: String,
    bridge: String,
    gateway: Ipv4Addr,
    gateway6: Ipv6Addr,
    guard: NetworkGuard,
}

impl GuardApplyPlan {
    pub fn new(
        bridge: &str,
        gateway: Ipv4Addr,
        gateway6: Ipv6Addr,
        guard: NetworkGuard,
    ) -> Result<Self, String> {
        Self::with_table(COMPOSE_GUARD_TABLE, bridge, gateway, gateway6, guard)
    }

    pub fn with_table(
        table: &str,
        bridge: &str,
        gateway: Ipv4Addr,
        gateway6: Ipv6Addr,
        guard: NetworkGuard,
    ) -> Result<Self, String> {
        // IFNAMSIZ is 16 including the NUL; a longer bridge name
        // could never match the 16-byte meta comparison.
        if bridge.len() > 15 {
            return Err(format!(
                "guard: bridge name {bridge:?} exceeds 15 bytes (IFNAMSIZ)"
            ));
        }
        // Reuse the renderer's validation for table/bridge/gateway.
        render_nft_guard_publish_v6(
            table,
            bridge,
            &gateway.to_string(),
            Some(&gateway6.to_string()),
            &guard,
            &[],
        )?;
        Ok(GuardApplyPlan {
            table: table.to_string(),
            bridge: bridge.to_string(),
            gateway,
            gateway6,
            guard,
        })
    }

    pub fn table(&self) -> &str {
        &self.table
    }

    pub fn bridge(&self) -> &str {
        &self.bridge
    }

    /// The audit ruleset this plan applies, in nft syntax. This
    /// is the same text `render_nft_guard_publish` produces for
    /// the forward/input policy with no publish rules; the
    /// batch below is its kernel encoding, rule for rule.
    pub fn ruleset(&self) -> String {
        render_nft_guard_publish_v6(
            &self.table,
            &self.bridge,
            &self.gateway.to_string(),
            Some(&self.gateway6.to_string()),
            &self.guard,
            &[],
        )
        .expect("plan was validated at construction")
    }

    /// Encode the atomic apply batch. Pure function; the caller
    /// sends the bytes over NETLINK_NETFILTER in the holder
    /// netns and must treat a kernel rejection as failure
    /// (nothing was applied; the transaction rolls back).
    pub fn encode_apply_batch(&self) -> Result<Vec<u8>, String> {
        let mut batch = Batch::new();
        // Atomic replace of our own table only: create-if-absent
        // so the delete cannot fail on first up, delete,
        // recreate. One batch, so no packet sees a half-applied
        // policy and re-apply is idempotent.
        batch.nft(NFT_MSG_NEWTABLE, 0, &table_attrs(&self.table)?);
        batch.nft(NFT_MSG_DELTABLE, 0, &table_attrs(&self.table)?);
        batch.nft(NFT_MSG_NEWTABLE, 0, &table_attrs(&self.table)?);
        batch.nft(
            NFT_MSG_NEWCHAIN,
            NLM_F_CREATE,
            &chain_attrs(&self.table, "forward", NF_INET_FORWARD)?,
        );
        batch.nft(
            NFT_MSG_NEWCHAIN,
            NLM_F_CREATE,
            &chain_attrs(&self.table, "input", NF_INET_LOCAL_IN)?,
        );

        let iif_bridge = match_ifname(META_IIFNAME, CMP_EQ, &self.bridge)?;
        let iif_not_bridge = match_ifname(META_IIFNAME, CMP_NEQ, &self.bridge)?;
        let oif_bridge = match_ifname(META_OIFNAME, CMP_EQ, &self.bridge)?;
        let oif_not_bridge = match_ifname(META_OIFNAME, CMP_NEQ, &self.bridge)?;

        // forward: published/egress replies first, then peer,
        // then the egress drop, then unsolicited inbound. Same
        // order as the rendered ruleset.
        let mut rule = iif_bridge.clone();
        rule.extend(oif_not_bridge.clone());
        rule.extend(match_ct_state(CT_ESTABLISHED_RELATED, true)?);
        rule.push(expr_counter()?);
        rule.push(expr_verdict(NF_ACCEPT)?);
        add_rule(&mut batch, &self.table, "forward", &rule)?;

        let mut rule = iif_bridge.clone();
        rule.extend(oif_bridge.clone());
        rule.push(expr_counter()?);
        rule.push(expr_verdict(if self.guard.allow_peer {
            NF_ACCEPT
        } else {
            NF_DROP
        })?);
        add_rule(&mut batch, &self.table, "forward", &rule)?;

        if !self.guard.allow_egress {
            let mut rule = iif_bridge.clone();
            rule.extend(oif_not_bridge);
            rule.push(expr_counter()?);
            rule.push(expr_verdict(NF_DROP)?);
            add_rule(&mut batch, &self.table, "forward", &rule)?;
        }

        let mut rule = iif_not_bridge;
        rule.extend(oif_bridge);
        rule.extend(match_ct_state(CT_ESTABLISHED_RELATED, false)?);
        rule.push(expr_counter()?);
        rule.push(expr_verdict(NF_DROP)?);
        add_rule(&mut batch, &self.table, "forward", &rule)?;

        // input: replies to holder-initiated connections (proxy
        // backend) first, then gateway services, then drop.
        let mut rule = iif_bridge.clone();
        rule.extend(match_ct_state(CT_ESTABLISHED_RELATED, true)?);
        rule.push(expr_counter()?);
        rule.push(expr_verdict(NF_ACCEPT)?);
        add_rule(&mut batch, &self.table, "input", &rule)?;

        if self.guard.gateway_dns {
            for proto in [17u32, 6] {
                // udp, then tcp, as rendered.
                let mut rule = iif_bridge.clone();
                rule.extend(match_gateway_daddr(self.gateway)?);
                rule.extend(match_l4proto(proto)?);
                rule.extend(match_transport_dport(53)?);
                rule.push(expr_counter()?);
                rule.push(expr_verdict(NF_ACCEPT)?);
                add_rule(&mut batch, &self.table, "input", &rule)?;
            }
            for proto in [17u32, 6] {
                let mut rule = iif_bridge.clone();
                rule.extend(match_gateway6_daddr(self.gateway6)?);
                rule.extend(match_l4proto(proto)?);
                rule.extend(match_transport_dport(53)?);
                rule.push(expr_counter()?);
                rule.push(expr_verdict(NF_ACCEPT)?);
                add_rule(&mut batch, &self.table, "input", &rule)?;
            }
        }
        if self.guard.gateway_icmp_echo {
            let mut rule = iif_bridge.clone();
            rule.extend(match_gateway_daddr(self.gateway)?);
            rule.extend(match_l4proto(1)?); // icmp
            rule.push(expr_payload(PAYLOAD_TRANSPORT, 0, 1)?);
            rule.push(expr_cmp(CMP_EQ, &[8])?); // echo-request
            rule.push(expr_counter()?);
            rule.push(expr_verdict(NF_ACCEPT)?);
            add_rule(&mut batch, &self.table, "input", &rule)?;

            let mut rule = iif_bridge.clone();
            rule.extend(match_gateway6_daddr(self.gateway6)?);
            rule.extend(match_l4proto(58)?); // icmpv6
            rule.push(expr_payload(PAYLOAD_TRANSPORT, 0, 1)?);
            rule.push(expr_cmp(CMP_EQ, &[128])?); // echo-request
            rule.push(expr_counter()?);
            rule.push(expr_verdict(NF_ACCEPT)?);
            add_rule(&mut batch, &self.table, "input", &rule)?;
        }
        if self.guard.gateway_dns || self.guard.gateway_icmp_echo {
            // Neighbour discovery for the gateway ULA (see the
            // rendered ruleset): solicitations target the
            // solicited-node multicast group, so no destination
            // match is possible; bridge-scoped ND types only.
            for nd_type in [135u8, 136] {
                // nd-neighbor-solicit, nd-neighbor-advert
                let mut rule = iif_bridge.clone();
                rule.extend(match_nfproto6()?);
                rule.extend(match_l4proto(58)?); // icmpv6
                rule.push(expr_payload(PAYLOAD_TRANSPORT, 0, 1)?);
                rule.push(expr_cmp(CMP_EQ, &[nd_type])?);
                rule.push(expr_counter()?);
                rule.push(expr_verdict(NF_ACCEPT)?);
                add_rule(&mut batch, &self.table, "input", &rule)?;
            }
        }

        let mut rule = iif_bridge;
        rule.push(expr_counter()?);
        rule.push(expr_verdict(NF_DROP)?);
        add_rule(&mut batch, &self.table, "input", &rule)?;

        Ok(batch.finish().0)
    }

    /// Encode the idempotent removal batch for this plan's
    /// table (create-if-absent, then delete).
    pub fn encode_remove_batch(&self) -> Result<Vec<u8>, String> {
        encode_guard_remove_batch(&self.table)
    }
}

/// Idempotent removal batch for a guard table by name, for
/// teardown paths that hold only the name. The name is not
/// validated here (teardown may hold a name the plan never
/// saw), so a name too long for the u16 attribute length
/// field is refused rather than truncated.
pub fn encode_guard_remove_batch(table: &str) -> Result<Vec<u8>, String> {
    let mut batch = Batch::new();
    batch.nft(NFT_MSG_NEWTABLE, 0, &table_attrs(table)?);
    batch.nft(NFT_MSG_DELTABLE, 0, &table_attrs(table)?);
    Ok(batch.finish().0)
}

// --- attribute / batch framing (mirrors oxidation-guard) ---------------

/// Append one nfnetlink attribute. Fallible: the attribute
/// length field is u16, so a payload that does not fit (an
/// unvalidated table name, or a nested attribute wrapping
/// one) is refused instead of truncating the length, which
/// would make the kernel parse the payload tail as attributes.
fn attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) -> Result<(), String> {
    let len = payload
        .len()
        .checked_add(4)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| {
            format!(
                "guard: nfnetlink attribute kind {kind} payload {} bytes exceeds u16 length field",
                payload.len()
            )
        })?;
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    Ok(())
}

// nfnetlink attribute integers are big-endian; register data
// values keep their in-register byte order at their call sites.
fn attr_u32(out: &mut Vec<u8>, kind: u16, value: u32) -> Result<(), String> {
    attr(out, kind, &value.to_be_bytes())
}

fn attr_str(out: &mut Vec<u8>, kind: u16, value: &str) -> Result<(), String> {
    let mut bytes = value.as_bytes().to_vec();
    bytes.push(0);
    attr(out, kind, &bytes)
}

fn attr_nested(out: &mut Vec<u8>, kind: u16, payload: &[u8]) -> Result<(), String> {
    attr(out, kind | NLA_F_NESTED, payload)
}

/// nft_data: nested { NFTA_DATA_VALUE = bytes }.
fn data_attr(out: &mut Vec<u8>, kind: u16, bytes: &[u8]) -> Result<(), String> {
    let mut inner = Vec::new();
    attr(&mut inner, 1, bytes)?; // NFTA_DATA_VALUE
    attr_nested(out, kind, &inner)
}

struct Batch {
    buf: Vec<u8>,
    seq: u32,
}

impl Batch {
    fn new() -> Self {
        let mut batch = Self {
            buf: Vec::new(),
            seq: 0,
        };
        batch.message(
            NFNL_MSG_BATCH_BEGIN,
            NLM_F_REQUEST,
            NFNL_SUBSYS_NFTABLES,
            0, // AF_UNSPEC on batch framing, subsystem in res_id
            &[],
        );
        batch
    }

    fn message(&mut self, kind: u16, flags: u16, res_id: u16, family: u8, attrs: &[u8]) {
        self.seq += 1;
        let total = 16 + 4 + attrs.len();
        self.buf.extend_from_slice(&(total as u32).to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&self.seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes()); // pid: kernel
                                                         // struct nfgenmsg { u8 family; u8 version; __be16 res_id; }
        self.buf.push(family);
        self.buf.push(0); // NFNETLINK_V0
        self.buf.extend_from_slice(&res_id.to_be_bytes());
        self.buf.extend_from_slice(attrs);
    }

    fn nft(&mut self, msg: u16, flags: u16, attrs: &[u8]) {
        self.message(
            (NFNL_SUBSYS_NFTABLES << 8) | msg,
            NLM_F_REQUEST | flags,
            0,
            NFPROTO_INET,
            attrs,
        );
    }

    fn finish(mut self) -> (Vec<u8>, u32) {
        self.message(
            NFNL_MSG_BATCH_END,
            NLM_F_REQUEST | NLM_F_ACK,
            NFNL_SUBSYS_NFTABLES,
            0,
            &[],
        );
        (self.buf, self.seq)
    }
}

fn table_attrs(table: &str) -> Result<Vec<u8>, String> {
    let mut attrs = Vec::new();
    attr_str(&mut attrs, 1, table)?; // NFTA_TABLE_NAME
    attr_u32(&mut attrs, 2, 0)?; // NFTA_TABLE_FLAGS: not dormant
    Ok(attrs)
}

fn chain_attrs(table: &str, name: &str, hook: u32) -> Result<Vec<u8>, String> {
    let mut attrs = Vec::new();
    attr_str(&mut attrs, 1, table)?; // NFTA_CHAIN_TABLE
    attr_str(&mut attrs, 3, name)?; // NFTA_CHAIN_NAME
    let mut hook_attrs = Vec::new();
    attr_u32(&mut hook_attrs, 1, hook)?; // NFTA_HOOK_HOOKNUM
                                         // NFTA_HOOK_PRIORITY is a signed be32.
    attr(&mut hook_attrs, 2, &GUARD_PRIORITY.to_be_bytes())?;
    attr_nested(&mut attrs, 4, &hook_attrs)?; // NFTA_CHAIN_HOOK
    attr_u32(&mut attrs, 5, NF_ACCEPT)?; // NFTA_CHAIN_POLICY
    attr_str(&mut attrs, 7, "filter")?; // NFTA_CHAIN_TYPE
    Ok(attrs)
}

fn add_rule(batch: &mut Batch, table: &str, chain: &str, exprs: &[Vec<u8>]) -> Result<(), String> {
    let mut list = Vec::new();
    for e in exprs {
        attr_nested(&mut list, 1, e)?; // NFTA_LIST_ELEM
    }
    let mut attrs = Vec::new();
    attr_str(&mut attrs, 1, table)?; // NFTA_RULE_TABLE
    attr_str(&mut attrs, 2, chain)?; // NFTA_RULE_CHAIN
    attr_nested(&mut attrs, 4, &list)?; // NFTA_RULE_EXPRESSIONS
    batch.nft(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, &attrs);
    Ok(())
}

// --- expressions -------------------------------------------------------
// Each returns the NFTA_LIST_ELEM payload for one expression:
// { NFTA_EXPR_NAME, NFTA_EXPR_DATA { ... } }.

fn expr(name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut inner = Vec::new();
    attr_str(&mut inner, 1, name)?; // NFTA_EXPR_NAME
    attr_nested(&mut inner, 2, data)?; // NFTA_EXPR_DATA
    Ok(inner)
}

fn expr_meta(key: u32) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    attr_u32(&mut data, 1, REG1)?; // NFTA_META_DREG
    attr_u32(&mut data, 2, key)?; // NFTA_META_KEY
    expr("meta", &data)
}

fn expr_cmp(op: u32, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    attr_u32(&mut data, 1, REG1)?; // NFTA_CMP_SREG
    attr_u32(&mut data, 2, op)?; // NFTA_CMP_OP
    data_attr(&mut data, 3, bytes)?; // NFTA_CMP_DATA
    expr("cmp", &data)
}

fn expr_payload(base: u32, offset: u32, len: u32) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    attr_u32(&mut data, 1, REG1)?; // NFTA_PAYLOAD_DREG
    attr_u32(&mut data, 2, base)?; // NFTA_PAYLOAD_BASE
    attr_u32(&mut data, 3, offset)?; // NFTA_PAYLOAD_OFFSET
    attr_u32(&mut data, 4, len)?; // NFTA_PAYLOAD_LEN
    expr("payload", &data)
}

fn expr_counter() -> Result<Vec<u8>, String> {
    // Anonymous counter: no packets/bytes attributes, the kernel
    // counts from zero. Matches the rendered bare `counter`.
    expr("counter", &[])
}

fn expr_verdict(code: u32) -> Result<Vec<u8>, String> {
    let mut verdict = Vec::new();
    attr_u32(&mut verdict, 1, code)?; // NFTA_VERDICT_CODE
    let mut data = Vec::new();
    attr_u32(&mut data, 1, 0)?; // NFTA_IMMEDIATE_DREG = verdict reg
    let mut immediate_data = Vec::new();
    attr_nested(&mut immediate_data, 2, &verdict)?; // NFTA_DATA_VERDICT
    attr_nested(&mut data, 2, &immediate_data)?; // NFTA_IMMEDIATE_DATA
    expr("immediate", &data)
}

// --- match fragments ---------------------------------------------------

fn match_ifname(key: u32, op: u32, name: &str) -> Result<Vec<Vec<u8>>, String> {
    // Interface names compare as a fixed 16-byte field
    // (IFNAMSIZ), NUL-padded, as nft encodes iifname/oifname.
    if name.len() > 15 {
        return Err(format!(
            "guard: interface name {name:?} exceeds 15 bytes (IFNAMSIZ)"
        ));
    }
    let mut field = [0u8; 16];
    field[..name.len()].copy_from_slice(name.as_bytes());
    Ok(vec![expr_meta(key)?, expr_cmp(op, &field)?])
}

fn match_ct_state(mask: u32, present: bool) -> Result<Vec<Vec<u8>>, String> {
    // ct load state; bitwise reg &= mask; cmp neq 0 for
    // `ct state established,related`, cmp eq 0 for its negation.
    let mut ct = Vec::new();
    attr_u32(&mut ct, 1, REG1)?; // NFTA_CT_DREG
    attr_u32(&mut ct, 2, 0)?; // NFTA_CT_KEY = NFT_CT_STATE
    let mut bitwise = Vec::new();
    attr_u32(&mut bitwise, 1, REG1)?; // SREG
    attr_u32(&mut bitwise, 2, REG1)?; // DREG
    attr_u32(&mut bitwise, 3, 4)?; // LEN
    data_attr(&mut bitwise, 4, &mask.to_ne_bytes())?; // MASK
    data_attr(&mut bitwise, 5, &0u32.to_ne_bytes())?; // XOR
    Ok(vec![
        expr("ct", &ct)?,
        expr("bitwise", &bitwise)?,
        expr_cmp(if present { CMP_NEQ } else { CMP_EQ }, &0u32.to_ne_bytes())?,
    ])
}

fn match_l4proto(proto: u32) -> Result<Vec<Vec<u8>>, String> {
    Ok(vec![
        expr_meta(META_L4PROTO)?,
        expr_cmp(CMP_EQ, &proto.to_ne_bytes())?,
    ])
}

fn match_gateway_daddr(gateway: Ipv4Addr) -> Result<Vec<Vec<u8>>, String> {
    // nfproto ipv4 first so the network payload load is only
    // evaluated for IPv4; daddr is offset 16 in the IPv4 header.
    Ok(vec![
        expr_meta(META_NFPROTO)?,
        expr_cmp(CMP_EQ, &2u32.to_ne_bytes())?, // NFPROTO_IPV4
        expr_payload(PAYLOAD_NETWORK, 16, 4)?,
        expr_cmp(CMP_EQ, &gateway.octets())?,
    ])
}

fn match_nfproto6() -> Result<Vec<Vec<u8>>, String> {
    Ok(vec![
        expr_meta(META_NFPROTO)?,
        expr_cmp(CMP_EQ, &10u32.to_ne_bytes())?, // NFPROTO_IPV6
    ])
}

fn match_gateway6_daddr(gateway: Ipv6Addr) -> Result<Vec<Vec<u8>>, String> {
    // nfproto ipv6 first; daddr is offset 24, 16 bytes, in the
    // IPv6 header.
    let mut fragment = match_nfproto6()?;
    fragment.push(expr_payload(PAYLOAD_NETWORK, 24, 16)?);
    fragment.push(expr_cmp(CMP_EQ, &gateway.octets())?);
    Ok(fragment)
}

fn match_transport_dport(port: u16) -> Result<Vec<Vec<u8>>, String> {
    // TCP and UDP both carry dport at transport offset 2.
    Ok(vec![
        expr_payload(PAYLOAD_TRANSPORT, 2, 2)?,
        expr_cmp(CMP_EQ, &port.to_be_bytes())?,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_plan() -> GuardApplyPlan {
        GuardApplyPlan::new(
            "oxbr0",
            Ipv4Addr::new(10, 99, 77, 1),
            "fd10:9977::1".parse().unwrap(),
            NetworkGuard::default(),
        )
        .unwrap()
    }

    fn walk_messages(bytes: &[u8]) -> Vec<(u16, u16)> {
        let mut out = Vec::new();
        let mut offset = 0;
        while offset + 16 <= bytes.len() {
            let len = u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            assert!(len >= 20 && offset + len <= bytes.len(), "bad nlmsg len");
            assert_eq!(len % 4, 0, "nlmsg not 4-aligned");
            let kind = u16::from_ne_bytes([bytes[offset + 4], bytes[offset + 5]]);
            let flags = u16::from_ne_bytes([bytes[offset + 6], bytes[offset + 7]]);
            out.push((kind, flags));
            offset += len;
        }
        assert_eq!(offset, bytes.len());
        out
    }

    fn count_kind(messages: &[(u16, u16)], msg: u16) -> usize {
        messages
            .iter()
            .filter(|(k, _)| *k == (NFNL_SUBSYS_NFTABLES << 8) | msg)
            .count()
    }

    #[test]
    fn apply_batch_framing_order_and_rule_count() {
        let plan = default_plan();
        let bytes = plan.encode_apply_batch().unwrap();
        let messages = walk_messages(&bytes);
        let kinds: Vec<u16> = messages.iter().map(|(k, _)| *k).collect();
        assert_eq!(kinds.first(), Some(&NFNL_MSG_BATCH_BEGIN));
        assert_eq!(kinds.last(), Some(&NFNL_MSG_BATCH_END));
        assert!(messages.last().unwrap().1 & NLM_F_ACK != 0);
        let nft = |msg: u16| (NFNL_SUBSYS_NFTABLES << 8) | msg;
        // create-if-absent, delete, recreate, forward, input.
        assert_eq!(
            &kinds[1..6],
            &[
                nft(NFT_MSG_NEWTABLE),
                nft(NFT_MSG_DELTABLE),
                nft(NFT_MSG_NEWTABLE),
                nft(NFT_MSG_NEWCHAIN),
                nft(NFT_MSG_NEWCHAIN),
            ]
        );
        // Default policy: forward established/peer/egress-drop/
        // unsolicited-drop (4) + input established/DNS v4 udp+tcp/
        // DNS v6 udp+tcp/ICMP echo/ICMPv6 echo/ND solicit+advert/
        // drop (10).
        assert_eq!(count_kind(&messages, NFT_MSG_NEWRULE), 14);
        let text = String::from_utf8_lossy(&bytes);
        for needle in [COMPOSE_GUARD_TABLE, "forward", "input", "counter", "oxbr0"] {
            assert!(text.contains(needle), "missing {needle}");
        }
        // No NAT/DNAT in the holder: publishing is proxied.
        assert!(!text.contains("nat"));
        assert!(!plan.ruleset().contains("dnat"));
    }

    #[test]
    fn ruleset_is_the_rendered_forward_input_policy() {
        let plan = default_plan();
        let ruleset = plan.ruleset();
        assert!(ruleset.contains(&format!("table inet {COMPOSE_GUARD_TABLE}")));
        assert!(ruleset.contains("type filter hook forward priority -10; policy accept;"));
        assert!(ruleset.contains("type filter hook input priority -10; policy accept;"));
        // Established replies must reach the holder (proxy
        // backend) before the input drop.
        let established = ruleset
            .find("iifname \"oxbr0\" ct state established,related counter accept")
            .expect("input established accept");
        let drop = ruleset
            .rfind("iifname \"oxbr0\" counter drop")
            .expect("input drop");
        assert!(established < drop);
    }

    #[test]
    fn policy_variants_change_the_batch() {
        let open = GuardApplyPlan::new(
            "oxbr0",
            Ipv4Addr::new(10, 99, 77, 1),
            "fd10:9977::1".parse().unwrap(),
            NetworkGuard {
                allow_egress: true,
                allow_peer: false,
                gateway_dns: false,
                gateway_icmp_echo: false,
            },
        )
        .unwrap();
        let messages = walk_messages(&open.encode_apply_batch().unwrap());
        // forward established/peer-drop/unsolicited (3, no egress
        // drop) + input established/drop (2, no DNS/ICMP/ND).
        assert_eq!(count_kind(&messages, NFT_MSG_NEWRULE), 5);
        assert_ne!(
            open.encode_apply_batch().unwrap(),
            default_plan().encode_apply_batch().unwrap()
        );
    }

    #[test]
    fn invalid_plan_inputs_are_refused() {
        let gw = Ipv4Addr::new(10, 99, 77, 1);
        let gw6: Ipv6Addr = "fd10:9977::1".parse().unwrap();
        assert!(GuardApplyPlan::new("oxbr0;evil", gw, gw6, NetworkGuard::default()).is_err());
        assert!(
            GuardApplyPlan::new("a-very-long-bridge-name", gw, gw6, NetworkGuard::default())
                .is_err()
        );
        assert!(GuardApplyPlan::with_table(
            "x; drop table inet y",
            "oxbr0",
            gw,
            gw6,
            NetworkGuard::default()
        )
        .is_err());
        // Rendered audit ruleset carries the v6 input accepts.
        let ruleset = default_plan().ruleset();
        assert!(ruleset.contains("ip6 daddr fd10:9977::1 udp dport 53"));
        assert!(ruleset.contains("icmpv6 type echo-request"));
        assert!(ruleset.contains("icmpv6 type nd-neighbor-solicit"));
    }

    #[test]
    fn remove_batch_is_idempotent_shape() {
        let plan = default_plan();
        let messages = walk_messages(&plan.encode_remove_batch().unwrap());
        assert_eq!(messages.len(), 4); // begin, newtable, deltable, end
        assert_eq!(
            plan.encode_remove_batch().unwrap(),
            encode_guard_remove_batch(COMPOSE_GUARD_TABLE).unwrap()
        );
    }
    fn fnv1a(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
        hash
    }

    #[test]
    fn oversized_table_name_is_refused_not_truncated() {
        // encode_guard_remove_batch takes an unvalidated name:
        // 65530 bytes + NUL is the exact u16 attr boundary,
        // anything longer must refuse instead of truncating
        // the nfnetlink attribute length.
        let boundary = "a".repeat(65_530);
        let bytes = encode_guard_remove_batch(&boundary).unwrap();
        // Batch-begin (20) + message header (20), then the
        // table-name attribute header.
        assert_eq!(u16::from_ne_bytes([bytes[40], bytes[41]]), u16::MAX);
        assert!(encode_guard_remove_batch(&"a".repeat(65_531)).is_err());
        assert!(encode_guard_remove_batch(&"a".repeat(200_000)).is_err());
    }

    #[test]
    fn valid_encodings_are_byte_identical() {
        // Golden FNV-1a hashes captured from the pre-fallible
        // encoders at the base commit.
        let plan = default_plan();
        let apply = plan.encode_apply_batch().unwrap();
        assert_eq!((apply.len(), fnv1a(&apply)), (7004, 0x897a_8b08_ee19_a969));
        let remove = plan.encode_remove_batch().unwrap();
        assert_eq!((remove.len(), fnv1a(&remove)), (152, 0x0d21_6498_d5e6_0336));
    }
}
