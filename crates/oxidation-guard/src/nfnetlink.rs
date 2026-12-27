//! Direct nfnetlink backend for oxidation-guard.
//!
//! This replaces the staged `nft` binary handoff: the complete
//! default-deny policy is hand-encoded as one atomic nfnetlink batch
//! (NFNL_MSG_BATCH_BEGIN .. BATCH_END over NETLINK_NETFILTER) and
//! committed by the kernel, or not at all. No C parser binary runs at
//! boot, nothing is resident afterwards, and this crate stays
//! zero-`unsafe` (the socket goes through `nix`'s safe wrappers, the
//! same pinned dependency oxidation-net already uses; `nix` contains
//! unsafe internally like every syscall layer).
//!
//! The encoded policy is exactly the policy `render()` prints for
//! humans: same table, chains, rule order, sets, meters, limits, log
//! prefix and reject. `render` remains the audit view; this module is
//! the kernel view. The netns proof (scripts/pure-guard-netns-proof.sh)
//! applies this backend and diffs `nft list table` against the
//! rendered ruleset applied by `nft` itself, so the two views cannot
//! drift silently.
//!
//! Constants are the kernel UAPI (`linux/netfilter/nf_tables.h`,
//! `nfnetlink.h`): message types, attribute numbers, expression
//! names. Only the expressions the guard policy needs are encoded:
//! meta, cmp, payload, ct, bitwise, lookup, dynset (meters), limit,
//! log, reject, immediate verdicts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// Interval set elements: (start, exclusive end) byte strings.
type IntervalElements = Vec<(Vec<u8>, Option<Vec<u8>>)>;

use crate::{Config, TABLE};

// --- netlink / nfnetlink framing -------------------------------------
const NETLINK_NETFILTER_PROTO: u16 = 12; // via nix SockProtocol below
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 16;
const NFNL_MSG_BATCH_END: u16 = 17;
const NFPROTO_INET: u8 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP: u16 = 0x0300; // ROOT | MATCH
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_APPEND: u16 = 0x0800;
const NLA_F_NESTED: u16 = 0x8000;

// --- nftables message types (enum nf_tables_msg_types) ----------------
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_GETTABLE: u16 = 1;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_GETCHAIN: u16 = 4;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_GETRULE: u16 = 7;
const NFT_MSG_NEWSET: u16 = 9;
const NFT_MSG_GETSET: u16 = 10;
const NFT_MSG_NEWSETELEM: u16 = 12;

// Hook numbers (enum nf_inet_hooks) and verdicts.
const NF_INET_LOCAL_IN: u32 = 1;
const NF_INET_FORWARD: u32 = 2;
const NF_INET_LOCAL_OUT: u32 = 3;
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;

// Set flags (enum nft_set_flags).
const NFT_SET_ANONYMOUS: u32 = 0x01;
const NFT_SET_CONSTANT: u32 = 0x02;
const NFT_SET_INTERVAL: u32 = 0x04;
const NFT_SET_TIMEOUT: u32 = 0x10;
const NFT_SET_EVAL: u32 = 0x20;

// nftables userspace datatype ids (informational key_type on sets;
// the kernel stores them, `nft list` renders types from them).
const TYPE_IPADDR: u32 = 7;
const TYPE_IP6ADDR: u32 = 8;
const TYPE_INET_SERVICE: u32 = 13;
const TYPE_ICMP_TYPE: u32 = 14;
const TYPE_ICMPV6_TYPE: u32 = 29;

const REG1: u32 = 1; // NFT_REG_1, the one data register we use

/// Largest payload the nested NFTA_SET_ELEM_LIST_ELEMENTS
/// attribute can carry: its length field is u16 and includes
/// the 4-byte attribute header. A set whose encoded elements
/// exceed this is split across several NFT_MSG_NEWSETELEM
/// messages inside the same batch (see `add_anon_set`), never
/// truncated and never split across batches, so the batch
/// stays atomic and the single batch-end ACK still proves
/// commit of every element.
const MAX_SET_ELEM_LIST_PAYLOAD: usize = u16::MAX as usize - 4;

/// Largest slice of a batch handed to one `sendmsg`. A batch
/// may span several datagrams -- BATCH_BEGIN in the first,
/// BATCH_END in the last; the kernel accumulates the
/// transaction per socket until BATCH_END -- so a huge set
/// does not need one unbounded datagram (which the socket
/// send buffer would refuse). Chunks are cut only on nlmsg
/// boundaries; a single message larger than this (a maximal
/// NEWSETELEM is ~64 KiB) is sent alone.
const MAX_BATCH_SEND_CHUNK: usize = 128 * 1024;

/// Append one nfnetlink attribute. Fallible: the attribute
/// length field is u16, so a payload that does not fit --
/// reachable here through a nested set-element list built
/// from an unbounded port/source count in `Config`, not just
/// a long name -- is refused instead of truncating the
/// length, which would make the kernel parse the payload
/// tail as attributes and could silently widen the policy.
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

// nfnetlink attribute integers are big-endian (libnftnl encodes
// every u32/u64 attribute with htonl/htonll; the kernel reads them
// with ntohl). This is the one place that differs from rtnetlink.
// Register *data* values (cmp/bitwise operands) are not attributes
// and keep their in-register byte order at their call sites.
fn attr_u32(out: &mut Vec<u8>, kind: u16, value: u32) -> Result<(), String> {
    attr(out, kind, &value.to_be_bytes())
}

fn attr_u64(out: &mut Vec<u8>, kind: u16, value: u64) -> Result<(), String> {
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
        // Batch begin: res_id names the subsystem being batched.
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
        let start = self.buf.len();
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
        debug_assert_eq!(self.buf.len() - start, total);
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

fn table_attrs() -> Result<Vec<u8>, String> {
    let mut attrs = Vec::new();
    attr_str(&mut attrs, 1, TABLE)?; // NFTA_TABLE_NAME
    attr_u32(&mut attrs, 2, 0)?; // NFTA_TABLE_FLAGS: not dormant
    Ok(attrs)
}

fn chain_attrs(name: &str, hook: u32, policy: u32) -> Result<Vec<u8>, String> {
    let mut attrs = Vec::new();
    attr_str(&mut attrs, 1, TABLE)?; // NFTA_CHAIN_TABLE
    attr_str(&mut attrs, 3, name)?; // NFTA_CHAIN_NAME
    let mut hook_attrs = Vec::new();
    attr_u32(&mut hook_attrs, 1, hook)?; // NFTA_HOOK_HOOKNUM
    attr_u32(&mut hook_attrs, 2, 0)?; // NFTA_HOOK_PRIORITY: filter
    attr_nested(&mut attrs, 4, &hook_attrs)?; // NFTA_CHAIN_HOOK
    attr_u32(&mut attrs, 5, policy)?; // NFTA_CHAIN_POLICY
    attr_str(&mut attrs, 7, "filter")?; // NFTA_CHAIN_TYPE
    Ok(attrs)
}

/// One anonymous constant set plus its elements. Returns the set id
/// the lookup expression must reference.
fn add_anon_set(
    batch: &mut Batch,
    next_id: &mut u32,
    key_type: u32,
    key_len: u32,
    interval: bool,
    elements: &[(Vec<u8>, Option<Vec<u8>>)], // (key, inclusive key_end)
) -> Result<(String, u32), String> {
    *next_id += 1;
    let id = *next_id;
    let name = format!("__set{id}");
    let mut flags = NFT_SET_ANONYMOUS | NFT_SET_CONSTANT;
    if interval {
        flags |= NFT_SET_INTERVAL;
    }
    let mut attrs = Vec::new();
    attr_str(&mut attrs, 1, TABLE)?; // NFTA_SET_TABLE
    attr_str(&mut attrs, 2, &name)?; // NFTA_SET_NAME
    attr_u32(&mut attrs, 3, flags)?; // NFTA_SET_FLAGS
    attr_u32(&mut attrs, 4, key_type)?; // NFTA_SET_KEY_TYPE
    attr_u32(&mut attrs, 5, key_len)?; // NFTA_SET_KEY_LEN
    let mut desc = Vec::new();
    let desc_size = elements
        .iter()
        .map(|(_, end)| if end.is_some() { 2usize } else { 1 })
        .sum::<usize>();
    attr_u32(
        &mut desc,
        1,
        u32::try_from(desc_size)
            .map_err(|_| "guard: set element count exceeds u32 desc size".to_string())?,
    )?; // NFTA_SET_DESC_SIZE
    attr_nested(&mut attrs, 9, &desc)?; // NFTA_SET_DESC
    attr_u32(&mut attrs, 10, id)?; // NFTA_SET_ID
    batch.nft(NFT_MSG_NEWSET, NLM_F_CREATE, &attrs);

    // Encode each logical element on its own first: an
    // interval's start element and its exclusive-end element
    // are one unit and are never split across messages, so
    // the kernel never sees a dangling interval start in one
    // message and its end in the next.
    let mut entries = Vec::with_capacity(elements.len());
    for (key, key_end) in elements {
        let mut entry = Vec::new();
        let mut elem = Vec::new();
        data_attr(&mut elem, 1, key)?; // NFTA_SET_ELEM_KEY
        attr_nested(&mut entry, 1, &elem)?; // NFTA_LIST_ELEM
        if let Some(end) = key_end {
            // Interval sets encode [start, end] as a start element
            // plus an exclusive-end element (end + 1) flagged
            // NFT_SET_ELEM_INTERVAL_END. When end is the top of the
            // address space there is no end + 1; the interval then
            // runs to the top with no closing element, which is how
            // nft encodes e.g. 0.0.0.0/0.
            let mut exclusive = end.clone();
            let mut carry = true;
            for byte in exclusive.iter_mut().rev() {
                if carry {
                    let (next, overflow) = byte.overflowing_add(1);
                    *byte = next;
                    carry = overflow;
                }
            }
            if !carry {
                let mut elem = Vec::new();
                data_attr(&mut elem, 1, &exclusive)?;
                attr_u32(&mut elem, 3, 1)?; // NFTA_SET_ELEM_FLAGS = INTERVAL_END
                attr_nested(&mut entry, 1, &elem)?;
            }
        }
        entries.push(entry);
    }
    // One NEWSETELEM per chunk, all inside this batch, in
    // element order, each with the same flags and its own
    // seq. No per-message ACK is requested (as before): the
    // batch-end ACK covers all of them, and a kernel error
    // on any chunk rejects and rolls back the whole batch,
    // so a partial element list can never commit. A set
    // that fits in one chunk encodes byte-identically to
    // the pre-splitting encoder.
    for list in split_set_elem_lists(entries, MAX_SET_ELEM_LIST_PAYLOAD)? {
        let mut attrs = Vec::new();
        attr_str(&mut attrs, 1, TABLE)?; // NFTA_SET_ELEM_LIST_TABLE
        attr_str(&mut attrs, 2, &name)?; // NFTA_SET_ELEM_LIST_SET
        attr_nested(&mut attrs, 3, &list)?; // NFTA_SET_ELEM_LIST_ELEMENTS
        attr_u32(&mut attrs, 4, id)?; // NFTA_SET_ELEM_LIST_SET_ID
        batch.nft(NFT_MSG_NEWSETELEM, NLM_F_CREATE, &attrs);
    }
    Ok((name, id))
}

/// Greedily pack encoded set-element entries, in order, into
/// element-list payloads of at most `max_payload` bytes.
/// Every entry is kept whole (an interval pair travels
/// together); an entry larger than `max_payload` can never
/// be encoded and is refused, as before, instead of being
/// truncated. An empty entry list yields one empty payload,
/// preserving the single empty NEWSETELEM the encoder has
/// always emitted for an empty set.
fn split_set_elem_lists(entries: Vec<Vec<u8>>, max_payload: usize) -> Result<Vec<Vec<u8>>, String> {
    let mut lists = Vec::new();
    let mut list = Vec::new();
    for entry in entries {
        if entry.len() > max_payload {
            return Err(format!(
                "guard: single set element encodes to {} bytes, exceeding the {max_payload}-byte nfnetlink element-list limit",
                entry.len()
            ));
        }
        if list.len() + entry.len() > max_payload {
            lists.push(std::mem::take(&mut list));
        }
        list.extend_from_slice(&entry);
    }
    lists.push(list);
    Ok(lists)
}

/// Named dynamic meter set (ssh_rate4/6): elements are added by the
/// dynset expression at packet time, each carrying a limit. The set
/// carries NFT_SET_TIMEOUT, and every dynset add carries the
/// element timeout (crate::METER_ELEMENT_TIMEOUT_SECS):
/// without it every source that ever connected -- spoofed SYNs
/// included -- kept an element forever, until the set filled and
/// new sources could no longer be metered or admitted. Elements
/// are kernel state only; a reboot or a fresh `apply` starts with
/// an empty set, so polling can never ban a source across boots.
fn add_meter_set(
    batch: &mut Batch,
    next_id: &mut u32,
    name: &str,
    key_type: u32,
    key_len: u32,
) -> Result<(), String> {
    *next_id += 1;
    let mut attrs = Vec::new();
    attr_str(&mut attrs, 1, TABLE)?;
    attr_str(&mut attrs, 2, name)?;
    attr_u32(&mut attrs, 3, NFT_SET_EVAL | NFT_SET_TIMEOUT)?;
    attr_u32(&mut attrs, 4, key_type)?;
    attr_u32(&mut attrs, 5, key_len)?;
    // No NFTA_SET_DESC: a dynamic meter set has no fixed size (the
    // kernel rejects a desc size here); nft list renders size 65535
    // as the dynamic-set default.
    attr_u32(&mut attrs, 10, *next_id)?; // NFTA_SET_ID
                                         // No NFTA_SET_TIMEOUT: the per-element NFTA_DYNSET_TIMEOUT on
                                         // every add carries the lifetime, which is also the shape
                                         // `nft` itself produces for the rendered
                                         // `meter name { ip saddr timeout 120s limit ... }` spelling,
                                         // so kernel state diffs clean against the render.
    batch.nft(NFT_MSG_NEWSET, NLM_F_CREATE, &attrs);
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
    // nft_meta_keys: NFPROTO=15, L4PROTO=16, IIFNAME=6
    let mut data = Vec::new();
    attr_u32(&mut data, 1, REG1)?; // NFTA_META_DREG
    attr_u32(&mut data, 2, key)?; // NFTA_META_KEY
    expr("meta", &data)
}

fn expr_cmp(op: u32, bytes: &[u8]) -> Result<Vec<u8>, String> {
    // nft_cmp_ops: EQ=0, NEQ=1
    let mut data = Vec::new();
    attr_u32(&mut data, 1, REG1)?; // NFTA_CMP_SREG
    attr_u32(&mut data, 2, op)?; // NFTA_CMP_OP
    data_attr(&mut data, 3, bytes)?; // NFTA_CMP_DATA
    expr("cmp", &data)
}

fn expr_payload(base: u32, offset: u32, len: u32) -> Result<Vec<u8>, String> {
    // nft_payload_bases: NETWORK=1, TRANSPORT=2
    let mut data = Vec::new();
    attr_u32(&mut data, 1, REG1)?; // NFTA_PAYLOAD_DREG
    attr_u32(&mut data, 2, base)?; // NFTA_PAYLOAD_BASE
    attr_u32(&mut data, 3, offset)?; // NFTA_PAYLOAD_OFFSET
    attr_u32(&mut data, 4, len)?; // NFTA_PAYLOAD_LEN
    expr("payload", &data)
}

fn expr_ct_state_bitwise_cmp(mask: u32) -> Result<Vec<Vec<u8>>, String> {
    // ct load state; bitwise reg &= mask; cmp neq 0. This is how
    // `ct state established,related` (mask 0x6), `invalid` (0x1)
    // and `new` (0x8) are encoded; bits are ip_conntrack_info.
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
        expr_cmp(1, &0u32.to_ne_bytes())?,
    ])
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

fn expr_lookup(set_name: &str, set_id: u32) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    attr_str(&mut data, 1, set_name)?; // NFTA_LOOKUP_SET
    attr_u32(&mut data, 2, REG1)?; // NFTA_LOOKUP_SREG
    attr_u32(&mut data, 4, set_id)?; // NFTA_LOOKUP_SET_ID
    expr("lookup", &data)
}

fn limit_data(rate: u64, unit_secs: u64, burst: u32, invert: bool) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    attr_u64(&mut data, 1, rate)?; // NFTA_LIMIT_RATE
    attr_u64(&mut data, 2, unit_secs)?; // NFTA_LIMIT_UNIT (seconds)
    attr_u32(&mut data, 3, burst)?; // NFTA_LIMIT_BURST
    attr_u32(&mut data, 4, 0)?; // NFTA_LIMIT_TYPE = packets
    if invert {
        attr_u32(&mut data, 5, 1)?; // NFTA_LIMIT_FLAGS = F_INV ("over")
    }
    Ok(data)
}

fn expr_limit(rate: u64, unit_secs: u64, burst: u32) -> Result<Vec<u8>, String> {
    expr("limit", &limit_data(rate, unit_secs, burst, false)?)
}

fn expr_dynset_meter(set_name: &str, rate_per_minute: u32) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    attr_str(&mut data, 1, set_name)?; // NFTA_DYNSET_SET_NAME
                                       // NFTA_DYNSET_OP = UPDATE, not ADD: this is what `nft` emits
                                       // for `meter`, and it refreshes the element timeout on every
                                       // packet, so an actively polling source keeps its (drained)
                                       // bucket instead of expiring mid-abuse and regaining a fresh
                                       // burst every timeout period. ADD and UPDATE were
                                       // indistinguishable before elements had a timeout.
    attr_u32(&mut data, 3, 1)?;
    attr_u32(&mut data, 4, REG1)?; // NFTA_DYNSET_SREG_KEY
    attr_u64(
        &mut data,
        6, // NFTA_DYNSET_TIMEOUT (milliseconds)
        crate::METER_ELEMENT_TIMEOUT_SECS * 1000,
    )?;
    // NFTA_DYNSET_EXPR: one nested expression (the per-source limit,
    // inverted: it "matches" when the source is over the rate).
    let inner = expr(
        "limit",
        &limit_data(
            u64::from(rate_per_minute),
            60,
            crate::meter_burst(rate_per_minute),
            true,
        )?,
    )?;
    attr_nested(&mut data, 7, &inner)?;
    expr("dynset", &data)
}

fn expr_log_drop() -> Result<Vec<u8>, String> {
    // log prefix "..." flags all: NF_LOG_TCPSEQ|TCPOPT|IPOPT|UID|
    // MACDECODE = 0x01|0x02|0x04|0x08|0x10.
    let mut data = Vec::new();
    attr_str(&mut data, 2, "oxidation-guard drop: ")?; // NFTA_LOG_PREFIX
    attr_u32(&mut data, 6, 0x2f)?; // NFTA_LOG_FLAGS: flags all
    expr("log", &data)
}

fn expr_reject_admin_prohibited() -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    attr_u32(&mut data, 1, 2)?; // NFTA_REJECT_TYPE = ICMPX_UNREACH
    attr(&mut data, 2, &[3])?; // NFTA_REJECT_ICMP_CODE = ADMIN_PROHIBITED
    expr("reject", &data)
}

fn add_rule(batch: &mut Batch, chain: &str, exprs: &[Vec<u8>]) -> Result<(), String> {
    let mut list = Vec::new();
    for e in exprs {
        attr_nested(&mut list, 1, e)?; // NFTA_LIST_ELEM
    }
    let mut attrs = Vec::new();
    attr_str(&mut attrs, 1, TABLE)?; // NFTA_RULE_TABLE
    attr_str(&mut attrs, 2, chain)?; // NFTA_RULE_CHAIN
    attr_nested(&mut attrs, 4, &list)?; // NFTA_RULE_EXPRESSIONS
    batch.nft(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND, &attrs);
    Ok(())
}

// Match fragments shared by several rules.
fn match_l4proto(proto: u32) -> Result<Vec<Vec<u8>>, String> {
    Ok(vec![expr_meta(16)?, expr_cmp(0, &proto.to_ne_bytes())?])
}

fn match_nfproto(family: u32) -> Result<Vec<Vec<u8>>, String> {
    // NFPROTO_IPV4=2, NFPROTO_IPV6=10
    Ok(vec![expr_meta(15)?, expr_cmp(0, &family.to_ne_bytes())?])
}

fn match_tcp_dport(port: u16) -> Result<Vec<Vec<u8>>, String> {
    let mut v = match_l4proto(6)?;
    v.push(expr_payload(2, 2, 2)?);
    v.push(expr_cmp(0, &port.to_be_bytes())?);
    Ok(v)
}

fn match_saddr(v6: bool) -> Result<Vec<Vec<u8>>, String> {
    let mut v = match_nfproto(if v6 { 10 } else { 2 })?;
    if v6 {
        v.push(expr_payload(1, 8, 16)?);
    } else {
        v.push(expr_payload(1, 12, 4)?);
    }
    Ok(v)
}

/// Parse "addr[/prefix]" into an inclusive interval element.
fn cidr_element(text: &str) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    let (addr_text, prefix) = match text.split_once('/') {
        Some((addr, prefix)) => (
            addr,
            prefix
                .parse::<u32>()
                .map_err(|_| format!("ssh_sources: invalid CIDR \"{text}\""))?,
        ),
        None => (text, u32::MAX),
    };
    match addr_text.parse::<IpAddr>() {
        Ok(IpAddr::V4(addr)) => {
            let bits = if prefix == u32::MAX { 32 } else { prefix };
            if bits > 32 {
                return Err(format!("ssh_sources: invalid CIDR \"{text}\""));
            }
            let host_bits = 32 - bits;
            // /0: host_bits == 32, shifting a u32 by its width
            // panics with overflow checks and wraps without them,
            // giving a wrong interval start. Mask instead.
            let mask = if bits == 0 { 0 } else { u32::MAX << host_bits };
            let start = u32::from(addr) & mask;
            let end = start | !mask;
            Ok((
                false,
                Ipv4Addr::from(start).octets().to_vec(),
                Ipv4Addr::from(end).octets().to_vec(),
            ))
        }
        Ok(IpAddr::V6(addr)) => {
            let bits = if prefix == u32::MAX { 128 } else { prefix };
            if bits > 128 {
                return Err(format!("ssh_sources: invalid CIDR \"{text}\""));
            }
            let host_bits = 128 - bits;
            // /0: same width-shift hazard as the v4 arm.
            let mask = if bits == 0 { 0 } else { u128::MAX << host_bits };
            let start = u128::from(addr) & mask;
            let end = start | !mask;
            Ok((
                true,
                Ipv6Addr::from(start).octets().to_vec(),
                Ipv6Addr::from(end).octets().to_vec(),
            ))
        }
        Err(_) => Err(format!("ssh_sources: invalid CIDR \"{text}\"")),
    }
}

/// Encode the full atomic replace batch for `config`. Pure function:
/// `check` runs this and nothing else; `apply` sends the bytes.
/// Encode source-restricted, per-source-metered accept rules for
/// one TCP port (SSH, and the LAN web UI), mirroring
/// `render_port_rules` in lib.rs rule for rule. `sources` empty
/// means anywhere (SSH only; validate forbids it for web).
#[allow(clippy::too_many_arguments)]
fn add_port_rules(
    batch: &mut Batch,
    next_set_id: &mut u32,
    port: u16,
    sources: &[String],
    rate_per_minute: u32,
    meter4: &'static str,
    meter6: &'static str,
    rate_exempt_sources: &[String],
) -> Result<(), String> {
    // SSH: optional source restriction + per-source meter, then accept.
    {
        let mut v4_sources = Vec::new();
        let mut v6_sources = Vec::new();
        for source in sources {
            let (v6, start, end) = cidr_element(source)?;
            if v6 {
                v6_sources.push((start, Some(end)));
            } else {
                v4_sources.push((start, Some(end)));
            }
        }
        // (v6?, source elements or None for anywhere, meter set name)
        let families: Vec<(bool, Option<IntervalElements>, &str)> = if sources.is_empty() {
            vec![(false, None, meter4), (true, None, meter6)]
        } else {
            let mut f = Vec::new();
            if !v4_sources.is_empty() {
                f.push((false, Some(v4_sources), meter4));
            }
            if !v6_sources.is_empty() {
                f.push((true, Some(v6_sources), meter6));
            }
            f
        };
        // Meter sets first (dynset references them by name).
        if rate_per_minute > 0 {
            for (v6, _, meter) in &families {
                if *v6 {
                    add_meter_set(batch, next_set_id, meter, TYPE_IP6ADDR, 16)?;
                } else {
                    add_meter_set(batch, next_set_id, meter, TYPE_IPADDR, 4)?;
                }
            }
        }
        // Source lookup sets: an anonymous set binds to exactly one
        // rule, so the meter rule and the accept rule each get their
        // own copy (this is also what nft emits for the rendered
        // ruleset). Meter copies only exist when the meter does.
        let make_source_sets = |batch: &mut Batch,
                                next_set_id: &mut u32|
         -> Result<Vec<Option<(String, u32)>>, String> {
            families
                .iter()
                .map(|(v6, elements, _)| match elements {
                    Some(elements) => {
                        let (key_type, key_len) = if *v6 {
                            (TYPE_IP6ADDR, 16)
                        } else {
                            (TYPE_IPADDR, 4)
                        };
                        add_anon_set(batch, next_set_id, key_type, key_len, true, elements)
                            .map(Some)
                    }
                    None => Ok(None),
                })
                .collect()
        };
        let meter_source_sets = if rate_per_minute > 0 {
            make_source_sets(batch, next_set_id)?
        } else {
            families.iter().map(|_| None).collect()
        };
        // Rate-exempt automation/monitoring sources: one anonymous
        // set per family, accepted before the meter rules exactly
        // as render() prints them. Containment in ssh_sources is
        // validated in Config::validate, so this cannot widen who
        // reaches SSH.
        let mut exempt_sets: Vec<(bool, String, u32)> = Vec::new();
        if rate_per_minute > 0 {
            for v6 in [false, true] {
                let mut elements = Vec::new();
                for source in rate_exempt_sources {
                    let (source_v6, start, end) = cidr_element(source)?;
                    if source_v6 == v6 {
                        elements.push((start, Some(end)));
                    }
                }
                if !elements.is_empty() {
                    let (key_type, key_len) = if v6 {
                        (TYPE_IP6ADDR, 16)
                    } else {
                        (TYPE_IPADDR, 4)
                    };
                    let (set, id) =
                        add_anon_set(batch, next_set_id, key_type, key_len, true, &elements)?;
                    exempt_sets.push((v6, set, id));
                }
            }
        }
        let accept_source_sets = make_source_sets(batch, next_set_id)?;
        let port_match =
            |v6: bool, source_set: &Option<(String, u32)>| -> Result<Vec<Vec<u8>>, String> {
                let mut rule = Vec::new();
                if let Some((set, id)) = source_set {
                    rule.extend(match_saddr(v6)?);
                    rule.push(expr_lookup(set, *id)?);
                }
                rule.extend(match_tcp_dport(port)?);
                Ok(rule)
            };
        for (v6, set, id) in &exempt_sets {
            let mut rule = Vec::new();
            rule.extend(match_saddr(*v6)?);
            rule.push(expr_lookup(set, *id)?);
            rule.extend(match_tcp_dport(port)?);
            rule.push(expr_verdict(NF_ACCEPT)?);
            add_rule(batch, "input", &rule)?;
        }
        if rate_per_minute > 0 {
            for ((v6, _, meter), source_set) in families.iter().zip(&meter_source_sets) {
                let mut rule = port_match(*v6, source_set)?;
                rule.extend(expr_ct_state_bitwise_cmp(0x8)?); // ct state new
                rule.extend(match_saddr(*v6)?);
                rule.push(expr_dynset_meter(meter, rate_per_minute)?);
                rule.push(expr_verdict(NF_DROP)?);
                add_rule(batch, "input", &rule)?;
            }
        }
        for ((v6, _, _), source_set) in families.iter().zip(&accept_source_sets) {
            // Anywhere (no source restriction): one accept rule
            // covers both families, exactly as render() prints it.
            // The meter above stays per-family.
            if source_set.is_none() && *v6 {
                continue;
            }
            let mut rule = port_match(*v6, source_set)?;
            rule.push(expr_verdict(NF_ACCEPT)?);
            add_rule(batch, "input", &rule)?;
        }
    }

    Ok(())
}

pub fn encode_apply_batch(config: &Config) -> Result<Vec<u8>, String> {
    config.validate()?;
    let mut batch = Batch::new();
    let mut next_set_id = 0u32;

    // Atomic replace of our own table only: create-if-absent so the
    // delete cannot fail on first boot, delete, recreate. All inside
    // one batch, so no packet ever sees a half-applied policy and
    // other tables are never touched.
    batch.nft(NFT_MSG_NEWTABLE, 0, &table_attrs()?);
    batch.nft(NFT_MSG_DELTABLE, 0, &table_attrs()?);
    batch.nft(NFT_MSG_NEWTABLE, 0, &table_attrs()?);
    batch.nft(
        NFT_MSG_NEWCHAIN,
        NLM_F_CREATE,
        &chain_attrs("input", NF_INET_LOCAL_IN, NF_DROP)?,
    );
    let forward_policy = if config.forward_drop {
        NF_DROP
    } else {
        NF_ACCEPT
    };
    batch.nft(
        NFT_MSG_NEWCHAIN,
        NLM_F_CREATE,
        &chain_attrs("forward", NF_INET_FORWARD, forward_policy)?,
    );
    batch.nft(
        NFT_MSG_NEWCHAIN,
        NLM_F_CREATE,
        &chain_attrs("output", NF_INET_LOCAL_OUT, NF_ACCEPT)?,
    );

    // input: loopback
    let mut lo = [0u8; 16];
    lo[..3].copy_from_slice(b"lo\0");
    add_rule(
        &mut batch,
        "input",
        &[
            expr_meta(6)?, // IIFNAME
            expr_cmp(0, &lo)?,
            expr_verdict(NF_ACCEPT)?,
        ],
    )?;
    // input: established,related accept; invalid drop
    let mut rule = expr_ct_state_bitwise_cmp(0x6)?;
    rule.push(expr_verdict(NF_ACCEPT)?);
    add_rule(&mut batch, "input", &rule)?;
    let mut rule = expr_ct_state_bitwise_cmp(0x1)?;
    rule.push(expr_verdict(NF_DROP)?);
    add_rule(&mut batch, "input", &rule)?;

    if config.dhcp_client {
        // udp sport 67 dport 68: one 4-byte transport payload load.
        let mut rule = match_l4proto(17)?;
        rule.push(expr_payload(2, 0, 4)?);
        rule.push(expr_cmp(0, &[0, 67, 0, 68])?);
        rule.push(expr_verdict(NF_ACCEPT)?);
        add_rule(&mut batch, "input", &rule)?;
    }

    if config.icmp {
        // icmp type { destination-unreachable(3), time-exceeded(11),
        // parameter-problem(12) } accept
        let elements: Vec<(Vec<u8>, Option<Vec<u8>>)> =
            [3u8, 11, 12].iter().map(|t| (vec![*t], None)).collect();
        let (set, id) = add_anon_set(
            &mut batch,
            &mut next_set_id,
            TYPE_ICMP_TYPE,
            1,
            false,
            &elements,
        )?;
        let mut rule = match_nfproto(2)?;
        rule.extend(match_l4proto(1)?);
        rule.push(expr_payload(2, 0, 1)?);
        rule.push(expr_lookup(&set, id)?);
        rule.push(expr_verdict(NF_ACCEPT)?);
        add_rule(&mut batch, "input", &rule)?;
        // icmp echo-request, rate limited
        let mut rule = match_nfproto(2)?;
        rule.extend(match_l4proto(1)?);
        rule.push(expr_payload(2, 0, 1)?);
        rule.push(expr_cmp(0, &[8])?);
        rule.push(expr_limit(10, 1, 5)?);
        rule.push(expr_verdict(NF_ACCEPT)?);
        add_rule(&mut batch, "input", &rule)?;
        // icmpv6 type { dest-unreach(1), packet-too-big(2),
        // time-exceeded(3), parameter-problem(4), mld-query(130),
        // nd-router-advert(134), nd-neighbor-solicit(135),
        // nd-neighbor-advert(136) } accept
        let elements: Vec<(Vec<u8>, Option<Vec<u8>>)> = [1u8, 2, 3, 4, 130, 134, 135, 136]
            .iter()
            .map(|t| (vec![*t], None))
            .collect();
        let (set, id) = add_anon_set(
            &mut batch,
            &mut next_set_id,
            TYPE_ICMPV6_TYPE,
            1,
            false,
            &elements,
        )?;
        let mut rule = match_nfproto(10)?;
        rule.extend(match_l4proto(58)?);
        rule.push(expr_payload(2, 0, 1)?);
        rule.push(expr_lookup(&set, id)?);
        rule.push(expr_verdict(NF_ACCEPT)?);
        add_rule(&mut batch, "input", &rule)?;
        // icmpv6 echo-request (128), rate limited
        let mut rule = match_nfproto(10)?;
        rule.extend(match_l4proto(58)?);
        rule.push(expr_payload(2, 0, 1)?);
        rule.push(expr_cmp(0, &[128])?);
        rule.push(expr_limit(10, 1, 5)?);
        rule.push(expr_verdict(NF_ACCEPT)?);
        add_rule(&mut batch, "input", &rule)?;
    }

    // SSH: optional source restriction + per-source meter, then accept.
    if config.allow_tcp.contains(&22) {
        add_port_rules(
            &mut batch,
            &mut next_set_id,
            22,
            &config.ssh_sources,
            config.ssh_rate_per_minute,
            "ssh_rate4",
            "ssh_rate6",
            &config.ssh_rate_exempt_sources,
        )?;
    }
    // Web UI (alpha LAN opt-in): mandatory LAN source restriction
    // (validate) + meter, mirroring render(). Never world-open.
    if config.allow_tcp.contains(&crate::WEB_PORT) {
        add_port_rules(
            &mut batch,
            &mut next_set_id,
            crate::WEB_PORT,
            &config.web_sources,
            config.web_rate_per_minute,
            "web_rate4",
            "web_rate6",
            &[],
        )?;
    }

    // Other TCP / UDP ports.
    let other_tcp: Vec<u16> = config
        .allow_tcp
        .iter()
        .copied()
        .filter(|port| *port != 22 && *port != crate::WEB_PORT)
        .collect();
    for (ports, proto) in [
        (&other_tcp, 6u32),
        (&config.allow_udp.iter().copied().collect::<Vec<_>>(), 17),
    ] {
        if ports.is_empty() {
            continue;
        }
        if ports.len() == 1 {
            let mut rule = match_l4proto(proto)?;
            rule.push(expr_payload(2, 2, 2)?);
            rule.push(expr_cmp(0, &ports[0].to_be_bytes())?);
            rule.push(expr_verdict(NF_ACCEPT)?);
            add_rule(&mut batch, "input", &rule)?;
        } else {
            let elements: Vec<(Vec<u8>, Option<Vec<u8>>)> = ports
                .iter()
                .map(|port| (port.to_be_bytes().to_vec(), None))
                .collect();
            let (set, id) = add_anon_set(
                &mut batch,
                &mut next_set_id,
                TYPE_INET_SERVICE,
                2,
                false,
                &elements,
            )?;
            let mut rule = match_l4proto(proto)?;
            rule.push(expr_payload(2, 2, 2)?);
            rule.push(expr_lookup(&set, id)?);
            rule.push(expr_verdict(NF_ACCEPT)?);
            add_rule(&mut batch, "input", &rule)?;
        }
    }

    if config.log_drops {
        add_rule(
            &mut batch,
            "input",
            &[expr_limit(5, 60, 5)?, expr_log_drop()?],
        )?;
    }
    add_rule(&mut batch, "input", &[expr_reject_admin_prohibited()?])?;

    if config.forward_drop {
        let mut rule = expr_ct_state_bitwise_cmp(0x6)?;
        rule.push(expr_verdict(NF_ACCEPT)?);
        add_rule(&mut batch, "forward", &rule)?;
        add_rule(&mut batch, "forward", &[expr_reject_admin_prohibited()?])?;
    }

    let (bytes, _end_seq) = batch.finish();
    Ok(bytes)
}

pub fn encode_remove_batch() -> Result<Vec<u8>, String> {
    let mut batch = Batch::new();
    // Idempotent: create-if-absent, then delete.
    batch.nft(NFT_MSG_NEWTABLE, 0, &table_attrs()?);
    batch.nft(NFT_MSG_DELTABLE, 0, &table_attrs()?);
    Ok(batch.finish().0)
}

// --- socket transport --------------------------------------------------

fn open_socket() -> Result<std::os::fd::OwnedFd, String> {
    use nix::sys::socket::{socket, AddressFamily, SockFlag, SockProtocol, SockType};
    debug_assert_eq!(NETLINK_NETFILTER_PROTO, 12);
    socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        Some(SockProtocol::NetlinkNetFilter),
    )
    .map_err(|error| format!("nfnetlink socket: {error}"))
}

/// Cut a batch into sendmsg-sized chunks on nlmsg
/// boundaries. Returns byte ranges covering `bytes` exactly,
/// in order; a message larger than `max_chunk` forms a chunk
/// of its own rather than being cut. Malformed framing is an
/// error, never a guess -- the bytes come from `Batch`, so
/// this only fires on an encoder bug.
fn batch_send_chunks(
    bytes: &[u8],
    max_chunk: usize,
) -> Result<Vec<std::ops::Range<usize>>, String> {
    let mut chunks = Vec::new();
    let mut chunk_start = 0;
    let mut offset = 0;
    while offset < bytes.len() {
        if offset + 16 > bytes.len() {
            return Err("nfnetlink: truncated nlmsg header in batch".into());
        }
        let msg_len = u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        if msg_len < 16 || offset + msg_len > bytes.len() {
            return Err("nfnetlink: bad nlmsg length in batch".into());
        }
        if offset > chunk_start && offset - chunk_start + msg_len > max_chunk {
            chunks.push(chunk_start..offset);
            chunk_start = offset;
        }
        offset += (msg_len + 3) & !3;
        if offset > bytes.len() {
            return Err("nfnetlink: nlmsg padding overruns batch".into());
        }
    }
    if chunk_start < bytes.len() {
        chunks.push(chunk_start..bytes.len());
    }
    Ok(chunks)
}

/// How long a bounded nfnetlink wait sleeps between nonblocking
/// send/recv polls on attempt `attempt` (0-based): 100us doubling
/// to the previous flat 5ms cap, so a long wait wakes no more
/// often than before while a fast kernel ACK (the common case:
/// the batch commits and ACKs in well under a millisecond) is
/// seen promptly instead of a full poll later. Callers clamp the
/// result to the time remaining before their deadline, so
/// deadlines fire at (never before) the same instant as with the
/// flat poll -- previously the unclamped 5ms sleep could also
/// overshoot the deadline by up to one poll. Measured
/// 2026-12-27 on BITSoc with an interleaved loop-shape harness
/// (median of 201): an ACK visible at 300us was seen at 5.11ms
/// flat vs 0.42ms backing off; at 1ms, 5.12ms vs 1.83ms; a 50ms
/// timeout with no ACK fired at 51.18ms flat vs 50.12ms clamped
/// (never before the deadline). Same scheme as the init/agent/
/// update/web poll loops.
fn ack_poll_delay(attempt: u32) -> Duration {
    Duration::from_micros(100)
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(Duration::from_millis(5))
}

/// Send one batch and wait for the batch-end ACK. Any NLMSG_ERROR
/// with a nonzero errno fails the whole apply (the kernel has
/// already rolled the transaction back).
///
/// Partial-failure semantics: the batch is sent as one or
/// more datagrams cut on message boundaries (see
/// `MAX_BATCH_SEND_CHUNK`), BATCH_BEGIN first and BATCH_END
/// last, with the only ACK requested on BATCH_END. If a send
/// fails before BATCH_END is queued, the error returns and
/// the socket closes with the transaction uncommitted, so
/// nothing applies. If every send succeeds, the batch-end
/// ACK (errno 0) proves the whole batch committed; a
/// nonzero errno proves it rolled back. The one unknown is
/// an ACK timeout after BATCH_END was queued: the batch may
/// or may not have committed, and the caller must re-read
/// live status rather than assume either way.
fn send_batch(bytes: &[u8]) -> Result<(), String> {
    use nix::sys::socket::{recv, send, MsgFlags};
    use std::os::fd::AsRawFd;
    let fd = open_socket()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut poll_attempt = 0u32;
    for chunk in batch_send_chunks(bytes, MAX_BATCH_SEND_CHUNK)? {
        loop {
            match send(fd.as_raw_fd(), &bytes[chunk.clone()], MsgFlags::empty()) {
                Ok(_) => {
                    // Progress: the next chunk (and then the ACK)
                    // is likely immediate, so restart the backoff.
                    poll_attempt = 0;
                    break;
                }
                Err(nix::errno::Errno::EAGAIN) if Instant::now() < deadline => {
                    std::thread::sleep(
                        ack_poll_delay(poll_attempt)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                    poll_attempt = poll_attempt.saturating_add(1);
                }
                Err(error) => return Err(format!("nfnetlink send: {error}")),
            }
        }
    }
    let mut buffer = [0u8; 8192];
    loop {
        match recv(fd.as_raw_fd(), &mut buffer, MsgFlags::empty()) {
            Ok(len) => {
                // A datagram arrived; if it carries no ACK the
                // next one is likely right behind it.
                poll_attempt = 0;
                let mut offset = 0;
                while offset + 16 <= len {
                    let msg_len =
                        u32::from_ne_bytes(buffer[offset..offset + 4].try_into().unwrap()) as usize;
                    if msg_len < 16 || offset + msg_len > len {
                        break;
                    }
                    let kind = u16::from_ne_bytes([buffer[offset + 4], buffer[offset + 5]]);
                    if kind == NLMSG_ERROR && msg_len >= 20 {
                        let error = i32::from_ne_bytes(
                            buffer[offset + 16..offset + 20].try_into().unwrap(),
                        );
                        if error == 0 {
                            return Ok(()); // batch-end ACK
                        }
                        // The error carries the offending message
                        // header; name its seq/type so a rejection
                        // points at the exact table/chain/set/rule.
                        let (seq, msg_type) = if msg_len >= 36 {
                            (
                                u32::from_ne_bytes(
                                    buffer[offset + 28..offset + 32].try_into().unwrap(),
                                ),
                                u16::from_ne_bytes([buffer[offset + 24], buffer[offset + 25]]),
                            )
                        } else {
                            (0, 0)
                        };
                        return Err(format!(
                            "nfnetlink batch rejected by kernel: {} (errno {}, at batch seq {seq}, msg type {msg_type:#x})",
                            kernel_os_error(error),
                            kernel_errno(error)
                        ));
                    }
                    offset += (msg_len + 3) & !3;
                }
            }
            Err(nix::errno::Errno::EAGAIN) => {
                if Instant::now() >= deadline {
                    return Err("nfnetlink: timed out waiting for batch ACK".into());
                }
                std::thread::sleep(
                    ack_poll_delay(poll_attempt)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
                poll_attempt = poll_attempt.saturating_add(1);
            }
            Err(error) => return Err(format!("nfnetlink recv: {error}")),
        }
    }
}

/// NLMSG_ERROR carries `-errno` in an `i32`. Negating it
/// directly overflows for `i32::MIN` (panic in debug, a
/// negative "errno" in release), so report the magnitude as
/// `u32` and clamp only the `io::Error` rendering, which
/// cannot represent 2147483648.
fn kernel_errno(error: i32) -> u32 {
    error.unsigned_abs()
}

fn kernel_os_error(error: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(error.checked_neg().unwrap_or(i32::MAX))
}

/// One dump request (GETTABLE/GETCHAIN/GETRULE/GETSET for our table);
/// returns the raw reply messages. ENOENT means the table is absent.
fn dump(msg: u16) -> Result<Vec<Vec<u8>>, String> {
    use nix::sys::socket::{recv, send, MsgFlags};
    use std::os::fd::AsRawFd;
    let fd = open_socket()?;
    let mut request = Vec::new();
    // Dump filters by table name only; carrying NFTA_TABLE_FLAGS
    // here makes the kernel reject the dump with ERANGE.
    let mut attrs = Vec::new();
    attr_str(&mut attrs, 1, TABLE)?;
    let total = 16 + 4 + attrs.len();
    request.extend_from_slice(&(total as u32).to_ne_bytes());
    request.extend_from_slice(&((NFNL_SUBSYS_NFTABLES << 8) | msg).to_ne_bytes());
    request.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request.extend_from_slice(&1u32.to_ne_bytes()); // seq
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.push(NFPROTO_INET);
    request.push(0);
    request.extend_from_slice(&0u16.to_be_bytes());
    request.extend_from_slice(&attrs);
    send(fd.as_raw_fd(), &request, MsgFlags::empty())
        .map_err(|error| format!("nfnetlink send: {error}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut poll_attempt = 0u32;
    let mut messages = Vec::new();
    let mut buffer = [0u8; 65536];
    loop {
        match recv(fd.as_raw_fd(), &mut buffer, MsgFlags::empty()) {
            Ok(len) => {
                // Multipart dump is flowing; restart the backoff
                // so the tail is not held a full cap interval.
                poll_attempt = 0;
                let mut offset = 0;
                while offset + 16 <= len {
                    let msg_len =
                        u32::from_ne_bytes(buffer[offset..offset + 4].try_into().unwrap()) as usize;
                    if msg_len < 16 || offset + msg_len > len {
                        break;
                    }
                    let kind = u16::from_ne_bytes([buffer[offset + 4], buffer[offset + 5]]);
                    if kind == NLMSG_DONE {
                        return Ok(messages);
                    }
                    if kind == NLMSG_ERROR && msg_len >= 20 {
                        let error = i32::from_ne_bytes(
                            buffer[offset + 16..offset + 20].try_into().unwrap(),
                        );
                        if error == -2 {
                            return Err(format!(
                                "table inet {TABLE} is not loaded (apply it first)"
                            ));
                        }
                        return Err(format!(
                            "nfnetlink dump rejected: {} (errno {})",
                            kernel_os_error(error),
                            kernel_errno(error)
                        ));
                    }
                    messages.push(buffer[offset..offset + msg_len].to_vec());
                    offset += (msg_len + 3) & !3;
                }
            }
            Err(nix::errno::Errno::EAGAIN) => {
                if Instant::now() >= deadline {
                    return Err("nfnetlink: timed out waiting for dump".into());
                }
                std::thread::sleep(
                    ack_poll_delay(poll_attempt)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
                poll_attempt = poll_attempt.saturating_add(1);
            }
            Err(error) => return Err(format!("nfnetlink recv: {error}")),
        }
    }
}

/// Extract a string attribute (by type) from one reply message.
fn message_string_attr(message: &[u8], wanted: u16) -> Option<String> {
    // nlmsghdr (16) + nfgenmsg (4), then attrs.
    let mut offset = 20;
    while offset + 4 <= message.len() {
        let len = u16::from_ne_bytes([message[offset], message[offset + 1]]) as usize;
        let kind = u16::from_ne_bytes([message[offset + 2], message[offset + 3]]) & 0x3fff;
        if len < 4 || offset + len > message.len() {
            return None;
        }
        if kind == wanted {
            let raw = &message[offset + 4..offset + len];
            let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
            return String::from_utf8_lossy(&raw[..end]).into_owned().into();
        }
        offset += (len + 3) & !3;
    }
    None
}

pub fn apply(config: &Config) -> Result<(), String> {
    send_batch(&encode_apply_batch(config)?)
}

pub fn remove() -> Result<(), String> {
    send_batch(&encode_remove_batch()?)
}

/// Live status from the kernel, no `nft` binary: table presence plus
/// chain/set/rule counts read back over nfnetlink.
pub fn status() -> Result<String, String> {
    let tables = dump(NFT_MSG_GETTABLE)?;
    if tables.is_empty() {
        return Err(format!("table inet {TABLE} is not loaded (apply it first)"));
    }
    let chains = dump(NFT_MSG_GETCHAIN)?;
    let chain_names: Vec<String> = chains
        .iter()
        .filter_map(|m| message_string_attr(m, 3)) // NFTA_CHAIN_NAME
        .collect();
    let sets = dump(NFT_MSG_GETSET)?;
    let rules = dump(NFT_MSG_GETRULE)?;
    let mut per_chain: Vec<(String, usize)> = Vec::new();
    for rule in &rules {
        if let Some(chain) = message_string_attr(rule, 2) {
            // NFTA_RULE_CHAIN
            match per_chain.iter_mut().find(|(name, _)| *name == chain) {
                Some((_, count)) => *count += 1,
                None => per_chain.push((chain, 1)),
            }
        }
    }
    let mut out = format!(
        "table inet {TABLE} loaded (nfnetlink): chains [{}], {} sets, {} rules\n",
        chain_names.join(", "),
        sets.len(),
        rules.len()
    );
    for (chain, count) in per_chain {
        out.push_str(&format!("  chain {chain}: {count} rules\n"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_config;

    fn walk_messages(bytes: &[u8]) -> Vec<(u16, u16)> {
        let mut out = Vec::new();
        let mut offset = 0;
        while offset + 16 <= bytes.len() {
            let len = u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            assert!(len >= 20 && offset + len <= bytes.len(), "bad nlmsg len");
            assert_eq!(len % 4, 0, "nlmsg not 4-aligned");
            let kind = u16::from_ne_bytes([bytes[offset + 4], bytes[offset + 5]]);
            let flags = u16::from_ne_bytes([bytes[offset + 6], bytes[offset + 7]]);
            assert!(bytes[offset + 16] == NFPROTO_INET || bytes[offset + 16] == 0);
            out.push((kind, flags));
            offset += len;
        }
        assert_eq!(offset, bytes.len());
        out
    }

    #[test]
    fn ack_poll_delay_backs_off_to_the_old_flat_poll() {
        assert_eq!(ack_poll_delay(0), Duration::from_micros(100));
        assert!(ack_poll_delay(3) < Duration::from_millis(1));
        for attempt in 0..32 {
            assert!(ack_poll_delay(attempt) <= ack_poll_delay(attempt + 1));
            assert!(ack_poll_delay(attempt) <= Duration::from_millis(5));
        }
        assert_eq!(ack_poll_delay(6), Duration::from_millis(5));
        assert_eq!(ack_poll_delay(u32::MAX), Duration::from_millis(5));
    }

    #[test]
    fn batch_framing_and_message_order() {
        let bytes = encode_apply_batch(&Config::default()).unwrap();
        let messages = walk_messages(&bytes);
        let kinds: Vec<u16> = messages.iter().map(|(k, _)| *k).collect();
        assert_eq!(kinds.first(), Some(&NFNL_MSG_BATCH_BEGIN));
        assert_eq!(kinds.last(), Some(&NFNL_MSG_BATCH_END));
        // create-if-absent, delete, recreate, then 3 chains.
        let nft = |msg: u16| (NFNL_SUBSYS_NFTABLES << 8) | msg;
        assert_eq!(
            &kinds[1..7],
            &[
                nft(NFT_MSG_NEWTABLE),
                nft(NFT_MSG_DELTABLE),
                nft(NFT_MSG_NEWTABLE),
                nft(NFT_MSG_NEWCHAIN),
                nft(NFT_MSG_NEWCHAIN),
                nft(NFT_MSG_NEWCHAIN),
            ]
        );
        // Batch end asks for the ACK that proves commit.
        assert!(messages.last().unwrap().1 & NLM_F_ACK != 0);
    }

    #[test]
    fn default_policy_encodes_meters_and_no_nft_binary() {
        let bytes = encode_apply_batch(&Config::default()).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        for needle in [
            "oxidation_guard",
            "ssh_rate4",
            "ssh_rate6",
            "dynset",
            "limit",
            "reject",
            "oxidation-guard drop: ",
        ] {
            assert!(text.contains(needle), "missing {needle}");
        }
    }

    #[test]
    fn meter_burst_encodes_as_rate_not_five() {
        // NFTA_LIMIT_BURST (kind 3) must carry meter_burst(rate):
        // the old hardcoded burst 5 SYN-dropped rapid sequential
        // SSH (2026-12-25 churn). limit_data is the exact bytes
        // the dynset meter embeds.
        let data = limit_data(60, 60, crate::meter_burst(60), true).unwrap();
        let burst_attr: Vec<u8> = {
            let mut v = Vec::new();
            attr_u32(&mut v, 3, 60).unwrap();
            v
        };
        assert!(
            data.windows(burst_attr.len()).any(|w| w == burst_attr),
            "burst 60 attr missing from limit_data"
        );
        let bytes = encode_apply_batch(&Config::default()).unwrap();
        assert!(
            bytes.windows(burst_attr.len()).any(|w| w == burst_attr),
            "burst 60 attr missing from default batch"
        );
    }

    #[test]
    fn meter_sets_encode_element_timeout() {
        // Every meter element must expire (see
        // METER_ELEMENT_TIMEOUT_SECS): the batch carries the
        // NFTA_DYNSET_TIMEOUT value 120_000 ms
        // and the NFT_SET_TIMEOUT flag bit alongside NFT_SET_EVAL,
        // so no source is remembered -- or locked out -- forever.
        let bytes = encode_apply_batch(&Config::default()).unwrap();
        let dynset_timeout_attr: Vec<u8> = {
            let mut v = Vec::new();
            attr_u64(&mut v, 6, 120_000).unwrap();
            v
        };
        assert!(
            bytes
                .windows(dynset_timeout_attr.len())
                .any(|w| w == dynset_timeout_attr),
            "NFTA_DYNSET_TIMEOUT 120000 missing from default batch"
        );
        let flags_attr: Vec<u8> = {
            let mut v = Vec::new();
            attr_u32(&mut v, 3, NFT_SET_EVAL | NFT_SET_TIMEOUT).unwrap();
            v
        };
        assert!(
            bytes.windows(flags_attr.len()).any(|w| w == flags_attr),
            "meter set flags missing NFT_SET_TIMEOUT"
        );
    }

    #[test]
    fn sources_and_ports_encode_as_sets() {
        let config = parse_config(
            "allow_tcp=22,9091,9092\nallow_udp=53,123\nssh_sources=192.0.2.0/24,2001:db8::/32\nweb_sources=192.168.1.0/24\n",
        )
        .unwrap();
        let bytes = encode_apply_batch(&config).unwrap();
        let messages = walk_messages(&bytes);
        let sets = messages
            .iter()
            .filter(|(k, _)| *k == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET)
            .count();
        // 2 icmp + 2 ssh meter + 4 ssh source (one anonymous set
        // per rule: meter and accept, v4 and v6) + 1 web meter +
        // 2 web source + 1 udp ports. 9092 alone needs no port set,
        // and 9091 must not ride a generic port set.
        assert_eq!(sets, 12);
        assert!(String::from_utf8_lossy(&bytes).contains("web_rate4"));
    }

    #[test]
    fn cidr_intervals_are_inclusive_and_masked() {
        let (v6, start, end) = cidr_element("192.0.2.77/24").unwrap();
        assert!(!v6);
        assert_eq!(start, vec![192, 0, 2, 0]);
        assert_eq!(end, vec![192, 0, 2, 255]);
        let (v6, start, end) = cidr_element("2001:db8::1/32").unwrap();
        assert!(v6);
        assert_eq!(&start[..4], &[0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(&end[..4], &[0x20, 0x01, 0x0d, 0xb8]);
        assert!(end[4..].iter().all(|b| *b == 0xff));
        let (_, start, end) = cidr_element("203.0.113.9").unwrap();
        assert_eq!(start, end);
        assert!(cidr_element("999.0.0.0/24").is_err());
        // /0 is a valid ssh_sources value (validate allows it;
        // only rate-exempt and web sources refuse it): the
        // interval must be the whole space, with the address
        // masked away, not a width-shift panic/wrap.
        let (v6, start, end) = cidr_element("192.0.2.77/0").unwrap();
        assert!(!v6);
        assert_eq!(start, vec![0, 0, 0, 0]);
        assert_eq!(end, vec![255, 255, 255, 255]);
        let (v6, start, end) = cidr_element("2001:db8::1/0").unwrap();
        assert!(v6);
        assert!(start.iter().all(|b| *b == 0));
        assert!(end.iter().all(|b| *b == 0xff));
        let config = parse_config("allow_tcp=22\nssh_sources=0.0.0.0/0,::/0\n").unwrap();
        config.validate().unwrap();
        walk_messages(&encode_apply_batch(&config).unwrap());
    }

    #[test]
    fn quiet_config_encodes_without_icmp_meter_log() {
        let config =
            parse_config("icmp=off\ndhcp_client=off\nlog_drops=off\nssh_rate=0\n").unwrap();
        let bytes = encode_apply_batch(&config).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("ssh_rate4"));
        assert!(!text.contains("oxidation-guard drop: "));
        walk_messages(&bytes);
    }

    #[test]
    fn remove_batch_is_idempotent_shape() {
        let messages = walk_messages(&encode_remove_batch().unwrap());
        assert_eq!(messages.len(), 4); // begin, newtable, deltable, end
    }

    #[test]
    fn kernel_errno_min_does_not_overflow() {
        assert_eq!(kernel_errno(-95), 95);
        assert_eq!(kernel_errno(i32::MIN), 2147483648);
        // Rendering must not panic/wrap either.
        let _ = kernel_os_error(i32::MIN);
        assert_eq!(kernel_os_error(-95).raw_os_error(), Some(95));
    }
    fn fnv1a(bytes: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
        hash
    }

    fn newsetelem_count(bytes: &[u8]) -> usize {
        walk_messages(bytes)
            .iter()
            .filter(|(k, _)| *k == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM)
            .count()
    }

    /// Every NEWSETELEM message's ELEMENTS payload, in order,
    /// asserting each attribute length fits its u16 field and
    /// seqs are consecutive from 1 across the whole batch.
    fn set_elem_payloads(bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut payloads = Vec::new();
        let mut offset = 0;
        let mut expected_seq = 1;
        while offset < bytes.len() {
            let len = u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes([bytes[offset + 4], bytes[offset + 5]]);
            let seq = u32::from_ne_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
            assert_eq!(seq, expected_seq, "seqs must be consecutive");
            expected_seq += 1;
            if kind == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM {
                let mut attr_offset = offset + 20;
                let mut found = None;
                while attr_offset + 4 <= offset + len {
                    let attr_len =
                        u16::from_ne_bytes([bytes[attr_offset], bytes[attr_offset + 1]]) as usize;
                    let attr_kind =
                        u16::from_ne_bytes([bytes[attr_offset + 2], bytes[attr_offset + 3]])
                            & 0x3fff;
                    assert!(attr_len >= 4 && attr_offset + attr_len <= offset + len);
                    if attr_kind == 3 {
                        // NFTA_SET_ELEM_LIST_ELEMENTS
                        assert!(attr_len - 4 <= MAX_SET_ELEM_LIST_PAYLOAD);
                        found = Some(bytes[attr_offset + 4..attr_offset + attr_len].to_vec());
                    }
                    attr_offset += (attr_len + 3) & !3;
                }
                payloads.push(found.expect("NEWSETELEM without ELEMENTS"));
            }
            offset += len;
        }
        payloads
    }

    #[test]
    fn split_set_elem_lists_packs_in_order() {
        let entry = |byte: u8, len: usize| vec![byte; len];
        // Empty: one empty payload, as the encoder always emitted.
        assert_eq!(
            split_set_elem_lists(vec![], 16).unwrap(),
            vec![Vec::<u8>::new()]
        );
        // Single, and exactly at the boundary: one payload.
        assert_eq!(
            split_set_elem_lists(vec![entry(1, 16)], 16).unwrap(),
            vec![entry(1, 16)]
        );
        assert_eq!(
            split_set_elem_lists(vec![entry(1, 8), entry(2, 8)], 16).unwrap(),
            vec![[entry(1, 8), entry(2, 8)].concat()]
        );
        // One over: the last entry moves whole to a second
        // payload; order and bytes are preserved exactly.
        assert_eq!(
            split_set_elem_lists(vec![entry(1, 8), entry(2, 8), entry(3, 1)], 16).unwrap(),
            vec![[entry(1, 8), entry(2, 8)].concat(), entry(3, 1)]
        );
        // Many: concatenation of the payloads is the entries
        // concatenated, each payload within the cap.
        let entries: Vec<Vec<u8>> = (0..10_000u32).map(|i| entry((i % 251) as u8, 16)).collect();
        let lists = split_set_elem_lists(entries.clone(), MAX_SET_ELEM_LIST_PAYLOAD).unwrap();
        assert!(lists.iter().all(|l| l.len() <= MAX_SET_ELEM_LIST_PAYLOAD));
        assert_eq!(lists.concat(), entries.concat());
        // A single entry over the cap still refuses.
        let error = split_set_elem_lists(vec![entry(1, 17)], 16).unwrap_err();
        assert!(error.contains("single set element"), "{error}");
    }

    #[test]
    fn huge_set_lists_split_across_messages() {
        // The reachable overflow is not a name: an anonymous
        // set's element list is one nested attribute, so an
        // unbounded port/source count in Config overflows its
        // u16 length. Each port element encodes to 16 bytes
        // in the list, so 4095 other-ports is the exact
        // one-message boundary (4 + 16*4095 = 65524) and 4096
        // other-ports now splits into two NEWSETELEM messages
        // in the same batch instead of refusing.
        let mut config = Config {
            allow_tcp: (0..4096u16).collect(),
            ..Config::default()
        };
        let boundary = encode_apply_batch(&config).unwrap();
        set_elem_payloads(&boundary);
        config.allow_tcp = (0..4097u16).collect();
        let split = encode_apply_batch(&config).unwrap();
        set_elem_payloads(&split);
        assert_eq!(newsetelem_count(&split), newsetelem_count(&boundary) + 1);
        // Same shape via SSH source intervals: a v4 source is
        // a 16-byte start element plus a 24-byte interval-end
        // element (it carries the flags attribute), so 1638
        // sources is the exact boundary (40*1638 = 65520) and
        // 1639 splits. The source set exists twice (meter and
        // accept rules), so the split adds two messages.
        let mut config = Config {
            ssh_sources: vec!["192.168.1.0/24".to_string(); 1638],
            ..Config::default()
        };
        let boundary = encode_apply_batch(&config).unwrap();
        set_elem_payloads(&boundary);
        config.ssh_sources = vec!["192.168.1.0/24".to_string(); 1639];
        let split = encode_apply_batch(&config).unwrap();
        let payloads = set_elem_payloads(&split);
        assert_eq!(newsetelem_count(&split), newsetelem_count(&boundary) + 2);
        // Interval pairs are never split: every payload is a
        // whole number of 40-byte source entries or belongs
        // to another (icmp) set, and no payload ends with a
        // lone 16-byte start element.
        for payload in &payloads {
            assert_ne!(payload.len() % 40, 16, "interval pair split");
        }
        // Many: 10k ports encode, split, and stay framed.
        let config = Config {
            allow_tcp: (0..10_002u16)
                .filter(|port| *port != crate::WEB_PORT)
                .collect(),
            ..Config::default()
        };
        let bytes = encode_apply_batch(&config).unwrap();
        walk_messages(&bytes);
        let payloads = set_elem_payloads(&bytes);
        // 9999 other-ports at 4095 per message = 3 messages
        // for the port set alone.
        assert!(payloads.iter().filter(|p| p.len() > 60_000).count() >= 2);
        // The whole batch cuts into send chunks on message
        // boundaries, covering every byte exactly once.
        let chunks = batch_send_chunks(&bytes, MAX_BATCH_SEND_CHUNK).unwrap();
        assert!(chunks.len() > 1);
        assert_eq!(chunks.first().unwrap().start, 0);
        assert_eq!(chunks.last().unwrap().end, bytes.len());
        for pair in chunks.windows(2) {
            assert_eq!(pair[0].end, pair[1].start);
        }
        for chunk in &chunks {
            assert!(chunk.len() <= MAX_BATCH_SEND_CHUNK);
            walk_messages(&bytes[chunk.clone()]);
        }
    }

    #[test]
    fn empty_and_oversized_single_sets() {
        // Empty set: still exactly one NEWSETELEM, empty list.
        let mut batch = Batch::new();
        let mut next_id = 0;
        add_anon_set(&mut batch, &mut next_id, TYPE_IPADDR, 4, false, &[]).unwrap();
        let (bytes, _) = batch.finish();
        assert_eq!(set_elem_payloads(&bytes), vec![Vec::<u8>::new()]);
        // Single element: one message carrying it.
        let mut batch = Batch::new();
        let mut next_id = 0;
        add_anon_set(
            &mut batch,
            &mut next_id,
            TYPE_IPADDR,
            4,
            false,
            &[(vec![192, 0, 2, 1], None)],
        )
        .unwrap();
        let (bytes, _) = batch.finish();
        assert_eq!(set_elem_payloads(&bytes).len(), 1);
        // A single element too large for one message still
        // refuses instead of truncating: one huge key, and an
        // interval pair whose halves fit alone but not together.
        let mut batch = Batch::new();
        let mut next_id = 0;
        assert!(add_anon_set(
            &mut batch,
            &mut next_id,
            TYPE_IPADDR,
            4,
            false,
            &[(vec![0u8; 70_000], None)],
        )
        .is_err());
        let mut batch = Batch::new();
        let mut next_id = 0;
        let error = add_anon_set(
            &mut batch,
            &mut next_id,
            TYPE_IPADDR,
            4,
            true,
            &[(vec![0u8; 40_000], Some(vec![1u8; 40_000]))],
        )
        .unwrap_err();
        assert!(error.contains("single set element"), "{error}");
    }

    #[test]
    fn batch_send_chunks_cut_on_message_boundaries() {
        let bytes = encode_apply_batch(&Config::default()).unwrap();
        // Small batch: one chunk, byte-identical send.
        assert_eq!(
            batch_send_chunks(&bytes, MAX_BATCH_SEND_CHUNK).unwrap(),
            vec![0..bytes.len()]
        );
        // Tiny cap: every message alone, still exact cover.
        let chunks = batch_send_chunks(&bytes, 1).unwrap();
        assert_eq!(chunks.len(), walk_messages(&bytes).len());
        assert_eq!(chunks.iter().map(|c| c.len()).sum::<usize>(), bytes.len());
        // Malformed framing refuses.
        assert!(batch_send_chunks(&bytes[..10], 128).is_err());
        let mut bad = bytes.clone();
        bad[0..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(batch_send_chunks(&bad, 128).is_err());
        assert_eq!(batch_send_chunks(&[], 128).unwrap().len(), 0);
    }

    #[test]
    fn valid_encodings_are_byte_identical() {
        // Golden FNV-1a hashes captured from the pre-fallible
        // encoders at the base commit; recaptured 2026-12-27 when
        // meter sets gained their element timeout (+24 bytes on
        // both configs: two NFTA_DYNSET_TIMEOUT attributes,
        // 12 bytes each).
        let default = encode_apply_batch(&Config::default()).unwrap();
        assert_eq!(
            (default.len(), fnv1a(&default)),
            (5928, 0x4f79_2746_39cb_064f)
        );
        let config = Config {
            allow_tcp: [22, 80, 443, 8080].into_iter().collect(),
            ssh_sources: vec!["192.168.1.0/24".into(), "fd00::/64".into()],
            ..Config::default()
        };
        let sources = encode_apply_batch(&config).unwrap();
        assert_eq!(
            (sources.len(), fnv1a(&sources)),
            (8268, 0x1413_a4d1_9ce3_cdda)
        );
        let remove = encode_remove_batch().unwrap();
        assert_eq!((remove.len(), fnv1a(&remove)), (136, 0xa71c_b206_0caa_1d96));
    }
}
