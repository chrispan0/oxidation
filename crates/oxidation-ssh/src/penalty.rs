//! Per-source auth penalties: the Oxidation Pure equivalent of
//! OpenSSH `PerSourcePenalties` (authfail / crash / max / overflow).
//!
//! Model, deliberately simpler and stricter than OpenSSH's accumulating
//! penalty-seconds so it can be reasoned about and unit-tested with an
//! injected clock:
//!
//! * Signed auth failures (and pre-auth drops, counted double, the
//!   `crash` analogue) accumulate per source IP inside a sliding
//!   window. Reaching `threshold` bans the source for `base_ban_secs`,
//!   doubling on every repeat ban up to `max_ban_secs`.
//! * Failures also aggregate per subnet (/24 IPv4, /64 IPv6, the
//!   OpenSSH `PerSourceNetBlockSize` defaults). A subnet reaching
//!   `subnet_threshold` is banned the same way, so rotating addresses
//!   inside one block does not reset the budget. A single address
//!   cannot ban its whole subnet on its own unless it also crosses the
//!   subnet threshold, which is set well above the per-IP threshold.
//! * A successful auth clears the source IP's failure count (not its
//!   ban history, which decays after `history_decay_secs` without a
//!   ban). Subnet counts are *not* cleared by one success: a botnet
//!   member logging in must not launder the block.
//! * Memory is bounded (`max_entries` per table). Overflow evicts the
//!   oldest non-banned entry; if every entry is banned, new sources
//!   are admitted untracked (OpenSSH `overflow:permissive`) rather
//!   than letting an attacker lock out the admin by filling the table.
//!   Connection caps in `caps.rs` still bound concurrency.
//!
//! The table is in-process. In the Pure privsep design the monitor
//! process owns it and workers query it over the monitor socket, so
//! bans survive worker churn; until then `--listen` mode shares one
//! table across connections, which is the mode Pure ships first.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PenaltyConfig {
    /// Signed failures inside the window that trigger a ban.
    pub threshold: u32,
    /// Aggregated subnet failures inside the window that trigger a
    /// subnet ban.
    pub subnet_threshold: u32,
    pub window_secs: u64,
    pub base_ban_secs: u64,
    pub max_ban_secs: u64,
    /// Ban history (escalation level) resets after this long with no
    /// new ban.
    pub history_decay_secs: u64,
    pub max_entries: usize,
}

impl Default for PenaltyConfig {
    fn default() -> Self {
        Self {
            threshold: 5,
            subnet_threshold: 25,
            window_secs: 600,
            base_ban_secs: 60,
            max_ban_secs: 3600,
            history_decay_secs: 86_400,
            max_entries: 8192,
        }
    }
}

impl PenaltyConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.threshold == 0 || self.threshold > 100 {
            return Err("penalty threshold must be in 1..=100".into());
        }
        if self.subnet_threshold < self.threshold || self.subnet_threshold > 10_000 {
            return Err("penalty subnet_threshold must be >= threshold and <= 10000".into());
        }
        if !(60..=86_400).contains(&self.window_secs) {
            return Err("penalty window_secs must be in 60..=86400".into());
        }
        if self.base_ban_secs == 0 || self.base_ban_secs > self.max_ban_secs {
            return Err("penalty base_ban_secs must be in 1..=max_ban_secs".into());
        }
        if self.max_ban_secs > 7 * 86_400 {
            return Err("penalty max_ban_secs must be <= 7 days".into());
        }
        if self.max_entries < 16 {
            return Err("penalty max_entries must be >= 16".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    failures: u32,
    window_start: u64,
    ban_until: u64,
    ban_level: u32,
    last_ban: u64,
    last_seen: u64,
}

impl Entry {
    fn banned(&self, now: u64) -> bool {
        self.ban_until > now
    }

    /// Record `weight` failures; returns the ban duration if this
    /// record triggered (or extended) a ban.
    fn record(
        &mut self,
        weight: u32,
        now: u64,
        threshold: u32,
        cfg: &PenaltyConfig,
    ) -> Option<u64> {
        if self.banned(now) {
            // Failures during a ban neither extend it (an attacker must
            // not be able to keep a shared NAT address banned forever
            // by hammering) nor count toward the next one.
            self.last_seen = now;
            return None;
        }
        if now.saturating_sub(self.window_start) >= cfg.window_secs || self.failures == 0 {
            self.window_start = now;
            self.failures = 0;
        }
        if now.saturating_sub(self.last_ban) >= cfg.history_decay_secs {
            self.ban_level = 0;
        }
        self.failures = self.failures.saturating_add(weight);
        self.last_seen = now;
        if self.failures >= threshold {
            let shift = self.ban_level.min(20);
            let duration = cfg
                .base_ban_secs
                .saturating_mul(1u64 << shift)
                .min(cfg.max_ban_secs);
            self.ban_until = now.saturating_add(duration);
            self.ban_level = self.ban_level.saturating_add(1);
            self.last_ban = now;
            self.failures = 0;
            self.window_start = now;
            return Some(duration);
        }
        None
    }
}

/// Subnet aggregation key: /24 for IPv4, /64 for IPv6. IPv4-mapped
/// IPv6 addresses aggregate with their IPv4 form so a dual-stack
/// listener cannot be used to dodge the subnet budget.
pub fn subnet_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::from([a, b, c, 0])
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return subnet_key(IpAddr::V4(v4));
            }
            let s = v6.segments();
            IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
        }
    }
}

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

#[derive(Debug, Default)]
struct Tables {
    per_ip: HashMap<IpAddr, Entry>,
    per_subnet: HashMap<IpAddr, Entry>,
}

#[derive(Debug)]
pub struct Penalties {
    config: PenaltyConfig,
    tables: Mutex<Tables>,
}

/// What a failure record did, for audit logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PenaltyOutcome {
    Counted,
    IpBanned { secs: u64 },
    SubnetBanned { secs: u64 },
    AlreadyBanned,
}

impl Penalties {
    pub fn new(config: PenaltyConfig) -> Self {
        Self {
            config,
            tables: Mutex::new(Tables::default()),
        }
    }

    pub fn config(&self) -> PenaltyConfig {
        self.config
    }

    /// `Err(retry_after_secs)` if the source (or its subnet) is banned.
    /// Checked before the SSH banner is sent: a banned source costs one
    /// hash lookup, no key exchange.
    pub fn check(&self, ip: IpAddr, now: u64) -> Result<(), u64> {
        let ip = normalize(ip);
        let tables = self.tables.lock().map_err(|_| 0u64)?;
        let mut retry = 0u64;
        if let Some(entry) = tables.per_ip.get(&ip) {
            retry = retry.max(entry.ban_until.saturating_sub(now));
        }
        if let Some(entry) = tables.per_subnet.get(&subnet_key(ip)) {
            retry = retry.max(entry.ban_until.saturating_sub(now));
        }
        if retry > 0 {
            Err(retry)
        } else {
            Ok(())
        }
    }

    fn entry(
        table: &mut HashMap<IpAddr, Entry>,
        key: IpAddr,
        now: u64,
        max_entries: usize,
    ) -> Option<&mut Entry> {
        if !table.contains_key(&key) && table.len() >= max_entries {
            // Evict the oldest non-banned entry; if all are banned,
            // overflow permissively (admit untracked).
            let victim = table
                .iter()
                .filter(|(_, entry)| !entry.banned(now))
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(key, _)| *key);
            {
                let victim = victim?;
                table.remove(&victim);
            }
        }
        Some(table.entry(key).or_default())
    }

    /// One signed auth failure (OpenSSH `authfail`).
    pub fn record_failure(&self, ip: IpAddr, now: u64) -> PenaltyOutcome {
        self.record_weighted(ip, now, 1)
    }

    /// Pre-auth drop / protocol garbage before any auth attempt
    /// (OpenSSH `crash` analogue): counts double.
    pub fn record_pre_auth_drop(&self, ip: IpAddr, now: u64) -> PenaltyOutcome {
        self.record_weighted(ip, now, 2)
    }

    fn record_weighted(&self, ip: IpAddr, now: u64, weight: u32) -> PenaltyOutcome {
        let ip = normalize(ip);
        let Ok(mut tables) = self.tables.lock() else {
            return PenaltyOutcome::Counted;
        };
        if tables
            .per_ip
            .get(&ip)
            .is_some_and(|entry| entry.banned(now))
        {
            return PenaltyOutcome::AlreadyBanned;
        }
        let cfg = self.config;
        let mut outcome = PenaltyOutcome::Counted;
        if let Some(entry) = Self::entry(&mut tables.per_ip, ip, now, cfg.max_entries) {
            if let Some(secs) = entry.record(weight, now, cfg.threshold, &cfg) {
                outcome = PenaltyOutcome::IpBanned { secs };
            }
        }
        if let Some(entry) =
            Self::entry(&mut tables.per_subnet, subnet_key(ip), now, cfg.max_entries)
        {
            if let Some(secs) = entry.record(weight, now, cfg.subnet_threshold, &cfg) {
                // Subnet ban is the more significant audit event.
                outcome = PenaltyOutcome::SubnetBanned { secs };
            }
        }
        outcome
    }

    /// Successful auth: clear this IP's failure count. Ban history and
    /// the subnet count stay (see module docs).
    pub fn record_success(&self, ip: IpAddr, now: u64) {
        let ip = normalize(ip);
        if let Ok(mut tables) = self.tables.lock() {
            if let Some(entry) = tables.per_ip.get_mut(&ip) {
                entry.failures = 0;
                entry.window_start = now;
                entry.last_seen = now;
            }
        }
    }

    pub fn tracked(&self) -> (usize, usize) {
        self.tables
            .lock()
            .map(|tables| (tables.per_ip.len(), tables.per_subnet.len()))
            .unwrap_or((0, 0))
    }
}

impl Default for Penalties {
    fn default() -> Self {
        Self::new(PenaltyConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn cfg() -> PenaltyConfig {
        PenaltyConfig {
            threshold: 5,
            subnet_threshold: 10,
            window_secs: 600,
            base_ban_secs: 60,
            max_ban_secs: 240,
            history_decay_secs: 3600,
            max_entries: 64,
        }
    }

    #[test]
    fn ban_after_threshold_and_escalates() {
        let penalties = Penalties::new(cfg());
        let source = ip("203.0.113.7");
        for n in 0..4 {
            assert_eq!(
                penalties.record_failure(source, 1000 + n),
                PenaltyOutcome::Counted
            );
            assert!(penalties.check(source, 1000 + n).is_ok());
        }
        assert_eq!(
            penalties.record_failure(source, 1005),
            PenaltyOutcome::IpBanned { secs: 60 }
        );
        assert_eq!(penalties.check(source, 1030), Err(35));
        // Hammering during the ban does not extend it.
        assert_eq!(
            penalties.record_failure(source, 1040),
            PenaltyOutcome::AlreadyBanned
        );
        assert_eq!(penalties.check(source, 1040), Err(25));
        // Second offence doubles, third caps at max.
        for round in 0..5 {
            penalties.record_failure(source, 1100 + round);
        }
        assert_eq!(penalties.check(source, 1105), Err(119));
        for round in 0..5 {
            penalties.record_failure(source, 1400 + round);
        }
        assert_eq!(penalties.check(source, 1405), Err(239));
    }

    #[test]
    fn window_and_history_decay() {
        let penalties = Penalties::new(cfg());
        let source = ip("203.0.113.8");
        for n in 0..4 {
            penalties.record_failure(source, 1000 + n);
        }
        // Failures older than the window no longer count.
        assert_eq!(
            penalties.record_failure(source, 2000),
            PenaltyOutcome::Counted
        );
        assert!(penalties.check(source, 2000).is_ok());
        // Success clears the count.
        for n in 0..3 {
            penalties.record_failure(source, 2010 + n);
        }
        penalties.record_success(source, 2020);
        for n in 0..4 {
            assert_eq!(
                penalties.record_failure(source, 2030 + n),
                PenaltyOutcome::Counted
            );
        }
    }

    #[test]
    fn subnet_aggregation_catches_rotation() {
        let penalties = Penalties::new(cfg());
        // 10 failures spread over the /24, none reaching 5 alone.
        let mut outcome = PenaltyOutcome::Counted;
        for n in 0..10u8 {
            outcome = penalties.record_failure(ip(&format!("198.51.100.{}", 10 + n)), 5000);
        }
        assert_eq!(outcome, PenaltyOutcome::SubnetBanned { secs: 60 });
        // A fresh address in the block is banned too; outside is fine.
        assert!(penalties.check(ip("198.51.100.200"), 5001).is_err());
        assert!(penalties.check(ip("198.51.101.200"), 5001).is_ok());
        // One success inside the block does not launder the subnet.
        penalties.record_success(ip("198.51.100.10"), 5002);
        assert!(penalties.check(ip("198.51.100.201"), 5002).is_err());
    }

    #[test]
    fn pre_auth_drops_count_double_and_v6_mapped_normalizes() {
        let penalties = Penalties::new(cfg());
        let source = ip("::ffff:203.0.113.9");
        assert_eq!(
            penalties.record_pre_auth_drop(source, 100),
            PenaltyOutcome::Counted
        );
        assert_eq!(
            penalties.record_pre_auth_drop(source, 101),
            PenaltyOutcome::Counted
        );
        // 2+2+1 = threshold, and the v4 form sees the ban.
        assert_eq!(
            penalties.record_failure(ip("203.0.113.9"), 102),
            PenaltyOutcome::IpBanned { secs: 60 }
        );
        assert!(penalties.check(source, 103).is_err());
        assert_eq!(subnet_key(ip("2001:db8:1:2:3:4:5:6")), ip("2001:db8:1:2::"));
    }

    #[test]
    fn table_is_bounded_and_overflow_is_permissive() {
        let mut config = cfg();
        config.max_entries = 16;
        let penalties = Penalties::new(config);
        for n in 0..200u32 {
            penalties.record_failure(
                IpAddr::from([10, (n >> 8) as u8, n as u8, 1]),
                1000 + u64::from(n),
            );
        }
        let (ips, subnets) = penalties.tracked();
        assert!(ips <= 16 && subnets <= 16, "tracked {ips}/{subnets}");
    }

    #[test]
    fn config_validation() {
        assert!(PenaltyConfig::default().validate().is_ok());
        let mut bad = cfg();
        bad.threshold = 0;
        assert!(bad.validate().is_err());
        bad = cfg();
        bad.subnet_threshold = 1;
        assert!(bad.validate().is_err());
        bad = cfg();
        bad.base_ban_secs = 999;
        assert!(bad.validate().is_err());
    }
}
