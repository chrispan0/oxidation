//! Brute-force lockout for bearer-token guessing.
//!
//! Failed bearer credentials are counted per peer address. After
//! `MAX_FAILURES` within `WINDOW_SECS` the peer is locked out for
//! `LOCKOUT_SECS`, and while locked even a correct token is refused
//! (otherwise the lockout would still be a guessing oracle). Only
//! bearer failures count: a session cookie is an HMAC and cannot be
//! guessed, and a stale cookie must never lock a legitimate browser
//! out. Time is passed in so behaviour is deterministic in tests.
//!
//! The key is the TCP peer, never `X-Forwarded-For` (client-controlled
//! unless a trusted proxy is configured, which this crate has no way
//! to know). Behind a reverse proxy every client shares the proxy's
//! address, so the lockout is then effectively global; that is the
//! safe failure mode for a single-operator dashboard.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

pub const MAX_FAILURES: u32 = 5;
pub const WINDOW_SECS: u64 = 60;
pub const LOCKOUT_SECS: u64 = 300;
/// Bound on tracked peers. When full, expired entries are purged and
/// then the oldest is evicted. shortcut: eviction lets an attacker
/// with >MAX_PEERS source addresses reset one peer's count; upgrade
/// to a global failure budget if that matters.
const MAX_PEERS: usize = 1024;

#[derive(Clone, Copy, Debug)]
struct Entry {
    window_start: u64,
    failures: u32,
    locked_until: u64,
}

#[derive(Debug, Default)]
pub struct AuthThrottle {
    peers: Mutex<HashMap<IpAddr, Entry>>,
}

/// Outcome of recording a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Counted; the peer may still try again.
    Counted,
    /// This failure tripped the lockout (log it once).
    LockedNow,
}

impl AuthThrottle {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Entry>> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Seconds until the peer may authenticate again, if locked.
    pub fn locked_for(&self, peer: IpAddr, now: u64) -> Option<u64> {
        let peers = self.lock();
        let entry = peers.get(&peer)?;
        (entry.locked_until > now).then(|| entry.locked_until - now)
    }

    pub fn record_failure(&self, peer: IpAddr, now: u64) -> Failure {
        let mut peers = self.lock();
        if !peers.contains_key(&peer) && peers.len() >= MAX_PEERS {
            peers.retain(|_, e| e.locked_until > now || now < e.window_start + WINDOW_SECS);
            if peers.len() >= MAX_PEERS {
                let oldest = peers
                    .iter()
                    .min_by_key(|(_, e)| e.window_start)
                    .map(|(ip, _)| *ip);
                if let Some(oldest) = oldest {
                    peers.remove(&oldest);
                }
            }
        }
        let entry = peers.entry(peer).or_insert(Entry {
            window_start: now,
            failures: 0,
            locked_until: 0,
        });
        if entry.locked_until > now {
            return Failure::Counted;
        }
        if now >= entry.window_start + WINDOW_SECS {
            entry.window_start = now;
            entry.failures = 0;
        }
        entry.failures += 1;
        if entry.failures >= MAX_FAILURES {
            entry.locked_until = now + LOCKOUT_SECS;
            entry.failures = 0;
            return Failure::LockedNow;
        }
        Failure::Counted
    }

    /// A successful authentication clears the peer's failure count.
    pub fn record_success(&self, peer: IpAddr) {
        self.lock().remove(&peer);
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    const T: u64 = 1_000;

    #[test]
    fn locks_after_max_failures_and_expires() {
        let t = AuthThrottle::default();
        for _ in 0..MAX_FAILURES - 1 {
            assert_eq!(t.record_failure(A, T), Failure::Counted);
            assert_eq!(t.locked_for(A, T), None);
        }
        assert_eq!(t.record_failure(A, T), Failure::LockedNow);
        assert_eq!(t.locked_for(A, T), Some(LOCKOUT_SECS));
        assert_eq!(t.locked_for(A, T + 10), Some(LOCKOUT_SECS - 10));
        // Other peers are unaffected.
        assert_eq!(t.locked_for(B, T), None);
        // Failures while locked do not extend or re-trigger it.
        assert_eq!(t.record_failure(A, T + 1), Failure::Counted);
        assert_eq!(t.locked_for(A, T + 10), Some(LOCKOUT_SECS - 10));
        assert_eq!(t.locked_for(A, T + LOCKOUT_SECS), None);
        // After expiry the peer gets a fresh budget.
        for _ in 0..MAX_FAILURES - 1 {
            t.record_failure(A, T + LOCKOUT_SECS);
        }
        assert_eq!(t.locked_for(A, T + LOCKOUT_SECS), None);
    }

    #[test]
    fn window_resets_and_success_clears() {
        let t = AuthThrottle::default();
        for _ in 0..MAX_FAILURES - 1 {
            t.record_failure(A, T);
        }
        // Slow guessing outside the window never locks.
        assert_eq!(t.record_failure(A, T + WINDOW_SECS), Failure::Counted);
        assert_eq!(t.locked_for(A, T + WINDOW_SECS), None);
        for _ in 0..MAX_FAILURES - 2 {
            t.record_failure(A, T + WINDOW_SECS);
        }
        t.record_success(A);
        assert_eq!(t.tracked(), 0);
        assert_eq!(t.record_failure(A, T + WINDOW_SECS), Failure::Counted);
    }

    #[test]
    fn table_is_bounded() {
        let t = AuthThrottle::default();
        for n in 0..(MAX_PEERS as u32 + 50) {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n));
            t.record_failure(ip, T + u64::from(n % 3));
        }
        assert!(t.tracked() <= MAX_PEERS);
    }
}
