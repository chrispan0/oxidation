//! Resource caps for the russh beta.
//!
//! Production runs one process per connection under systemd
//! (`Accept=yes`, `MaxConnections`, `MaxConnectionsPerSource`,
//! `MemoryMax`, `TasksMax` in the units), so the socket layer is the
//! primary per-IP/global limiter. These in-process caps cover the
//! `--listen` mode (testing/benchmarks). Buffered client input is
//! bounded in every mode by the channel receive window plus the
//! bounded stdin handoff queue below, so a flooding client is
//! throttled by the window and cannot grow memory past a fixed
//! ceiling before authentication or after it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

pub const MAX_CONNECTIONS: usize = 32;
pub const MAX_CONNECTIONS_PER_IP: usize = 4;
pub const MAX_CHANNELS_PER_CONNECTION: usize = 1;
pub const MAX_PROCESSES_PER_CONNECTION: usize = 1;
/// Bytes of client input buffered in the stdin handoff queue
/// toward a child process or session helper. The queue holds at
/// most this much; beyond it the channel reader stops reading
/// and the SSH receive window throttles the client, so a slow
/// consumer backpressures instead of disconnecting.
pub const MAX_BUFFERED_INPUT_BYTES: usize = 256 * 1024;
pub const MAX_PACKET_BYTES: u32 = 32 * 1024;
pub const CHANNEL_WINDOW_BYTES: u32 = 256 * 1024;
/// Handoff queue capacity in chunks. Each chunk is one channel
/// data packet of at most `MAX_PACKET_BYTES`, so the queue holds
/// at most `MAX_BUFFERED_INPUT_BYTES`.
pub const INPUT_QUEUE_CHUNKS: usize = MAX_BUFFERED_INPUT_BYTES / MAX_PACKET_BYTES as usize;

#[derive(Debug, Default)]
struct ConnectionCounts {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

#[derive(Debug, Clone)]
pub struct ConnectionCaps {
    counts: Arc<Mutex<ConnectionCounts>>,
    max_total: usize,
    max_per_ip: usize,
}

impl Default for ConnectionCaps {
    fn default() -> Self {
        Self::new(MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP)
    }
}

impl ConnectionCaps {
    pub fn new(max_total: usize, max_per_ip: usize) -> Self {
        Self {
            counts: Arc::new(Mutex::new(ConnectionCounts::default())),
            max_total,
            max_per_ip,
        }
    }

    /// `None` means refuse the connection immediately (before any SSH
    /// banner or key exchange work is spent on it).
    pub fn try_acquire(&self, peer: IpAddr) -> Option<ConnectionGuard> {
        let mut counts = self.counts.lock().ok()?;
        if counts.total >= self.max_total {
            return None;
        }
        let per_ip = counts.per_ip.entry(peer).or_insert(0);
        if *per_ip >= self.max_per_ip {
            return None;
        }
        *per_ip += 1;
        counts.total += 1;
        Some(ConnectionGuard {
            counts: Arc::clone(&self.counts),
            peer,
        })
    }

    pub fn total(&self) -> usize {
        self.counts.lock().map(|counts| counts.total).unwrap_or(0)
    }
}

#[derive(Debug)]
pub struct ConnectionGuard {
    counts: Arc<Mutex<ConnectionCounts>>,
    peer: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.counts.lock() {
            counts.total = counts.total.saturating_sub(1);
            if let Some(per_ip) = counts.per_ip.get_mut(&self.peer) {
                *per_ip = per_ip.saturating_sub(1);
                if *per_ip == 0 {
                    counts.per_ip.remove(&self.peer);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn per_ip_cap_refuses_flood_and_recovers() {
        let caps = ConnectionCaps::new(32, 4);
        let mut guards = Vec::new();
        for _ in 0..4 {
            guards.push(caps.try_acquire(ip("10.0.0.1")).unwrap());
        }
        assert!(
            caps.try_acquire(ip("10.0.0.1")).is_none(),
            "5th from one IP refused"
        );
        assert!(
            caps.try_acquire(ip("10.0.0.2")).is_some(),
            "other IPs unaffected"
        );
        guards.pop();
        assert!(
            caps.try_acquire(ip("10.0.0.1")).is_some(),
            "slot frees on drop"
        );
    }

    #[test]
    fn global_cap_refuses_beyond_ceiling() {
        let caps = ConnectionCaps::new(3, 100);
        let _guards: Vec<_> = (0..3)
            .map(|n| caps.try_acquire(ip(&format!("10.0.0.{n}"))).unwrap())
            .collect();
        assert!(caps.try_acquire(ip("10.0.0.99")).is_none());
        assert_eq!(caps.total(), 3);
    }

    #[test]
    fn input_queue_holds_at_most_buffered_ceiling() {
        // Every queued chunk is at most one maximum-size packet,
        // so a full handoff queue is exactly the buffered-input
        // ceiling; the receive window bounds the rest.
        assert_eq!(
            INPUT_QUEUE_CHUNKS * MAX_PACKET_BYTES as usize,
            MAX_BUFFERED_INPUT_BYTES
        );
        assert_eq!(CHANNEL_WINDOW_BYTES as usize, MAX_BUFFERED_INPUT_BYTES);
    }
}
