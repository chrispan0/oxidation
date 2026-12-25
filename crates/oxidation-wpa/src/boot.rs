//! Boot-time Wi-Fi policy: config gating and bounded reconnect.
//!
//! Pure logic only (no sockets, no filesystem): PID 1 and the
//! `oxidation-wpa boot` daemon supply the observations (config
//! present? mode bits? wireless interface present? attempt
//! outcome?) and this module decides. The posture is fail-closed
//! wired-only: an absent, malformed, or group/world-readable
//! `wifi.conf`, or no wireless interface, means no supplicant is
//! started and there is no retry storm -- the decision is logged
//! once, loudly, by the caller. Credentials are never logged:
//! [`WifiConfig`]'s `Debug` is redacted and parse errors never
//! echo values.
//!
//! Reconnect is bounded: consecutive connect failures (including
//! drops after a short-lived association) back off 1s, 2s, 5s,
//! 10s, 20s, 40s, then 60s capped, and after
//! [`MAX_CONSECUTIVE_FAILURES`] the daemon gives up loudly
//! instead of hammering the AP forever. An association that held
//! at least [`STABLE_ASSOCIATION_SECS`] resets the failure count,
//! so a link that drops once a day reconnects promptly forever,
//! while a wrong-PSK / dead-AP loop terminates.

use std::time::Duration;

/// Consecutive failures after which the boot daemon exits
/// nonzero and PID 1's own bounded restart budget takes over.
pub const MAX_CONSECUTIVE_FAILURES: u32 = 8;

/// Association lifetime that counts as stable and resets the
/// consecutive-failure count on drop.
pub const STABLE_ASSOCIATION_SECS: u64 = 120;

/// The seed-written Wi-Fi config (`lib/oxidation/wifi.conf`,
/// 0600): `ssid=` + `pmk_hex=` lines. The PMK is the WPA2
/// passphrase hash, never the passphrase.
#[derive(Clone, PartialEq, Eq)]
pub struct WifiConfig {
    pub ssid: String,
    pub pmk: [u8; 32],
}

impl std::fmt::Debug for WifiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WifiConfig {{ ssid: {:?}, pmk: <redacted> }}", self.ssid)
    }
}

/// Parse a 64-hex WPA PMK. Errors never echo the value.
pub fn parse_pmk_hex(text: &str) -> Result<[u8; 32], String> {
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("PMK must be exactly 64 hex characters".into());
    }
    let mut pmk = [0u8; 32];
    for (i, byte) in pmk.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| "PMK must be exactly 64 hex characters".to_string())?;
    }
    Ok(pmk)
}

/// Parse `wifi.conf` text. Unknown keys and duplicates are
/// refused; values are never echoed in errors.
pub fn parse_wifi_config(text: &str) -> Result<WifiConfig, String> {
    let mut ssid: Option<String> = None;
    let mut pmk: Option<[u8; 32]> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| "wifi config: expected key=value".to_string())?;
        match key.trim() {
            "ssid" => {
                if ssid.is_some() {
                    return Err("wifi config: duplicate ssid".into());
                }
                ssid = Some(value.to_string());
            }
            "pmk_hex" => {
                if pmk.is_some() {
                    return Err("wifi config: duplicate pmk_hex".into());
                }
                pmk = Some(parse_pmk_hex(value)?);
            }
            other => return Err(format!("wifi config: unknown key {other:?}")),
        }
    }
    match (ssid, pmk) {
        (Some(ssid), Some(pmk)) if !ssid.is_empty() && ssid.len() <= 32 => {
            Ok(WifiConfig { ssid, pmk })
        }
        (Some(_), Some(_)) => Err("wifi config: ssid must be 1-32 bytes".into()),
        _ => Err("wifi config: needs both ssid= and pmk_hex=".into()),
    }
}

/// The boot gate decision. `WiredOnly` carries the loud-log
/// reason; it is a decision, not an error, and must not be
/// retried in a loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    WiredOnly(String),
    Start(WifiConfig),
}

/// Decide whether the boot supplicant may start.
///
/// - `config`: `None` when `wifi.conf` is absent, else the parse
///   result of its contents.
/// - `mode`: permission bits of `wifi.conf` when present. Any
///   group/world bit refuses the config (0600 enforced): a
///   credential file other users can read is treated as
///   compromised provisioning, not used quietly.
/// - `wireless_present`: a wireless interface exists.
pub fn gate(
    config: Option<Result<WifiConfig, String>>,
    mode: Option<u32>,
    wireless_present: bool,
) -> Gate {
    let config = match config {
        None => return Gate::WiredOnly("no wifi.conf (not provisioned)".into()),
        Some(config) => config,
    };
    // Permissions before contents: a group/world-readable
    // credential file is refused unread, whatever it contains.
    match mode {
        Some(mode) if mode & 0o077 == 0 => {}
        Some(mode) => {
            return Gate::WiredOnly(format!(
                "wifi.conf mode {mode:04o} is group/world accessible; refusing (chmod 600)"
            ));
        }
        None => return Gate::WiredOnly("wifi.conf mode unreadable; refusing".into()),
    }
    let config = match config {
        Ok(config) => config,
        Err(error) => {
            return Gate::WiredOnly(format!("wifi.conf malformed: {error}"));
        }
    };
    if !wireless_present {
        return Gate::WiredOnly("wifi.conf provisioned but no wireless interface present".into());
    }
    Gate::Start(config)
}

/// Delay before retry number `consecutive_failures` (1-based:
/// the delay after the first failure is 1s). Capped at 60s.
pub fn backoff_delay(consecutive_failures: u32) -> Duration {
    let secs = match consecutive_failures {
        0 | 1 => 1,
        2 => 2,
        3 => 5,
        4 => 10,
        5 => 20,
        6 => 40,
        _ => 60,
    };
    Duration::from_secs(secs)
}

/// What the daemon should do after an attempt outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Association is up; hold and monitor for a drop.
    Hold,
    /// Wait this long, then try to (re)connect.
    RetryAfter(Duration),
    /// Bounded budget exhausted; exit loudly, wired-only.
    GiveUp,
}

/// Bounded reconnect state machine. Feed it outcomes; it owns
/// the consecutive-failure count and the backoff schedule.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reconnect {
    consecutive_failures: u32,
}

impl Reconnect {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// A connect attempt failed (scan/auth/assoc/handshake).
    pub fn on_connect_failed(&mut self) -> Next {
        self.count_failure()
    }

    /// Association succeeded; hold and monitor.
    pub fn on_connected(&mut self) -> Next {
        Next::Hold
    }

    /// An established association dropped after `held_secs`.
    /// A stable association resets the failure count first, so
    /// its drop is failure #1 (prompt 1s retry); a flapping
    /// association keeps counting toward the bound.
    pub fn on_dropped(&mut self, held_secs: u64) -> Next {
        if held_secs >= STABLE_ASSOCIATION_SECS {
            self.consecutive_failures = 0;
        }
        self.count_failure()
    }

    fn count_failure(&mut self) -> Next {
        self.consecutive_failures += 1;
        if self.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
            Next::GiveUp
        } else {
            Next::RetryAfter(backoff_delay(self.consecutive_failures))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PMK_HEX: &str = "f42c6fc52df07077236e953a385ed75e2e83fe1b135a70e23aed762e9710a12e";

    fn good() -> WifiConfig {
        parse_wifi_config(&format!("ssid=IEEE\npmk_hex={PMK_HEX}\n")).expect("parse")
    }

    #[test]
    fn parses_seed_wifi_conf_and_redacts_debug() {
        let config = good();
        assert_eq!(config.ssid, "IEEE");
        assert_eq!(&config.pmk[..4], &[0xf4, 0x2c, 0x6f, 0xc5]);
        let debug = format!("{config:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("f42c"), "PMK must never log: {debug}");
    }

    #[test]
    fn parse_refuses_malformed_without_echoing_values() {
        for text in [
            "ssid=IEEE\n".to_string(),
            format!("pmk_hex={PMK_HEX}\n"),
            format!("ssid=IEEE\nssid=Other\npmk_hex={PMK_HEX}\n"),
            format!("ssid=IEEE\npmk_hex={PMK_HEX}\npmk_hex={PMK_HEX}\n"),
            format!("ssid=IEEE\npassphrase=hunter2hunter2\npmk_hex={PMK_HEX}\n"),
            "ssid=IEEE\npmk_hex=zz\n".to_string(),
            format!("ssid={}\npmk_hex={PMK_HEX}\n", "x".repeat(33)),
            format!("ssid=\npmk_hex={PMK_HEX}\n"),
            "not-a-key-value\n".to_string(),
        ] {
            let error = parse_wifi_config(&text).expect_err("must refuse");
            assert!(!error.contains("hunter2"), "echoed secret: {error}");
            assert!(!error.contains(PMK_HEX), "echoed PMK: {error}");
        }
    }

    #[test]
    fn gate_absent_malformed_perms_and_no_wireless_are_wired_only() {
        assert!(matches!(gate(None, None, true), Gate::WiredOnly(_)));
        assert!(matches!(gate(None, None, false), Gate::WiredOnly(_)));
        assert!(matches!(
            gate(Some(Err("bad".into())), Some(0o600), true),
            Gate::WiredOnly(_)
        ));
        // 0600 enforced: any group/world bit refuses, even with
        // a valid config and a wireless interface present.
        for mode in [0o640, 0o604, 0o644, 0o777, 0o620] {
            match gate(Some(Ok(good())), Some(mode), true) {
                Gate::WiredOnly(reason) => assert!(reason.contains("chmod 600"), "{reason}"),
                other => panic!("mode {mode:04o} must refuse, got {other:?}"),
            }
        }
        assert!(matches!(
            gate(Some(Ok(good())), None, true),
            Gate::WiredOnly(_)
        ));
        assert!(matches!(
            gate(Some(Ok(good())), Some(0o600), false),
            Gate::WiredOnly(_)
        ));
        assert_eq!(
            gate(Some(Ok(good())), Some(0o600), true),
            Gate::Start(good())
        );
        assert_eq!(
            gate(Some(Ok(good())), Some(0o400), true),
            Gate::Start(good())
        );
    }

    #[test]
    fn backoff_schedule_is_bounded_and_capped() {
        let delays: Vec<u64> = (1..=10).map(|n| backoff_delay(n).as_secs()).collect();
        assert_eq!(delays, vec![1, 2, 5, 10, 20, 40, 60, 60, 60, 60]);
    }

    #[test]
    fn reconnect_gives_up_after_bounded_consecutive_failures() {
        let mut reconnect = Reconnect::new();
        for attempt in 1..MAX_CONSECUTIVE_FAILURES {
            assert_eq!(
                reconnect.on_connect_failed(),
                Next::RetryAfter(backoff_delay(attempt)),
                "failure {attempt}"
            );
        }
        assert_eq!(reconnect.on_connect_failed(), Next::GiveUp);
        assert_eq!(reconnect.consecutive_failures(), MAX_CONSECUTIVE_FAILURES);
    }

    #[test]
    fn stable_association_resets_but_flapping_counts() {
        let mut reconnect = Reconnect::new();
        // Two failures, then a stable association that drops:
        // prompt retry, count restarted.
        assert!(matches!(reconnect.on_connect_failed(), Next::RetryAfter(_)));
        assert!(matches!(reconnect.on_connect_failed(), Next::RetryAfter(_)));
        assert_eq!(reconnect.on_connected(), Next::Hold);
        assert_eq!(
            reconnect.on_dropped(STABLE_ASSOCIATION_SECS),
            Next::RetryAfter(Duration::from_secs(1))
        );
        assert_eq!(reconnect.consecutive_failures(), 1);
        // Flapping: short associations keep counting to give-up.
        let mut flapping = Reconnect::new();
        let mut next = Next::Hold;
        for _ in 0..MAX_CONSECUTIVE_FAILURES {
            assert_eq!(flapping.on_connected(), Next::Hold);
            next = flapping.on_dropped(3);
        }
        assert_eq!(next, Next::GiveUp);
    }
}
