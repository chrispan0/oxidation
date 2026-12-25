//! oxidation-wpa alpha binary.
//!
//! `probe` (sysfs wireless inventory, plus nl80211 family resolve
//! when built with `--features transport`) and `selftest` need no
//! hardware. `scan` and `connect` drive the real AF_NETLINK
//! socket through `oxidation_wpa::transport::Session` and require
//! the `transport` feature; without it they fail loud with the
//! build instruction instead of pretending. EAPOL rides nl80211
//! control-port frames, falling back to AF_PACKET for drivers
//! without control-port-over-nl80211 (`--eapol auto|control-port|
//! af-packet`, default auto; see `oxidation_wpa::packet`).
//! Credentials come from 0600 files only, never argv:
//! `--passphrase-file`, `--pmk-file` (64-hex PMK), or
//! `--wifi-config` (the seed-written `wifi.conf`). `pmk <ssid>
//! --passphrase-file PATH` prints the PMK hex for seed
//! provisioning. No Wi-Fi support claim until the hwsim +
//! real-AP gates in docs/pure-wifi-wpa2.md pass.
#![forbid(unsafe_code)]

use std::process::ExitCode;

fn probe() -> ExitCode {
    let mut found = false;
    if let Ok(entries) = std::fs::read_dir("/sys/class/ieee80211") {
        for entry in entries.flatten() {
            println!("phy: {}", entry.file_name().to_string_lossy());
            found = true;
        }
    }
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let wireless =
                entry.path().join("wireless").exists() || entry.path().join("phy80211").exists();
            if wireless {
                let mac = std::fs::read_to_string(entry.path().join("address")).unwrap_or_default();
                println!("wireless interface: {name} mac={}", mac.trim());
                found = true;
            }
        }
    }
    if !found {
        println!("no wireless device present (expected in a wired VM)");
    }
    #[cfg(feature = "transport")]
    {
        // Read-only proof the real socket path works on this
        // kernel: resolve the nl80211 family and join its
        // scan/mlme multicast groups. Touches no interface.
        match socket::NetlinkSocket::open().and_then(|sock| {
            oxidation_wpa::transport::Session::open(sock, 0).map(|s| s.family_id())
        }) {
            Ok(id) => println!("nl80211 family id: {id} (socket + multicast join ok)"),
            Err(e) => println!("nl80211 family resolve failed: {e}"),
        }
    }
    #[cfg(not(feature = "transport"))]
    println!("built without --features transport: scan/connect unavailable in this binary");
    ExitCode::SUCCESS
}

fn selftest() -> ExitCode {
    let pmk = oxidation_wpa::Supplicant::derive_pmk(b"password", b"IEEE");
    let ok = pmk[..4] == [0xf4, 0x2c, 0x6f, 0xc5];
    let msg = oxidation_wpa::nl80211::build_get_family(1, "nl80211");
    let parsed = oxidation_wpa::nl80211::parse_message(&msg);
    if ok && parsed.is_some() {
        println!("selftest ok: PMK vector + nl80211 codec");
        ExitCode::SUCCESS
    } else {
        eprintln!("selftest FAILED");
        ExitCode::FAILURE
    }
}

/// Read a credential file that must not be group/world
/// accessible. The value is never logged and never travels via
/// argv (visible in `ps`).
fn read_secret_file(path: &str, what: &str) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("{what} file: {e}"))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{what} file {path} is group/world accessible; chmod 600 it first"
        ));
    }
    let mut bytes = std::fs::read(path).map_err(|e| format!("{what} file: {e}"))?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    Ok(bytes)
}

/// Parse a 64-hex WPA PMK (the PBKDF2 passphrase hash). Errors
/// never echo the value.
#[cfg(feature = "transport")]
fn parse_pmk_hex(text: &str) -> Result<[u8; 32], String> {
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

fn pmk_hex(pmk: &[u8; 32]) -> String {
    pmk.iter().map(|b| format!("{b:02x}")).collect()
}

/// The seed-written Wi-Fi config (`lib/oxidation/wifi.conf`,
/// 0600): `ssid=` + `pmk_hex=` lines. Unknown keys are refused;
/// values are never echoed in errors.
#[cfg(feature = "transport")]
fn parse_wifi_config(text: &str) -> Result<(String, [u8; 32]), String> {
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
        (Some(ssid), Some(pmk)) if !ssid.is_empty() && ssid.len() <= 32 => Ok((ssid, pmk)),
        (Some(_), Some(_)) => Err("wifi config: ssid must be 1-32 bytes".into()),
        _ => Err("wifi config: needs both ssid= and pmk_hex=".into()),
    }
}

/// `oxidation-wpa pmk <ssid> --passphrase-file PATH`: print the
/// 64-hex PMK for an `oxidation-seed.toml` `[wifi]` table, so
/// the seed carries the passphrase hash, never the passphrase.
fn pmk_command(args: &[String]) -> ExitCode {
    let (Some(ssid), Some(flag), Some(path)) = (args.first(), args.get(1), args.get(2)) else {
        eprintln!("usage: oxidation-wpa pmk <ssid> --passphrase-file PATH");
        return ExitCode::FAILURE;
    };
    if flag != "--passphrase-file" || args.len() != 3 {
        eprintln!("usage: oxidation-wpa pmk <ssid> --passphrase-file PATH");
        return ExitCode::FAILURE;
    }
    if ssid.is_empty() || ssid.len() > 32 {
        eprintln!("pmk: ssid must be 1-32 bytes");
        return ExitCode::FAILURE;
    }
    match read_secret_file(path, "passphrase") {
        Ok(passphrase) if (8..=63).contains(&passphrase.len()) => {
            println!(
                "{}",
                pmk_hex(&oxidation_wpa::Supplicant::derive_pmk(
                    &passphrase,
                    ssid.as_bytes()
                ))
            );
            ExitCode::SUCCESS
        }
        Ok(_) => {
            eprintln!("pmk: passphrase must be 8-63 bytes");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("pmk: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "transport")]
mod socket {
    //! The one place this crate touches a syscall layer: an
    //! AF_NETLINK / NETLINK_GENERIC socket via the workspace
    //! `nix` pin (safe wrappers; Oxidation code stays
    //! zero-unsafe). Nonblocking + deadline loop, same pattern as
    //! oxidation-guard's nfnetlink transport.
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    use oxidation_wpa::transport::Transport;

    pub struct NetlinkSocket {
        fd: OwnedFd,
    }

    fn open_fd(groups_mask: u32) -> Result<OwnedFd, String> {
        use nix::sys::socket::{
            bind, socket, AddressFamily, NetlinkAddr, SockFlag, SockProtocol, SockType,
        };
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            Some(SockProtocol::NetlinkGeneric),
        )
        .map_err(|e| format!("netlink socket: {e}"))?;
        if groups_mask != 0 {
            // Bind before first send: a socket auto-bound by send
            // cannot be re-bound, and nix wraps no
            // NETLINK_ADD_MEMBERSHIP setsockopt.
            bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups_mask))
                .map_err(|e| format!("netlink bind groups {groups_mask:#x}: {e}"))?;
        }
        Ok(fd)
    }

    impl NetlinkSocket {
        pub fn open() -> Result<Self, String> {
            Ok(Self { fd: open_fd(0)? })
        }
    }

    impl Transport for NetlinkSocket {
        fn send(&mut self, datagram: &[u8]) -> Result<(), String> {
            use nix::sys::socket::{send, MsgFlags};
            let sent = send(self.fd.as_raw_fd(), datagram, MsgFlags::empty())
                .map_err(|e| format!("netlink send: {e}"))?;
            if sent != datagram.len() {
                return Err(format!(
                    "netlink send: short write {sent}/{}",
                    datagram.len()
                ));
            }
            Ok(())
        }

        fn recv(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
            use nix::sys::socket::{recv, MsgFlags};
            let deadline = Instant::now() + timeout;
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                match recv(self.fd.as_raw_fd(), &mut buffer, MsgFlags::empty()) {
                    Ok(len) => {
                        buffer.truncate(len);
                        return Ok(Some(buffer));
                    }
                    Err(nix::errno::Errno::EAGAIN) => {
                        if Instant::now() >= deadline {
                            return Ok(None);
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => return Err(format!("netlink recv: {e}")),
                }
            }
        }

        fn join_multicast(&mut self, mask: u32) -> Result<(), String> {
            if mask == 0 {
                return Ok(());
            }
            self.fd = open_fd(mask)?;
            Ok(())
        }
    }

    /// AF_PACKET frame socket via smoltcp's `RawSocket` -- the
    /// maintained 0BSD safe API for AF_PACKET (nix/rustix/socket2
    /// cannot construct a sockaddr_ll from safe Rust; see
    /// `oxidation_wpa::packet`). Binds ETH_P_ALL on the
    /// interface, nonblocking; the packet channel filters to
    /// EAPOL for us. smoltcp panics on socket errors other than
    /// WouldBlock: that kills the supplicant, SOCKET_OWNER drops
    /// the association, and the failure is loud -- fail-closed,
    /// if inelegant. Needs CAP_NET_RAW.
    pub struct SmoltcpFrameSocket {
        sock: smoltcp::phy::RawSocket,
    }

    impl oxidation_wpa::packet::FrameSocket for SmoltcpFrameSocket {
        fn send_frame(&mut self, frame: &[u8]) -> Result<(), String> {
            use smoltcp::phy::{Device, TxToken};
            let token = self
                .sock
                .transmit(smoltcp::time::Instant::now())
                .ok_or("af_packet: no transmit token")?;
            token.consume(frame.len(), |buf| buf.copy_from_slice(frame));
            Ok(())
        }

        fn recv_frame(&mut self, timeout: std::time::Duration) -> Result<Option<Vec<u8>>, String> {
            use smoltcp::phy::{Device, RxToken};
            let deadline = std::time::Instant::now() + timeout;
            loop {
                if let Some((rx, _tx)) = self.sock.receive(smoltcp::time::Instant::now()) {
                    return Ok(Some(rx.consume(|frame| frame.to_vec())));
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }

    /// Open the AF_PACKET EAPOL channel for `iface`. Callers open
    /// it before association so message 1 cannot race past.
    pub fn packet_channel(
        iface: &str,
        spa: [u8; 6],
    ) -> Result<oxidation_wpa::packet::PacketEapolChannel<SmoltcpFrameSocket>, String> {
        let sock = smoltcp::phy::RawSocket::new(iface, smoltcp::phy::Medium::Ethernet)
            .map_err(|e| format!("af_packet socket on {iface}: {e} (needs CAP_NET_RAW)"))?;
        Ok(oxidation_wpa::packet::PacketEapolChannel::new(
            SmoltcpFrameSocket { sock },
            spa,
        ))
    }
}

#[cfg(feature = "transport")]
mod cli {
    use std::process::ExitCode;
    use std::time::Duration;

    use oxidation_wpa::transport::Session;
    use oxidation_wpa::Supplicant;

    use super::socket::NetlinkSocket;

    fn ifindex(iface: &str) -> Result<u32, String> {
        // Refuse non-wireless interfaces: scan/connect against a
        // wired NIC is always an operator error, and on a laptop
        // it must never disturb the interface in use by accident.
        let base = format!("/sys/class/net/{iface}");
        if !std::path::Path::new(&format!("{base}/phy80211")).exists() {
            return Err(format!("{iface}: not a wireless interface (no phy80211)"));
        }
        std::fs::read_to_string(format!("{base}/ifindex"))
            .map_err(|e| format!("{iface}: read ifindex: {e}"))?
            .trim()
            .parse()
            .map_err(|_| format!("{iface}: bad ifindex"))
    }

    fn mac(iface: &str) -> Result<[u8; 6], String> {
        let text = std::fs::read_to_string(format!("/sys/class/net/{iface}/address"))
            .map_err(|e| format!("{iface}: read address: {e}"))?;
        parse_mac(text.trim()).ok_or_else(|| format!("{iface}: bad MAC {text:?}"))
    }

    pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
        let mut out = [0u8; 6];
        let mut parts = text.split(':');
        for byte in &mut out {
            *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
        }
        if parts.next().is_some() {
            return None;
        }
        Some(out)
    }

    fn fmt_mac(mac: [u8; 6]) -> String {
        mac.iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn scan(args: &[String]) -> ExitCode {
        let Some(iface) = args.first() else {
            eprintln!("usage: oxidation-wpa scan <iface> [ssid]");
            return ExitCode::FAILURE;
        };
        let ssid = args.get(1).map(|s| s.as_bytes());
        let run = || -> Result<(), String> {
            let mut session = Session::open(NetlinkSocket::open()?, ifindex(iface)?)?;
            let results = session.scan(ssid, Duration::from_secs(15))?;
            for bss in &results {
                let ssid = bss
                    .ssid
                    .as_ref()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_else(|| "<hidden>".into());
                let signal = bss
                    .signal_mbm
                    .map(|mbm| format!("{:.1} dBm", f64::from(mbm) / 100.0))
                    .unwrap_or_else(|| "? dBm".into());
                println!(
                    "{} {} MHz {} {}",
                    fmt_mac(bss.bssid),
                    bss.frequency_mhz,
                    signal,
                    ssid
                );
            }
            println!("{} network(s)", results.len());
            Ok(())
        };
        match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("scan failed: {e}");
                ExitCode::FAILURE
            }
        }
    }

    /// Credentials: exactly one of --passphrase-file (8-63 byte
    /// passphrase), --pmk-file (64-hex PMK) or --wifi-config
    /// (seed-written wifi.conf with ssid + pmk_hex). All 0600,
    /// never argv, never logged.
    enum Credential {
        Passphrase(Vec<u8>),
        Pmk([u8; 32]),
    }

    pub fn connect(args: &[String]) -> ExitCode {
        // oxidation-wpa connect <iface> [ssid]
        //   (--passphrase-file PATH | --pmk-file PATH | --wifi-config PATH)
        //   [--bssid MAC] [--eapol auto|control-port|af-packet]
        // ssid may be omitted only with --wifi-config.
        let Some(iface) = args.first() else {
            eprintln!(
                "usage: oxidation-wpa connect <iface> [ssid] \
                 (--passphrase-file PATH | --pmk-file PATH | --wifi-config PATH) \
                 [--bssid MAC] [--eapol auto|control-port|af-packet]"
            );
            return ExitCode::FAILURE;
        };
        let mut ssid_arg: Option<String> = None;
        let mut passphrase_file = None;
        let mut pmk_file = None;
        let mut wifi_config = None;
        let mut bssid = None;
        let mut eapol = "auto".to_string();
        let mut rest = args[1..].iter();
        while let Some(arg) = rest.next() {
            match arg.as_str() {
                "--passphrase-file" => passphrase_file = rest.next().cloned(),
                "--pmk-file" => pmk_file = rest.next().cloned(),
                "--wifi-config" => wifi_config = rest.next().cloned(),
                "--eapol" => match rest.next() {
                    Some(mode)
                        if ["auto", "control-port", "af-packet"].contains(&mode.as_str()) =>
                    {
                        eapol = mode.clone();
                    }
                    _ => {
                        eprintln!("--eapol: expected auto|control-port|af-packet");
                        return ExitCode::FAILURE;
                    }
                },
                "--bssid" => {
                    bssid = rest.next().and_then(|m| parse_mac(m));
                    if bssid.is_none() {
                        eprintln!("--bssid: bad MAC");
                        return ExitCode::FAILURE;
                    }
                }
                other if !other.starts_with("--") && ssid_arg.is_none() => {
                    ssid_arg = Some(other.to_string());
                }
                other => {
                    eprintln!("unknown argument: {other}");
                    return ExitCode::FAILURE;
                }
            }
        }
        let sources = [&passphrase_file, &pmk_file, &wifi_config]
            .iter()
            .filter(|f| f.is_some())
            .count();
        if sources != 1 {
            eprintln!(
                "exactly one credential source is required: --passphrase-file, \
                 --pmk-file or --wifi-config (credentials never travel via argv)"
            );
            return ExitCode::FAILURE;
        }
        let run = || -> Result<(), String> {
            let (ssid, credential) = if let Some(path) = &wifi_config {
                let bytes = super::read_secret_file(path, "wifi config")?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| "wifi config: not valid UTF-8".to_string())?;
                let (config_ssid, pmk) = super::parse_wifi_config(&text)?;
                if let Some(arg_ssid) = &ssid_arg {
                    if *arg_ssid != config_ssid {
                        return Err("ssid argument does not match wifi config ssid".into());
                    }
                }
                (config_ssid, Credential::Pmk(pmk))
            } else if let Some(path) = &pmk_file {
                let bytes = super::read_secret_file(path, "pmk")?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| "pmk file: not valid UTF-8".to_string())?;
                let ssid = ssid_arg.clone().ok_or("ssid argument is required")?;
                (ssid, Credential::Pmk(super::parse_pmk_hex(&text)?))
            } else {
                let path = passphrase_file.as_ref().expect("one source checked");
                let passphrase = super::read_secret_file(path, "passphrase")?;
                let ssid = ssid_arg.clone().ok_or("ssid argument is required")?;
                (ssid, Credential::Passphrase(passphrase))
            };
            if ssid.is_empty() || ssid.len() > 32 {
                return Err("ssid must be 1-32 bytes".into());
            }
            let spa = mac(iface)?;
            let mut session = Session::open(NetlinkSocket::open()?, ifindex(iface)?)?;
            let ssid_bytes = ssid.as_bytes().to_vec();
            // Fresh SNonce per attempt: auto mode may build the
            // supplicant twice (control port, then AF_PACKET).
            let make_supplicant = |aa: [u8; 6]| -> Result<Supplicant, String> {
                let mut snonce = [0u8; 32];
                let mut urandom = std::fs::File::open("/dev/urandom")
                    .map_err(|e| format!("open /dev/urandom: {e}"))?;
                std::io::Read::read_exact(&mut urandom, &mut snonce)
                    .map_err(|e| format!("read /dev/urandom: {e}"))?;
                match &credential {
                    Credential::Passphrase(passphrase) => {
                        Supplicant::new(&ssid_bytes, passphrase, spa, aa, snonce)
                            .map_err(|e| format!("supplicant config: {e:?}"))
                    }
                    Credential::Pmk(pmk) => Ok(Supplicant::with_pmk(
                        ssid_bytes.clone(),
                        *pmk,
                        spa,
                        aa,
                        snonce,
                    )),
                }
            };
            let aa = match eapol.as_str() {
                "control-port" => session.connect_and_handshake(
                    &ssid_bytes,
                    bssid,
                    Duration::from_secs(30),
                    make_supplicant,
                )?,
                "af-packet" => {
                    let mut channel = super::socket::packet_channel(iface, spa)?;
                    session.connect_and_handshake_with(
                        &ssid_bytes,
                        bssid,
                        Duration::from_secs(30),
                        make_supplicant,
                        oxidation_wpa::transport::EapolMode::AfPacket(&mut channel),
                    )?
                }
                _ => {
                    let iface_owned = iface.clone();
                    let mut factory = move || {
                        super::socket::packet_channel(&iface_owned, spa).map(|channel| {
                            Box::new(channel) as Box<dyn oxidation_wpa::transport::EapolChannel>
                        })
                    };
                    session.connect_and_handshake_with(
                        &ssid_bytes,
                        bssid,
                        Duration::from_secs(30),
                        make_supplicant,
                        oxidation_wpa::transport::EapolMode::Auto(&mut factory),
                    )?
                }
            };
            println!(
                "connected: {ssid} via {} (4-way complete, port authorized, eapol={eapol})",
                fmt_mac(aa)
            );
            println!("holding connection (SOCKET_OWNER); Ctrl-C disconnects");
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        };
        match run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("connect failed: {e}");
                ExitCode::FAILURE
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("probe") => probe(),
        Some("selftest") => selftest(),
        Some("pmk") => pmk_command(&args[1..]),
        #[cfg(feature = "transport")]
        Some("scan") => cli::scan(&args[1..]),
        #[cfg(feature = "transport")]
        Some("connect") => cli::connect(&args[1..]),
        #[cfg(not(feature = "transport"))]
        Some("scan" | "connect") => {
            eprintln!(
                "scan/connect need the real AF_NETLINK socket: rebuild with \
                 cargo build -p oxidation-wpa --features transport"
            );
            ExitCode::FAILURE
        }
        Some(other) => {
            eprintln!("usage: oxidation-wpa [probe|selftest|pmk|scan|connect] (got {other})");
            ExitCode::FAILURE
        }
    }
}
