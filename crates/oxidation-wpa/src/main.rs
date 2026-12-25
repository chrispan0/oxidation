//! oxidation-wpa alpha binary.
//!
//! `probe` (sysfs wireless inventory, plus nl80211 family resolve
//! when built with `--features transport`) and `selftest` need no
//! hardware. `scan` and `connect` drive the real AF_NETLINK
//! socket through `oxidation_wpa::transport::Session` and require
//! the `transport` feature; without it they fail loud with the
//! build instruction instead of pretending. EAPOL rides nl80211
//! control-port frames (see transport module docs for why not
//! AF_PACKET). No Wi-Fi support claim until the hwsim + real-AP
//! gates in docs/pure-wifi-wpa2.md pass.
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
}

#[cfg(feature = "transport")]
mod cli {
    use std::os::unix::fs::PermissionsExt;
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

    /// Passphrase arrives via a 0600 file, never argv (visible in
    /// `ps`), never the image. See docs/pure-wifi-wpa2.md.
    fn read_passphrase(path: &str) -> Result<Vec<u8>, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("passphrase file: {e}"))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "passphrase file {path} is group/world accessible; chmod 600 it first"
            ));
        }
        let mut bytes = std::fs::read(path).map_err(|e| format!("passphrase file: {e}"))?;
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        Ok(bytes)
    }

    pub fn connect(args: &[String]) -> ExitCode {
        // oxidation-wpa connect <iface> <ssid> --passphrase-file PATH [--bssid MAC]
        let (Some(iface), Some(ssid)) = (args.first(), args.get(1)) else {
            eprintln!(
                "usage: oxidation-wpa connect <iface> <ssid> --passphrase-file PATH [--bssid MAC]"
            );
            return ExitCode::FAILURE;
        };
        let mut passphrase_file = None;
        let mut bssid = None;
        let mut rest = args[2..].iter();
        while let Some(arg) = rest.next() {
            match arg.as_str() {
                "--passphrase-file" => passphrase_file = rest.next().cloned(),
                "--bssid" => {
                    bssid = rest.next().and_then(|m| parse_mac(m));
                    if bssid.is_none() {
                        eprintln!("--bssid: bad MAC");
                        return ExitCode::FAILURE;
                    }
                }
                other => {
                    eprintln!("unknown argument: {other}");
                    return ExitCode::FAILURE;
                }
            }
        }
        let Some(passphrase_file) = passphrase_file else {
            eprintln!("--passphrase-file is required (passphrase never travels via argv)");
            return ExitCode::FAILURE;
        };
        let run = || -> Result<(), String> {
            let passphrase = read_passphrase(&passphrase_file)?;
            let spa = mac(iface)?;
            let mut snonce = [0u8; 32];
            let mut urandom = std::fs::File::open("/dev/urandom")
                .map_err(|e| format!("open /dev/urandom: {e}"))?;
            std::io::Read::read_exact(&mut urandom, &mut snonce)
                .map_err(|e| format!("read /dev/urandom: {e}"))?;
            let mut session = Session::open(NetlinkSocket::open()?, ifindex(iface)?)?;
            let ssid_bytes = ssid.as_bytes().to_vec();
            let aa = session.connect_and_handshake(
                &ssid_bytes,
                bssid,
                Duration::from_secs(30),
                |aa| {
                    Supplicant::new(&ssid_bytes, &passphrase, spa, aa, snonce)
                        .map_err(|e| format!("supplicant config: {e:?}"))
                },
            )?;
            println!(
                "connected: {ssid} via {} (4-way complete, port authorized)",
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
            eprintln!("usage: oxidation-wpa [probe|selftest|scan|connect] (got {other})");
            ExitCode::FAILURE
        }
    }
}
