//! Oxidation Pure host profile: `oxidation-init` as host PID 1.
//!
//! Pure is the final Oxidation direction (Chris, 2026-12-24): a fully
//! Rust userspace on a well-kept Linux kernel, replacing the
//! AlmaLinux/bootc/systemd appliance, which is frozen donor/reference
//! code only. This module is milestone 1: boot a VM kernel with an
//! initramfs whose `/init` is this binary, mount the pseudo
//! filesystems, load the listed kernel modules, configure networking
//! (DHCP attempt, documented static fallback), supervise the Rust
//! services with the existing [`Supervisor`], offer a console getty
//! (the built-in `oxsh` authenticates, then execs the configured
//! login shell -- brush as `/bin/sh` by default, `oxsh` itself the
//! documented fallback), reap orphans, and shut
//! down or reboot cleanly. No `unsafe` anywhere: mounts, module
//! loading, hostname, reboot, and netlink all go through rustix's
//! safe API (workspace `unsafe_code = "deny"`, no exceptions).
//!
//! Installed-disk contract (docs/pure-installer.md): when the
//! bootloader passes `oxidation.slot=<a|b>`, PID 1 mounts the slot
//! root partition read-only at `/sysroot` and the ext4 var partition
//! (p4, label `oxidation-var`) at `/var`, runs first-boot identity
//! (`oxidation-pure-firstboot`: host key generated on var, never
//! baked) and the default-deny guard (`oxidation-guard apply`,
//! DHCP + SSH allowed) before configuring networking or starting
//! services. Any of those failing strips the network services
//! (fail closed); the console stays up for rescue. Direct-kernel
//! boots with no disk keep working on an ephemeral var, loudly
//! logged, because that identity does not survive reboot.
//!
//! Device handling is `crate::devmgr`: devtmpfs nodes plus
//! modalias coldplug (`modules.alias`/`modules.dep`), kobject
//! uevent hotplug, `/dev/disk/by-label` links, and the optional
//! firmware bundle path. The static module list still loads first
//! so storage never depends on alias data.
//!
//! Installed disks switch_root into the slot root partition: stage
//! 1 (initramfs) mounts and verifies var + slot root, moves
//! var/dev/proc/sys/run/tmp into the new root, deletes the
//! initramfs contents, chroots, and execs stage 2 PID 1 from the
//! persistent read-only root (`OX_PURE_STAGE=2` plus a one-shot
//! root-only handoff file on the moved `/run`; the env marker
//! alone is never trusted, because the kernel copies unknown
//! `NAME=value` cmdline tokens into init's environment). A switch failure
//! before the chroot rolls the mounts back, fails closed for
//! network services, and leaves the console as rescue;
//! `ox.switch_root=off` is the explicit rescue escape. Direct
//! kernel boots without a slot keep running from the initramfs.
//!
//! Honest limits (see `docs/pure.md` for the full inventory): the
//! console login
//! requires the admin password (Argon2id shadow on var, root locked
//! by default; see `crate::console_auth`), SELinux tries enforcing
//! in alpha with a documented permissive fallback (see
//! `crate::selinux` and docs/pure-selinux-gates.md), and DHCP is a
//! minimal one-shot client with a
//! static fallback rather than a lease-renewing daemon (track B owns
//! the production network stack).

use crate::{
    cgroup::CgroupManager,
    devmgr::DeviceManager,
    journal::JournalSink,
    orphans::become_child_subreaper,
    signals::{Signal, SignalCatcher},
    spec,
    supervisor::Supervisor,
};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, IsTerminal as _, Read, Write},
    net::{Ipv4Addr, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Default Pure configuration path inside the image.
pub const PURE_CONFIG_PATH: &str = "/etc/oxidation/pure.conf";
/// Where the shell records a requested shutdown action for PID 1.
const SHUTDOWN_REQUEST_PATH: &str = "/run/oxidation/shutdown";
/// Where `oxctl web-token rotate` records a rotation request for
/// PID 1, and where PID 1 leaves the result for oxctl to read.
/// Same channel shape as the shutdown request: the directory is
/// root:admin 0770 and admin_t may create files there, but the
/// admin shell still cannot write the token itself (neverallow
/// write/append/map on web_token_t) or restart the web service.
/// PID 1 generates the replacement, so the shell never chooses or
/// sees a value it did not already have read access to.
const WEB_TOKEN_ROTATE_REQUEST_PATH: &str = "/run/oxidation/web-token-rotate";
const WEB_TOKEN_ROTATE_DONE_PATH: &str = "/run/oxidation/web-token-rotate.done";
/// The Pure web dashboard token (firstboot-generated, 0600,
/// admin-owned, web_token_t). Rotated only by PID 1 on request.
const WEB_TOKEN_PATH: &str = "/var/lib/oxidation/web-token";
/// One-shot stage-1 -> stage-2 handoff, written by stage 1 (root,
/// mode 0600) on the `/run` tmpfs before switch_root moves it
/// into the slot root, consumed and deleted by stage 2 before
/// any service starts. `OX_PURE_STAGE=2` in the environment is
/// NOT proof of stage 2 on its own: the kernel copies unknown
/// `NAME=value` command-line tokens into init's environment, so
/// a bootloader-edited cmdline could forge the marker and skip
/// the persistent-var mount and switch_root while claiming a
/// persistent root. Only stage 1, running as root before any
/// unprivileged code, can create this file under the root-owned
/// `/run/oxidation` (admin group access is granted only later,
/// after the stage decision, for the shutdown channel).
const STAGE2_HANDOFF_PATH: &str = "/run/oxidation/stage2-handoff";
/// Append-only PID 1 log (also mirrored to the console).
const PURE_LOG_PATH: &str = "/var/log/oxidation-init.log";
/// Seed-written Wi-Fi config (0600, `ssid=` + `pmk_hex=`),
/// consumed by `oxidation-wpa boot`. Never logged by PID 1.
const WIFI_CONF_PATH: &str = "/var/lib/oxidation/wifi.conf";
/// Written by `oxidation-wpa boot` on association (`iface=` /
/// `ssid=`, no credentials), removed on drop. PID 1 runs DHCP
/// only after this appears, and again on a reconnect when the
/// lease lives on the wireless interface.
const WIFI_READY_PATH: &str = "/run/oxidation/wifi-ready";
/// How long boot waits for the first association before falling
/// back to wired DHCP. The supplicant keeps retrying in the
/// background either way; a late association still gets DHCP
/// from the main loop when no lease exists yet.
const WIFI_BOOT_WAIT: Duration = Duration::from_secs(45);
/// PID 1 restarts of a crashed/gave-up supplicant (on top of
/// the supplicant's own bounded reconnect). Exit 0 is the
/// wired-only gate decision and is never restarted.
const WIFI_MAX_RESTARTS: u32 = 3;
/// Longest boot DHCP wait `dhcp_timeout_ms` may request. The
/// shipped/default wait is 2500 ms and a single attempt is made
/// before the static fallback, so 60 s (24x the default, longer
/// than the 45 s Wi-Fi boot wait above) covers a slow server or
/// a spanning-tree-delayed switch port; beyond it a value is a
/// typo (an extra zero or two) that would stall boot networking
/// for minutes to hours instead of failing closed at parse.
const MAX_DHCP_TIMEOUT_MS: u64 = 60_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpMode {
    /// Try DHCP first, fall back to the static address below.
    Dhcp,
    /// Configure the static address only.
    Static,
    /// Loopback only.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PureConfig {
    pub hostname: String,
    pub ip_mode: IpMode,
    pub static_addr: Ipv4Addr,
    pub static_prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub dhcp_timeout: Duration,
    pub shell: PathBuf,
    /// Primary console (first entry of pure.conf `console=`).
    pub console: PathBuf,
    /// Further consoles from a comma-separated pure.conf
    /// `console=` list (e.g. `console=/dev/tty0,/dev/ttyS0`).
    pub extra_consoles: Vec<PathBuf>,
    /// Consoles named by kernel `console=` cmdline tokens, in
    /// cmdline order. The shipped GRUB cmdline names both
    /// ttyS0 and tty0, so serial/headless and bare-metal VGA
    /// both get the wizard and a getty (2026-12-25: tty0-only
    /// made PID 1, the wizard, and login invisible over serial).
    pub cmdline_consoles: Vec<PathBuf>,
    pub getty: bool,
    /// Kernel module paths, loaded in order with `finit_module`.
    pub modules: Vec<PathBuf>,
    /// `name[attrs]:argv...` service entries (see `spec::parse`),
    /// plus `name@uid:gid:argv...` for a privilege-dropped service.
    pub services: Vec<String>,
    /// A/B slot from the bootloader (`oxidation.slot=`), if any.
    pub slot: Option<char>,
    /// Var partition: `auto` (probe p4 candidates, label-checked),
    /// `none`, or an explicit `/dev/...` path.
    pub var_device: String,
    /// Installed disks require persistent var; direct-kernel proof
    /// boots may run ephemeral. Set by `oxidation.slot=` cmdline.
    pub var_required: bool,
    /// Default-deny guard applied before networking. On by default
    /// in the Pure profile; `ox.guard=off` is the rescue escape.
    pub guard: bool,
    /// First-boot identity oneshot. On by default.
    pub firstboot: bool,
    /// Console first-boot wizard when no seed identity exists.
    /// On by default; only ever runs on the local console TTY,
    /// and timeout/no-input stays fail-closed.
    pub firstboot_wizard: bool,
    /// Per-answer wizard idle deadline in seconds (5..=3600):
    /// the timer resets after every answer, so this is not an
    /// overall wizard deadline.
    pub firstboot_wizard_timeout_secs: u64,
    /// GRUB Install entry (`ox.install=1`): firstboot goes
    /// straight to the hub installer when the live payload is
    /// present. Cmdline only; never a pure.conf key, so an
    /// installed system cannot be configured into reinstalling
    /// itself at every boot.
    pub install_first: bool,
    /// Boot-time Wi-Fi from the seeded `wifi.conf`. On by
    /// default; `wifi=off` / `ox.wifi=off` is the wired-only
    /// rescue escape. Absent/malformed/not-0600 config or no
    /// wireless interface is wired-only regardless (fail
    /// closed, loud log, no retry storm).
    pub wifi: bool,
    pub admin_user: String,
    pub admin_uid: u32,
    pub admin_gid: u32,
    /// Let the non-root admin SSH daemon bind port 22 by setting
    /// `net.ipv4.ip_unprivileged_port_start=0`. The supervisor has
    /// no ambient-capability support yet; on a single-admin server
    /// OS behind a default-deny guard this is the documented alpha
    /// tradeoff. Ambient CAP_NET_BIND_SERVICE replaces it.
    pub unprivileged_ports: bool,
    /// Device manager (coldplug/hotplug/by-label). On by default;
    /// `ox.devmgr=off` falls back to devtmpfs + static modules.
    pub devmgr: bool,
    /// Where `.ko` files and `modules.alias`/`modules.dep` live.
    pub module_dir: PathBuf,
    /// Optional firmware bundle directory (never in the base
    /// image; an operator/installer-provided bundle lands here).
    pub firmware_dir: PathBuf,
    /// switch_root into the slot root on installed disks. On by
    /// default; `ox.switch_root=off` is the rescue escape.
    pub switch_root: bool,
    /// SELinux mode: `enforcing` (alpha tries enforcing, Chris
    /// 2026-12-25), `permissive` (documented fallback), or `off`
    /// (rescue only). See docs/pure-selinux-gates.md.
    pub selinux: String,
    hostname_from_cmdline: bool,
    /// `ox.ip=` was given: seed static network config on var
    /// must not override an explicit cmdline choice.
    ip_from_cmdline: bool,
}

impl Default for PureConfig {
    fn default() -> Self {
        Self {
            hostname: "oxidation".into(),
            ip_mode: IpMode::Dhcp,
            // QEMU user-networking defaults; the documented static
            // fallback when DHCP does not answer.
            static_addr: Ipv4Addr::new(10, 0, 2, 15),
            static_prefix: 24,
            gateway: Some(Ipv4Addr::new(10, 0, 2, 2)),
            dns: vec![Ipv4Addr::new(10, 0, 2, 3)],
            dhcp_timeout: Duration::from_millis(2500),
            shell: PathBuf::from("/bin/sh"),
            console: PathBuf::from("/dev/tty0"),
            extra_consoles: Vec::new(),
            cmdline_consoles: Vec::new(),
            getty: true,
            modules: Vec::new(),
            services: Vec::new(),
            slot: None,
            var_device: "auto".into(),
            var_required: false,
            guard: true,
            firstboot: true,
            firstboot_wizard: true,
            firstboot_wizard_timeout_secs: 600,
            install_first: false,
            wifi: true,
            admin_user: "oxidation".into(),
            admin_uid: 1000,
            admin_gid: 1000,
            unprivileged_ports: true,
            devmgr: true,
            module_dir: PathBuf::from("/lib/modules"),
            firmware_dir: PathBuf::from("/lib/firmware"),
            switch_root: true,
            selinux: "enforcing".into(),
            hostname_from_cmdline: false,
            ip_from_cmdline: false,
        }
    }
}

impl PureConfig {
    /// Parse the line-based `key=value` Pure config. Unknown keys are
    /// an error, never silently ignored: a typo'd `ip_mode` must not
    /// boot a machine with the wrong network posture.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut config = Self::default();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("pure.conf line {}: expected key=value", index + 1))?;
            let (key, value) = (key.trim(), value.trim());
            match key {
                "hostname" => {
                    if !valid_hostname(value) {
                        return Err(format!("pure.conf: bad hostname {value:?}"));
                    }
                    config.hostname = value.into();
                }
                "ip_mode" => {
                    config.ip_mode = match value {
                        "dhcp" => IpMode::Dhcp,
                        "static" => IpMode::Static,
                        "none" => IpMode::None,
                        other => return Err(format!("pure.conf: unknown ip_mode {other:?}")),
                    }
                }
                "static_addr" => {
                    let (addr, prefix) = value
                        .split_once('/')
                        .ok_or("pure.conf: static_addr needs CIDR form a.b.c.d/nn")?;
                    config.static_addr = addr
                        .parse()
                        .map_err(|_| format!("pure.conf: bad static_addr {addr:?}"))?;
                    // /0 is refused, mirroring the seed parser
                    // (oxidation-pure seed::validate_static): a
                    // host address with no network bits is a
                    // typo, not a usable static configuration.
                    config.static_prefix = prefix
                        .parse::<u8>()
                        .ok()
                        .filter(|prefix| (1..=32).contains(prefix))
                        .ok_or("pure.conf: static prefix must be 1..=32")?;
                }
                "gateway" => {
                    config.gateway = if value.is_empty() || value == "none" {
                        None
                    } else {
                        Some(
                            value
                                .parse()
                                .map_err(|_| format!("pure.conf: bad gateway {value:?}"))?,
                        )
                    }
                }
                "dns" => {
                    config.dns = value
                        .split(',')
                        .map(str::trim)
                        .filter(|entry| !entry.is_empty())
                        .map(|entry| {
                            entry
                                .parse()
                                .map_err(|_| format!("pure.conf: bad dns {entry:?}"))
                        })
                        .collect::<Result<_, _>>()?;
                }
                "dhcp_timeout_ms" => {
                    config.dhcp_timeout = Duration::from_millis(
                        value
                            .parse::<u64>()
                            .ok()
                            .filter(|ms| (1..=MAX_DHCP_TIMEOUT_MS).contains(ms))
                            .ok_or_else(|| {
                                format!(
                                    "pure.conf: dhcp_timeout_ms must be \
                                     1..={MAX_DHCP_TIMEOUT_MS}"
                                )
                            })?,
                    )
                }
                "shell" => config.shell = value.into(),
                "console" => {
                    // Comma-separated list: first entry is the
                    // primary console, the rest are additional
                    // consoles that also get the wizard/getty
                    // and mirrored PID 1 log lines.
                    let mut entries = value
                        .split(',')
                        .map(str::trim)
                        .filter(|entry| !entry.is_empty());
                    match entries.next() {
                        Some(first) => {
                            config.console = first.into();
                            config.extra_consoles = entries.map(PathBuf::from).collect();
                        }
                        None => {
                            return Err(
                                "pure.conf: console must name at least one device".to_string()
                            )
                        }
                    }
                }
                "getty" => {
                    config.getty = value
                        .parse()
                        .map_err(|_| "pure.conf: getty must be true or false".to_string())?
                }
                "module" => config.modules.push(value.into()),
                "service" => config.services.push(value.into()),
                "var_device" => config.var_device = value.into(),
                "var_required" => config.var_required = parse_on_off(key, value)?,
                "guard" => config.guard = parse_on_off(key, value)?,
                "wifi" => config.wifi = parse_on_off(key, value)?,
                "firstboot" => config.firstboot = parse_on_off(key, value)?,
                "firstboot_wizard" => config.firstboot_wizard = parse_on_off(key, value)?,
                "firstboot_wizard_timeout_secs" => {
                    config.firstboot_wizard_timeout_secs = value
                        .parse::<u64>()
                        .ok()
                        .filter(|secs| (5..=3600).contains(secs))
                        .ok_or("pure.conf: firstboot_wizard_timeout_secs must be 5..=3600")?
                }
                "admin_user" => {
                    if !valid_admin_user(value) {
                        return Err(format!("pure.conf: bad admin_user {value:?}"));
                    }
                    config.admin_user = value.into();
                }
                "admin_uid" => {
                    config.admin_uid = value
                        .parse::<u32>()
                        .ok()
                        .filter(|uid| *uid >= 1000)
                        .ok_or("pure.conf: admin_uid must be >= 1000")?
                }
                "unprivileged_ports" => config.unprivileged_ports = parse_on_off(key, value)?,
                "devmgr" => config.devmgr = parse_on_off(key, value)?,
                "module_dir" => config.module_dir = value.into(),
                "firmware_dir" => config.firmware_dir = value.into(),
                "switch_root" => config.switch_root = parse_on_off(key, value)?,
                "selinux" => match crate::selinux::Mode::parse(value) {
                    Some(mode) => config.selinux = mode.as_str().into(),
                    None => return Err(format!("pure.conf: unknown selinux mode {value:?}")),
                },
                "admin_gid" => {
                    config.admin_gid = value
                        .parse::<u32>()
                        .ok()
                        .filter(|gid| *gid >= 1000)
                        .ok_or("pure.conf: admin_gid must be >= 1000")?
                }
                other => return Err(format!("pure.conf: unknown key {other:?}")),
            }
        }
        Ok(config)
    }

    /// Kernel command-line overrides: `ox.hostname=`, `ox.ip=dhcp`,
    /// `ox.ip=static`, `ox.ip=none`, `ox.ip=a.b.c.d/nn[,gw[,dns]]`
    /// (the documented static fallback, in the spirit of `ip=`),
    /// `ox.getty=0`.
    pub fn apply_cmdline(&mut self, cmdline: &str) {
        for token in cmdline.split_whitespace() {
            let Some((key, value)) = token.split_once('=') else {
                continue;
            };
            match key {
                "console" => {
                    // `console=ttyS0,115200` -> /dev/ttyS0. Only
                    // plain device names are accepted: a cmdline
                    // token must never turn into a path traversal
                    // that PID 1 opens as root.
                    let name = value.split(',').next().unwrap_or_default();
                    if !name.is_empty()
                        && name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    {
                        let device = PathBuf::from(format!("/dev/{name}"));
                        if !self.cmdline_consoles.contains(&device) {
                            self.cmdline_consoles.push(device);
                        }
                    }
                }
                "oxidation.slot" => {
                    if value == "a" || value == "b" {
                        self.slot = value.chars().next();
                        // An installed disk must come up on its
                        // persistent var or not offer network login.
                        self.var_required = true;
                    }
                }
                "ox.var" => self.var_device = value.into(),
                "ox.guard" => self.guard = value != "off" && value != "0",
                "ox.wifi" => self.wifi = value != "off" && value != "0",
                "ox.hostname" => {
                    // Same validation as pure.conf hostname=; an
                    // invalid token is ignored (the wizard-timeout
                    // pattern), so it cannot replace a valid
                    // hostname or suppress the var hostname.
                    if valid_hostname(value) {
                        self.hostname = value.into();
                        self.hostname_from_cmdline = true;
                    }
                }
                "ox.getty" => self.getty = value != "0",
                "ox.wizard" => self.firstboot_wizard = value != "off" && value != "0",
                "ox.install" => self.install_first = value != "off" && value != "0",
                "ox.wizard_timeout" => {
                    if let Ok(secs) = value.parse::<u64>() {
                        if (5..=3600).contains(&secs) {
                            self.firstboot_wizard_timeout_secs = secs;
                        }
                    }
                }
                "ox.devmgr" => self.devmgr = value != "off" && value != "0",
                "ox.switch_root" => self.switch_root = value != "off" && value != "0",
                // Documented permissive fallback / rescue:
                // ox.selinux=permissive (or off) on the kernel
                // command line. An unknown value falls back to
                // permissive rather than bricking the boot on a
                // typo; the boot log marker shows the mode used.
                "ox.selinux" => {
                    self.selinux = crate::selinux::Mode::parse(value)
                        .unwrap_or(crate::selinux::Mode::Permissive)
                        .as_str()
                        .into()
                }
                "ox.ip" => {
                    self.ip_from_cmdline = true;
                    match value {
                        "dhcp" => self.ip_mode = IpMode::Dhcp,
                        "static" => self.ip_mode = IpMode::Static,
                        "none" => self.ip_mode = IpMode::None,
                        other => {
                            let mut parts = other.split(',');
                            if let Some(cidr) = parts.next() {
                                if let Some((addr, prefix)) = cidr.split_once('/') {
                                    if let (Ok(addr), Ok(prefix)) =
                                        (addr.parse(), prefix.parse::<u8>())
                                    {
                                        // /0 and >32 are ignored, as
                                        // pure.conf parsing rejects
                                        // them; the static fallback
                                        // already configured stands.
                                        if (1..=32).contains(&prefix) {
                                            self.static_addr = addr;
                                            self.static_prefix = prefix;
                                            self.ip_mode = IpMode::Static;
                                        }
                                    }
                                }
                            }
                            if let Some(gateway) = parts.next() {
                                self.gateway = gateway.parse().ok();
                            }
                            if let Some(dns) = parts.next() {
                                if let Ok(dns) = dns.parse() {
                                    self.dns = vec![dns];
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl PureConfig {
    /// Every console that gets the first-boot wizard, a getty,
    /// and mirrored PID 1 log lines: the pure.conf list first
    /// (primary console first, so bare-metal VGA stays first),
    /// then any kernel `console=` devices not already listed.
    /// With the shipped pure.conf (`/dev/tty0,/dev/ttyS0`) and
    /// GRUB cmdline (`console=ttyS0,115200 console=tty0`) this
    /// is exactly `[tty0, ttyS0]`; an installed disk whose
    /// bootloader passes only `console=ttyS0` still serves
    /// tty0 from pure.conf. Devices that do not exist or are
    /// not TTYs are skipped by the consumers, never fatal.
    pub fn consoles(&self) -> Vec<PathBuf> {
        let mut consoles = vec![self.console.clone()];
        for device in self.extra_consoles.iter().chain(&self.cmdline_consoles) {
            if !consoles.contains(device) {
                consoles.push(device.clone());
            }
        }
        consoles
    }
}

/// Render `/etc/passwd` contents with the admin account added,
/// or `None` when the account already exists. Pure function so
/// the seed/wizard admin materialisation is unit-tested.
fn passwd_with_admin(
    existing: &str,
    admin_user: &str,
    uid: u32,
    gid: u32,
    shell: &Path,
) -> Option<String> {
    if existing
        .lines()
        .any(|line| line.split(':').next() == Some(admin_user))
    {
        return None;
    }
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!(
        "{admin_user}:x:{uid}:{gid}:Oxidation admin:/var/home/{admin_user}:{}",
        shell.display()
    ));
    out.push('\n');
    Some(out)
}

/// Render `/etc/group` contents with the admin group added, or
/// `None` when a group with that name already exists.
fn group_with_admin(existing: &str, admin_user: &str, gid: u32) -> Option<String> {
    if existing
        .lines()
        .any(|line| line.split(':').next() == Some(admin_user))
    {
        return None;
    }
    let mut out = existing.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("{admin_user}:x:{gid}:\n"));
    Some(out)
}

/// Materialise the admin account in `/etc/passwd`/`/etc/group`
/// when a seed/wizard/installer chose a name the image does not
/// carry. The slot root is read-only, so PID 1 bind-mounts a
/// generated file from tmpfs over the image file; the SSH
/// daemon's StrictModes account lookup then sees the real admin
/// instead of refusing to start. Returns Err on failure so the
/// caller can fail closed rather than start services with an
/// unusable admin identity.
fn ensure_admin_account_files(config: &PureConfig) -> Result<(), String> {
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group = fs::read_to_string("/etc/group").unwrap_or_default();
    let new_passwd = passwd_with_admin(
        &passwd,
        &config.admin_user,
        config.admin_uid,
        config.admin_gid,
        &config.shell,
    );
    let new_group = group_with_admin(&group, &config.admin_user, config.admin_gid);
    if new_passwd.is_none() && new_group.is_none() {
        return Ok(());
    }
    fs::create_dir_all("/run/oxidation").map_err(|e| format!("mkdir /run/oxidation: {e}"))?;
    if let Some(contents) = new_passwd {
        let staging = "/run/oxidation/passwd";
        fs::write(staging, contents).map_err(|e| format!("write {staging}: {e}"))?;
        rustix::mount::mount_bind(staging, "/etc/passwd")
            .map_err(|e| format!("bind-mount passwd for {}: {e}", config.admin_user))?;
        log(&format!(
            "admin account {} materialised in /etc/passwd (bind mount)",
            config.admin_user
        ));
    }
    if let Some(contents) = new_group {
        let staging = "/run/oxidation/group";
        fs::write(staging, contents).map_err(|e| format!("write {staging}: {e}"))?;
        rustix::mount::mount_bind(staging, "/etc/group")
            .map_err(|e| format!("bind-mount group for {}: {e}", config.admin_user))?;
    }
    Ok(())
}

/// Consoles PID 1 log lines mirror to. Defaults to the shipped
/// pair so even the banner/mount lines before pure.conf is read
/// reach both VGA and serial; `run_pure` replaces it with the
/// configured list once parsed.
static LOG_CONSOLES: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn set_log_consoles(consoles: Vec<PathBuf>) {
    if let Ok(mut slot) = LOG_CONSOLES.lock() {
        *slot = consoles;
    }
}

fn log_consoles() -> Vec<PathBuf> {
    match LOG_CONSOLES.lock() {
        Ok(slot) if !slot.is_empty() => slot.clone(),
        _ => vec![PathBuf::from("/dev/tty0"), PathBuf::from("/dev/ttyS0")],
    }
}

/// Which consoles still need a mirrored copy of a log line that
/// already went to stderr. `stderr_target` is the
/// `/proc/self/fd/2` link; when it is `/dev/console`,
/// `active_console` (last name in
/// `/sys/class/tty/console/active`, the kernel's preferred
/// console) names the device stderr already reached, so that
/// one is skipped and the rest still get the line. Pure
/// function so the no-duplicate/no-silence matrix is tested.
fn mirror_targets(
    stderr_target: &str,
    active_console: Option<&str>,
    consoles: &[PathBuf],
) -> Vec<PathBuf> {
    let already = if stderr_target == "/dev/console" || stderr_target == "/dev/tty" {
        // /dev/console is the last console= device; without
        // sysfs evidence assume tty0 (the shipped GRUB order
        // puts console=tty0 last, and duplicating on serial is
        // less bad than duplicating on the laptop screen).
        Some(format!("/dev/{}", active_console.unwrap_or("tty0")))
    } else if stderr_target.starts_with("/dev/") {
        Some(stderr_target.to_string())
    } else {
        None
    };
    consoles
        .iter()
        .filter(|device| Some(device.to_string_lossy().as_ref()) != already.as_deref())
        .cloned()
        .collect()
}

fn write_console(line: &str) {
    // /dev/console is whichever console= came last. The shipped
    // order (console=ttyS0,115200 console=tty0) makes it tty0:
    // visible on the ThinkPad E490, but PID 1 was silent over
    // serial/headless (2026-12-25 alpha proof). Mirror every
    // line to the other configured consoles, best-effort, never
    // panicking on a closed or absent stderr the way eprintln!
    // can, and never blocking boot on a serial port with no
    // receiver: mirror opens are O_NONBLOCK|O_NOCTTY and a
    // full/absent serial buffer drops the copy, not the boot.
    let _ = writeln!(io::stderr().lock(), "{line}");
    let stderr_target = fs::read_link("/proc/self/fd/2")
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    let active = fs::read_to_string("/sys/class/tty/console/active").ok();
    let active_console = active
        .as_deref()
        .and_then(|text| text.split_whitespace().last());
    for device in mirror_targets(&stderr_target, active_console, &log_consoles()) {
        let flags = rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOCTTY
            | rustix::fs::OFlags::CLOEXEC;
        if let Ok(fd) = rustix::fs::open(&device, flags, rustix::fs::Mode::empty()) {
            let mut file = File::from(fd);
            let _ = writeln!(file, "{line}");
        }
    }
}

fn install_panic_hook() {
    if std::process::id() != 1 {
        return;
    }
    std::panic::set_hook(Box::new(|info| {
        write_console(&format!(
            "OXIDATION_PURE_PANIC pid1 {info}; parked, photograph this screen"
        ));
        // Exiting PID 1 panics the kernel and can blank the very
        // message above; park so the failure stays visible.
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }));
}

fn log(message: &str) {
    let line = format!("oxidation-init[pure]: {message}");
    write_console(&line);
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(PURE_LOG_PATH)
    {
        let _ = writeln!(file, "{line}");
    }
}

fn is_mounted(target: &str) -> bool {
    fs::read_to_string("/proc/mounts")
        .map(|mounts| {
            mounts
                .lines()
                .any(|line| line.split_whitespace().nth(1) == Some(target))
        })
        .unwrap_or(false)
}

fn mount_one(source: &str, target: &str, fstype: &str, data: Option<&str>) {
    if is_mounted(target) {
        return;
    }
    if let Err(error) = fs::create_dir_all(target) {
        log(&format!("mkdir {target} failed: {error}"));
        return;
    }
    // Already-mounted targets (devtmpfs auto-mounted by the kernel
    // with CONFIG_DEVTMPFS_MOUNT) report EBUSY; that is fine.
    let data_cstr = data
        .map(|text| std::ffi::CString::new(text).unwrap_or_else(|_| std::ffi::CString::default()));
    match rustix::mount::mount(
        source,
        target,
        fstype,
        rustix::mount::MountFlags::empty(),
        data_cstr.as_deref(),
    ) {
        Ok(()) => log(&format!("mounted {fstype} on {target}")),
        Err(error) => log(&format!("mount {fstype} on {target}: {error} (continuing)")),
    }
}

fn mount_pseudo_filesystems() {
    mount_one("proc", "/proc", "proc", None);
    mount_one("sysfs", "/sys", "sysfs", None);
    mount_one("devtmpfs", "/dev", "devtmpfs", Some("mode=0755"));
    mount_one("devpts", "/dev/pts", "devpts", Some("gid=5,mode=0620"));
    mount_one("tmpfs", "/run", "tmpfs", Some("mode=0755"));
    mount_one("tmpfs", "/tmp", "tmpfs", Some("mode=1777"));
    mount_one("cgroup2", "/sys/fs/cgroup", "cgroup2", None);
    for dir in [
        "/run/oxidation",
        "/run/oxidation-init",
        "/var/log",
        "/var/tmp",
        "/root",
    ] {
        let _ = fs::create_dir_all(dir);
    }
    // /dev/shm and the stdio symlinks every Unix program expects.
    let _ = fs::create_dir_all("/dev/shm");
    mount_one("tmpfs", "/dev/shm", "tmpfs", Some("mode=1777"));
    for (link, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ] {
        let _ = std::os::unix::fs::symlink(target, link);
    }
}

fn load_modules(modules: &[PathBuf]) {
    for path in modules {
        // Stage 2 re-runs this list after switch_root with every
        // module already live; a /sys/module check replaces
        // re-reading each .ko for the kernel's EEXIST (see
        // devmgr::module_already_loaded). First-boot behaviour is
        // unchanged: nothing is loaded yet, so nothing skips.
        if crate::devmgr::module_already_loaded(Path::new("/sys/module"), path) {
            log(&format!("module {} already present", path.display()));
            continue;
        }
        match File::open(path) {
            Ok(file) => match rustix::system::finit_module(&file, c"", 0) {
                Ok(()) => log(&format!("loaded module {}", path.display())),
                // EEXIST: already built in or loaded; not a failure.
                Err(rustix::io::Errno::EXIST) => {
                    log(&format!("module {} already present", path.display()))
                }
                Err(error) => log(&format!(
                    "module {} failed to load: {error} (continuing)",
                    path.display()
                )),
            },
            Err(error) => log(&format!("module {} unreadable: {error}", path.display())),
        }
    }
}

/// Non-loopback interface names from sysfs, sorted for determinism.
fn interfaces() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name != "lo")
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn ifindex(name: &str) -> Option<u32> {
    fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn mac_address(name: &str) -> Option<[u8; 6]> {
    let text = fs::read_to_string(format!("/sys/class/net/{name}/address")).ok()?;
    let mut mac = [0u8; 6];
    for (slot, part) in mac.iter_mut().zip(text.trim().split(':')) {
        *slot = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

// --- Minimal RTNETLINK (safe byte construction, rustix socket) ---

const NLMSG_ERROR: u16 = 2;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

fn nl_header(message: &mut Vec<u8>, kind: u16, flags: u16, seq: u32) {
    // Length patched in by `nl_finish`.
    message.extend_from_slice(&0u32.to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(&seq.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes());
}

/// Append one rtnetlink attribute. Fallible: the attribute
/// length field is u16, so a payload that does not fit is
/// refused instead of truncating the length. Every caller
/// today passes a fixed 4-byte payload; the check keeps a
/// future unbounded payload from silently corrupting the
/// message PID 1 sends the kernel.
fn nl_attr(message: &mut Vec<u8>, kind: u16, payload: &[u8]) -> io::Result<()> {
    let length = payload
        .len()
        .checked_add(4)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "netlink attribute kind {kind} payload {} bytes exceeds u16 length field",
                    payload.len()
                ),
            )
        })?;
    message.extend_from_slice(&length.to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(payload);
    while !message.len().is_multiple_of(4) {
        message.push(0);
    }
    Ok(())
}

fn nl_finish(mut message: Vec<u8>) -> Vec<u8> {
    let length = message.len() as u32;
    message[0..4].copy_from_slice(&length.to_ne_bytes());
    message
}

/// NLMSG_ERROR carries `-errno` in an `i32`; negating it
/// directly overflows for `i32::MIN`. Clamp that one
/// unrepresentable magnitude instead of panicking/wrapping.
fn kernel_os_error(error: i32) -> io::Error {
    io::Error::from_raw_os_error(error.checked_neg().unwrap_or(i32::MAX))
}

/// How long a bounded wait loop sleeps between polls on attempt
/// `attempt` (0-based): 100us doubling to `cap`, the loop's previous
/// flat poll interval, so a long wait wakes no more often than
/// before while a fast completion is detected promptly. Callers
/// clamp the result to the time remaining before their deadline,
/// so deadlines fire at (never before) the same instant as with
/// the flat poll. Measured 2026-12-27 on BITSoc with interleaved
/// loop-shape harnesses: a netlink-style ACK arriving at 300us was
/// seen at 10.10ms median (flat 10ms, n=201) vs 0.88ms; a
/// supplicant-style child exiting immediately was seen at 100.40ms
/// (flat 100ms, n=51) vs 1.21ms, and one exiting at 20ms at
/// 100.44ms vs 26.54ms.
fn poll_delay(attempt: u32, cap: Duration) -> Duration {
    Duration::from_micros(100)
        .saturating_mul(1u32.checked_shl(attempt).unwrap_or(u32::MAX))
        .min(cap)
}

/// Send one netlink request and wait for its ACK. `EEXIST` counts as
/// success (address/route already configured).
fn netlink_request(message: &[u8]) -> io::Result<()> {
    use rustix::net::{
        bind, netlink::SocketAddrNetlink, recv, send, socket_with, AddressFamily, RecvFlags,
        SendFlags, SocketFlags, SocketType,
    };
    let fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    bind(&fd, &SocketAddrNetlink::new(0, 0)).map_err(io::Error::from)?;
    send(&fd, message, SendFlags::empty()).map_err(io::Error::from)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut poll_attempt = 0u32;
    let mut buffer = [0u8; 4096];
    loop {
        match recv(&fd, &mut buffer[..], RecvFlags::empty()) {
            Ok((received, _)) if received >= 20 => {
                let kind = u16::from_ne_bytes([buffer[4], buffer[5]]);
                if kind == NLMSG_ERROR {
                    let error =
                        i32::from_ne_bytes([buffer[16], buffer[17], buffer[18], buffer[19]]);
                    return if error == 0 || error == -17 {
                        Ok(())
                    } else {
                        Err(kernel_os_error(error))
                    };
                }
                return Ok(());
            }
            Ok(_) => return Ok(()),
            Err(rustix::io::Errno::AGAIN) => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "netlink ACK"));
                }
                thread::sleep(
                    poll_delay(poll_attempt, Duration::from_millis(10))
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
                poll_attempt = poll_attempt.saturating_add(1);
            }
            Err(error) => return Err(io::Error::from(error)),
        }
    }
}

fn link_up(index: u32) -> io::Result<()> {
    let mut message = Vec::new();
    nl_header(&mut message, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 1);
    // struct ifinfomsg { u8 family; u8 pad; u16 type; i32 index;
    // u32 flags; u32 change; }
    message.push(0);
    message.push(0);
    message.extend_from_slice(&0u16.to_ne_bytes());
    message.extend_from_slice(&(index as i32).to_ne_bytes());
    message.extend_from_slice(&1u32.to_ne_bytes()); // IFF_UP
    message.extend_from_slice(&1u32.to_ne_bytes()); // change mask
    netlink_request(&nl_finish(message))
}

fn addr_add(index: u32, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let mut message = Vec::new();
    nl_header(
        &mut message,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        2,
    );
    // struct ifaddrmsg { u8 family; u8 prefixlen; u8 flags; u8 scope;
    // u32 index; }
    message.push(2); // AF_INET
    message.push(prefix);
    message.push(0);
    message.push(0); // RT_SCOPE_UNIVERSE
    message.extend_from_slice(&index.to_ne_bytes());
    nl_attr(&mut message, 2, &addr.octets())?; // IFA_LOCAL
    nl_attr(&mut message, 1, &addr.octets())?; // IFA_ADDRESS
    netlink_request(&nl_finish(message))
}

fn addr_del(index: u32, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let mut message = Vec::new();
    nl_header(&mut message, 21, NLM_F_REQUEST | NLM_F_ACK, 4); // RTM_DELADDR
    message.push(2);
    message.push(prefix);
    message.push(0);
    message.push(0);
    message.extend_from_slice(&index.to_ne_bytes());
    nl_attr(&mut message, 2, &addr.octets())?;
    nl_attr(&mut message, 1, &addr.octets())?;
    netlink_request(&nl_finish(message))
}

/// Temporary host route so the DHCP limited broadcast has a device
/// route before any address/default route exists.
fn route_broadcast(index: u32, add: bool) -> io::Result<()> {
    let mut message = Vec::new();
    let kind = if add { RTM_NEWROUTE } else { 25 }; // RTM_DELROUTE
    nl_header(
        &mut message,
        kind,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        5,
    );
    message.extend_from_slice(&[2, 32, 0, 0, 254, 3, 253, 1]);
    message.extend_from_slice(&0u32.to_ne_bytes());
    nl_attr(&mut message, 1, &Ipv4Addr::BROADCAST.octets())?; // RTA_DST
    nl_attr(&mut message, 4, &index.to_ne_bytes())?; // RTA_OIF
    netlink_request(&nl_finish(message))
}

fn route_default(index: u32, gateway: Ipv4Addr) -> io::Result<()> {
    let mut message = Vec::new();
    nl_header(
        &mut message,
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        3,
    );
    // struct rtmsg { u8 family; u8 dst_len; u8 src_len; u8 tos;
    // u8 table; u8 protocol; u8 scope; u8 type; u32 flags; }
    message.extend_from_slice(&[2, 0, 0, 0, 254, 3, 0, 1]);
    message.extend_from_slice(&0u32.to_ne_bytes());
    nl_attr(&mut message, 5, &gateway.octets())?; // RTA_GATEWAY
    nl_attr(&mut message, 4, &index.to_ne_bytes())?; // RTA_OIF
    netlink_request(&nl_finish(message))
}

fn write_resolv_conf(dns: &[Ipv4Addr]) {
    if dns.is_empty() {
        return;
    }
    let mut text = String::from("# Written by oxidation-init (Pure)\n");
    for server in dns {
        text.push_str(&format!("nameserver {server}\n"));
    }
    // The persistent root is read-only: /etc/resolv.conf is a
    // symlink to /run/oxidation/resolv.conf in the rootfs, and we
    // write the tmpfs target directly so a plain file there (old
    // rootfs) still works via the fallback.
    let _ = fs::create_dir_all("/run/oxidation");
    match fs::write("/run/oxidation/resolv.conf", &text)
        .or_else(|_| fs::write("/etc/resolv.conf", &text))
    {
        Ok(()) => log(&format!("resolv.conf: {} nameserver(s)", dns.len())),
        Err(error) => log(&format!("resolv.conf write failed: {error}")),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Lease {
    addr: Ipv4Addr,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
}

/// An address a DHCP server may legitimately hand out or point at:
/// not unspecified, loopback, link-local, multicast, or broadcast.
/// A hostile/buggy server offering one of those must not become
/// the host address, gateway, or a nameserver.
fn usable_dhcp_ipv4(addr: Ipv4Addr) -> bool {
    !addr.is_unspecified()
        && !addr.is_loopback()
        && !addr.is_link_local()
        && !addr.is_multicast()
        && !addr.is_broadcast()
}

/// Parse one DHCP reply with the same strictness as the production
/// client in oxidation-net: BOOTREPLY, Ethernet chaddr matching our
/// MAC, magic cookie, our xid, first occurrence of each option
/// wins (a duplicate is a parser-smuggling vector), a truncated
/// option rejects the packet instead of being silently dropped,
/// the message type is exactly one byte, and yiaddr must be a
/// usable host address. Anything else is not our reply.
fn parse_dhcp_reply(
    packet: &[u8],
    xid: u32,
    mac: [u8; 6],
) -> Option<(u8, Ipv4Addr, BTreeMap<u8, Vec<u8>>)> {
    if packet.len() < 240
        || packet[0] != 2 // BOOTREPLY
        || packet[1] != 1 // Ethernet
        || packet[2] != 6 // hlen
        || packet[4..8] != xid.to_be_bytes()
        || packet[28..34] != mac
        || packet[236..240] != [99, 130, 83, 99]
    {
        return None;
    }
    let yiaddr = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if !usable_dhcp_ipv4(yiaddr) {
        return None;
    }
    let mut options = BTreeMap::new();
    let mut at = 240;
    while at < packet.len() {
        let code = packet[at];
        if code == 255 {
            break;
        }
        if code == 0 {
            at += 1;
            continue;
        }
        let length = *packet.get(at + 1)? as usize;
        let value = packet.get(at + 2..at + 2 + length)?;
        options.entry(code).or_insert_with(|| value.to_vec());
        at += 2 + length;
    }
    let message_type = match options.get(&53).map(Vec::as_slice) {
        Some([kind]) => *kind,
        _ => return None,
    };
    Some((message_type, yiaddr, options))
}

/// Build the lease from an ACK's options. A subnet mask that is
/// present must be a contiguous mask (counting set bits in
/// 255.0.255.0 would invent a /16 the server never offered);
/// absent keeps the documented /24. Gateway/DNS entries that are
/// not usable addresses are dropped, never applied.
fn lease_from_reply(addr: Ipv4Addr, options: &BTreeMap<u8, Vec<u8>>) -> Option<Lease> {
    let prefix = match options.get(&1) {
        None => 24,
        Some(value) => {
            let bytes: [u8; 4] = value.as_slice().try_into().ok()?;
            let mask = u32::from_be_bytes(bytes);
            let prefix = mask.leading_ones();
            let expected = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            if mask != expected {
                return None;
            }
            u8::try_from(prefix).ok()?
        }
    };
    let gateway = options
        .get(&3)
        .filter(|value| !value.is_empty() && value.len().is_multiple_of(4))
        .map(|value| Ipv4Addr::new(value[0], value[1], value[2], value[3]))
        .filter(|addr| usable_dhcp_ipv4(*addr));
    let dns = options
        .get(&6)
        .filter(|value| value.len().is_multiple_of(4))
        .map(|value| {
            value
                .as_chunks::<4>()
                .0
                .iter()
                .map(|chunk| Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]))
                .filter(|addr| {
                    !addr.is_unspecified() && !addr.is_multicast() && !addr.is_broadcast()
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Lease {
        addr,
        prefix,
        gateway,
        dns,
    })
}

/// Wait for the wanted DHCP reply until `timeout` expires, ignoring
/// packets that are not ours. Broadcast DHCP traffic for other
/// clients is normal on a shared segment; a single stray packet
/// must not end the attempt and drop the host to the static
/// fallback while our OFFER/ACK is still in flight. A NAK while
/// waiting for the ACK fails fast (RFC 2131: the lease is void).
fn wait_dhcp_reply(
    socket: &UdpSocket,
    xid: u32,
    mac: [u8; 6],
    want: u8,
    timeout: Duration,
) -> Option<(Ipv4Addr, BTreeMap<u8, Vec<u8>>)> {
    let deadline = Instant::now() + timeout;
    let mut buffer = [0u8; 1500];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        socket.set_read_timeout(Some(remaining)).ok()?;
        let (received, _) = socket.recv_from(&mut buffer).ok()?;
        let Some((kind, addr, options)) = parse_dhcp_reply(&buffer[..received], xid, mac)
        else {
            continue;
        };
        if kind == want {
            return Some((addr, options));
        }
        if want == 5 && kind == 6 {
            return None;
        }
    }
}

/// Minimal one-shot DHCPv4 client (DISCOVER/OFFER/REQUEST/ACK over
/// UDP broadcast). No renewal; a NAK voids the attempt: track B
/// owns the production client. Returns `None` on timeout so the
/// caller can apply the documented static fallback.
fn dhcp_once(interface: &str, index: u32, timeout: Duration) -> Option<Lease> {
    let mac = mac_address(interface)?;
    let xid = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u32)
        .unwrap_or(0x4f58_4944))
        ^ std::process::id();
    // A UDP broadcast from an address-less interface has no route.
    // A temporary link-local address gives the DISCOVER a source and
    // a device route; it is removed whatever the outcome. (A raw
    // AF_PACKET client is the production answer; track B owns it.
    // rustix has no sockaddr_ll, and unsafe is denied here.)
    let temporary = Ipv4Addr::new(169, 254, 1, 1);
    let _ = addr_add(index, temporary, 16);
    let _ = route_broadcast(index, true);
    let lease = dhcp_exchange(interface, timeout, mac, xid);
    let _ = route_broadcast(index, false);
    let _ = addr_del(index, temporary, 16);
    lease
}

fn dhcp_exchange(interface: &str, timeout: Duration, mac: [u8; 6], xid: u32) -> Option<Lease> {
    let _ = interface;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 68)).ok()?;
    socket.set_broadcast(true).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;

    let build = |message_type: u8, requested: Option<Ipv4Addr>, server: Option<Ipv4Addr>| {
        let mut packet = vec![0u8; 300];
        packet[0] = 1; // BOOTREQUEST
        packet[1] = 1; // Ethernet
        packet[2] = 6; // hlen
        packet[4..8].copy_from_slice(&xid.to_be_bytes());
        packet[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
        packet[28..34].copy_from_slice(&mac);
        packet[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
        let mut at = 240;
        let mut option = |packet: &mut Vec<u8>, code: u8, payload: &[u8]| {
            packet[at] = code;
            packet[at + 1] = payload.len() as u8;
            packet[at + 2..at + 2 + payload.len()].copy_from_slice(payload);
            at += 2 + payload.len();
        };
        option(&mut packet, 53, &[message_type]);
        option(
            &mut packet,
            61,
            &[1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]],
        );
        if let Some(requested) = requested {
            option(&mut packet, 50, &requested.octets());
        }
        if let Some(server) = server {
            option(&mut packet, 54, &server.octets());
        }
        option(&mut packet, 55, &[1, 3, 6, 51]);
        packet[at] = 255;
        packet.truncate(at + 1);
        packet
    };

    let broadcast = (Ipv4Addr::BROADCAST, 67);
    socket.send_to(&build(1, None, None), broadcast).ok()?;
    let (offered, options) = wait_dhcp_reply(&socket, xid, mac, 2, timeout)?;
    let server = options
        .get(&54)
        .filter(|value| value.len() == 4)
        .map(|value| Ipv4Addr::new(value[0], value[1], value[2], value[3]))
        .filter(|addr| usable_dhcp_ipv4(*addr));
    socket
        .send_to(&build(3, Some(offered), server), broadcast)
        .ok()?;
    let (addr, options) = wait_dhcp_reply(&socket, xid, mac, 5, timeout)?;
    lease_from_reply(addr, &options)
}

fn parse_on_off(key: &str, value: &str) -> Result<bool, String> {
    match value {
        "on" | "yes" | "true" | "1" => Ok(true),
        "off" | "no" | "false" | "0" => Ok(false),
        other => Err(format!("pure.conf: {key} must be on/off, got {other:?}")),
    }
}

/// Hostname validation for `hostname=` / `ox.hostname=`: DNS
/// labels, lowercase, no leading/trailing hyphen, FQDN allowed.
/// Mirrors `oxidation_pure::seed::valid_hostname` (the seed,
/// NoCloud and wizard check) exactly; PID 1 does not depend on
/// oxidation-pure, so the check is duplicated here rather than
/// pulling that crate into the init binary. Keep the two in step.
fn valid_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

fn valid_admin_user(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name != "root"
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// ext4 volume label from the superblock (offset 1024, label at
/// +0x78, 16 bytes). Lets PID 1 verify it is mounting the Pure var
/// partition, not whatever p4 happens to be on an attached disk,
/// without udev or blkid.
fn ext4_label(device: &Path) -> Option<String> {
    crate::devmgr::ext4_label(device)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VarOutcome {
    /// Persistent var mounted from this device.
    Mounted(String),
    /// No var partition; identity lives in RAM this boot only.
    Ephemeral(String),
    /// Var was required (installed disk) and could not be mounted.
    Failed(String),
}

fn var_candidates(config: &PureConfig) -> Vec<String> {
    if config.var_device == "auto" {
        [
            "/dev/vda4",
            "/dev/sda4",
            "/dev/nvme0n1p4",
            "/dev/mmcblk0p4",
            "/dev/xvda4",
            "/dev/vdb4",
            "/dev/sdb4",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    } else {
        vec![config.var_device.clone()]
    }
}

/// Mount ext4 with a SELinux defcontext so unlabeled files get
/// the Pure type for this partition (slot root = rootfs_t, var
/// = var_t) instead of the ext4 fs_t default, which no domain
/// may execute (2026-12-25 alpha installed-disk proof: stage 2
/// exec denied under enforcing). Files with real xattr labels
/// keep them; crown jewels are relabelled/transitions as
/// before. If the policy is not loaded (permissive fallback)
/// the kernel rejects the context, so retry without it.
fn mount_ext4_defcontext(
    device: &str,
    target: &str,
    flags: rustix::mount::MountFlags,
    defcontext_type: &str,
) -> Result<(), rustix::io::Errno> {
    let data = std::ffi::CString::new(format!("defcontext=system_u:object_r:{defcontext_type}"))
        .expect("static defcontext");
    match rustix::mount::mount(device, target, "ext4", flags, Some(data.as_c_str())) {
        Ok(()) => Ok(()),
        Err(_) => rustix::mount::mount(device, target, "ext4", flags, None::<&std::ffi::CStr>),
    }
}

/// Mount the persistent var partition at /var and, on installed
/// disks, the slot root read-only at /sysroot for verification.
/// Decision for the persistent-var search, split out so the
/// bare-metal cases are unit-tested without real disks:
/// `candidates` is (device, ext4 label if readable) for every
/// candidate device that exists. A foreign partition 4 (Windows
/// recovery, another distro) must not fail-close a live boot:
/// only an installed disk (`oxidation.slot=` on the cmdline,
/// which sets `var_required`) treats a missing/mislabelled var
/// as fatal. A labelled var later in the list wins over a
/// foreign device earlier in it.
#[derive(Debug, PartialEq, Eq)]
enum VarChoice {
    Mount(String),
    Ephemeral(String),
    Failed(String),
}

fn choose_var_device(candidates: &[(String, Option<String>)], var_required: bool) -> VarChoice {
    for (device, label) in candidates {
        if label.as_deref() == Some("oxidation-var") {
            return VarChoice::Mount(device.clone());
        }
    }
    let detail = if candidates.is_empty() {
        "no var partition device found".to_string()
    } else {
        format!(
            "no oxidation-var partition (saw {})",
            candidates
                .iter()
                .map(|(device, label)| format!("{device} label {label:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    if var_required {
        VarChoice::Failed(format!("{detail} on an installed disk"))
    } else {
        VarChoice::Ephemeral(detail)
    }
}

fn mount_persistent_var(config: &PureConfig) -> (VarOutcome, Option<String>) {
    if config.var_device == "none" {
        return (
            if config.var_required {
                VarOutcome::Failed("var_device=none on an installed disk".into())
            } else {
                VarOutcome::Ephemeral("var_device=none".into())
            },
            None,
        );
    }
    // Wait briefly for block devices to appear after module load;
    // skip the wait entirely when no disk exists (direct-kernel
    // proof boot) so that path stays fast.
    let candidates = var_candidates(config);
    let deadline = Instant::now() + Duration::from_secs(5);
    // Poll until a labelled oxidation-var appears (a foreign
    // partition 4 enumerating first must not end the search),
    // the deadline passes, or no block device exists at all
    // (direct-kernel proof boot stays fast).
    let mut poll_attempt = 0u32;
    let present = loop {
        let present: Vec<(String, Option<String>)> = candidates
            .iter()
            .filter(|c| Path::new(c).exists())
            .map(|c| (c.clone(), ext4_label(Path::new(c))))
            .collect();
        if present
            .iter()
            .any(|(_, label)| label.as_deref() == Some("oxidation-var"))
        {
            break present;
        }
        let any_block = fs::read_dir("/sys/block")
            .map(|entries| {
                entries.flatten().any(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    !name.starts_with("loop") && !name.starts_with("ram")
                })
            })
            .unwrap_or(false);
        if !any_block || Instant::now() >= deadline {
            break present;
        }
        // Adaptive to the old flat 100 ms (see poll_delay): a var
        // partition enumerating just after module load is mounted
        // without sitting out the interval, while a slow USB disk
        // still gets the full 5 s window ending on the deadline.
        // Each check re-reads ext4 labels of present candidates
        // only (open + two small reads); the ramp adds at most
        // ~10 such checks in the first 100 ms.
        thread::sleep(
            poll_delay(poll_attempt, Duration::from_millis(100))
                .min(deadline.saturating_duration_since(Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    };
    let device = match choose_var_device(&present, config.var_required) {
        VarChoice::Mount(device) => device,
        VarChoice::Ephemeral(reason) => return (VarOutcome::Ephemeral(reason), None),
        VarChoice::Failed(reason) => return (VarOutcome::Failed(reason), None),
    };
    let _ = fs::create_dir_all("/var");
    // NOATIME: atime updates are metadata writes on the one
    // writable partition; relatime already limits them, and no
    // Pure component reads atime. This does not weaken data or
    // metadata durability for file contents (journal mode and
    // barriers stay at ext4 defaults) -- it only stops recording
    // access times nobody consumes.
    match mount_ext4_defcontext(
        device.as_str(),
        "/var",
        rustix::mount::MountFlags::NOSUID
            | rustix::mount::MountFlags::NODEV
            | rustix::mount::MountFlags::NOATIME,
        "var_t",
    ) {
        Ok(()) => log(&format!(
            "var: mounted {device} ext4 on /var (nosuid,nodev,noatime)"
        )),
        Err(error) => {
            // A labelled var that will not mount is fatal on an
            // installed disk; on live media it must not
            // fail-close the trial (identity goes ephemeral and
            // the wizard wording already says so).
            return (
                if config.var_required {
                    VarOutcome::Failed(format!("mount {device} on /var: {error}"))
                } else {
                    VarOutcome::Ephemeral(format!("mount {device} on /var failed: {error}"))
                },
                None,
            );
        }
    }
    for dir in ["/var/log", "/var/tmp"] {
        let _ = fs::create_dir_all(dir);
    }
    let mut root_device_found: Option<String> = None;
    // Slot root verification: the A/B root partition must be the
    // slot the bootloader chose. Mounted read-only; the running
    // userspace switches into it next (see switch_root).
    if let Some(slot) = config.slot {
        let partition = if slot == 'b' { '3' } else { '2' };
        let mut root_device = device.clone();
        root_device.pop();
        root_device.push(partition);
        let expected = if slot == 'b' { "root-b" } else { "root-a" };
        match ext4_label(Path::new(&root_device)).as_deref() {
            Some(label) if label == expected => {
                let _ = fs::create_dir_all("/sysroot");
                match mount_ext4_defcontext(
                    root_device.as_str(),
                    "/sysroot",
                    // No NOSUID on the slot root: /bin/newuidmap and
                    // /bin/newgidmap are setuid helpers, and a nosuid
                    // root mount silently strips their privilege on
                    // exec, breaking rootless compose range mapping
                    // (measured 2026-12-31). The root stays read-only
                    // and nodev; /var keeps nosuid,nodev.
                    rustix::mount::MountFlags::RDONLY
                        | rustix::mount::MountFlags::NODEV
                        | rustix::mount::MountFlags::NOATIME,
                    "rootfs_t",
                ) {
                    Ok(()) => {
                        let release = fs::read_to_string("/sysroot/etc/oxidation/slot-release")
                            .unwrap_or_default();
                        log(&format!(
                            "root: mounted {root_device} ({expected}) ro on /sysroot release={}",
                            release.trim()
                        ));
                        root_device_found = Some(root_device.clone());
                    }
                    Err(error) => {
                        return (
                            VarOutcome::Failed(format!("mount slot root {root_device}: {error}")),
                            None,
                        );
                    }
                }
            }
            other => {
                return (
                    VarOutcome::Failed(format!(
                        "slot root {root_device} label {other:?} is not {expected}"
                    )),
                    None,
                );
            }
        }
    }
    (VarOutcome::Mounted(device), root_device_found)
}

/// SELinux alpha posture (Chris, 2026-12-24/25): try enforcing
/// with a documented permissive fallback. Loads the Pure policy
/// (crate::selinux), flips enforcement, and logs the truth in a
/// machine-readable marker; a load failure falls back to
/// permissive loudly in alpha (beta gate item 5 makes it
/// fail-closed). Relabel of var happens later, once var is
/// mounted; init_t may relabel under enforcing.
fn apply_selinux(config: &PureConfig) -> crate::selinux::Outcome {
    mount_one("selinuxfs", "/sys/fs/selinux", "selinuxfs", None);
    let mode =
        crate::selinux::Mode::parse(&config.selinux).unwrap_or(crate::selinux::Mode::Permissive);
    let outcome = crate::selinux::apply(mode);
    log(&format!(
        "OXIDATION_PURE_SELINUX={} config={} {}",
        outcome.state, config.selinux, outcome.detail
    ));
    outcome
}

/// Relabel the known writable paths (var/run/tmp) from the
/// policy map. No-op without a loaded policy (alpha fallback).
fn relabel_selinux(config: &PureConfig, outcome: &crate::selinux::Outcome, when: &str) {
    if !outcome.transitions_active() {
        return;
    }
    let (labelled, failed, first_error) = crate::selinux::relabel_known_paths(&config.admin_user);
    log(&format!(
        "OXIDATION_PURE_SELINUX_RELABEL when={when} labelled={labelled} failed={failed}{}",
        first_error
            .map(|error| format!(" first_error={error}"))
            .unwrap_or_default()
    ));
}

/// What PID 1 may conclude from the stage marker. Fail closed:
/// anything present but not exactly the legitimate stage-2
/// handoff is `Refused` (stage 1 continues, network services
/// withheld), never silently stage 2 and never silently ignored.
#[derive(Debug, PartialEq, Eq)]
enum StageDecision {
    Stage1,
    Stage2 {
        root_device: String,
        var_device: String,
    },
    Refused(String),
}

fn stage2_handoff_contents(root_device: &str, var_device: &str) -> String {
    format!("root={root_device}\nvar={var_device}\n")
}

/// Device paths stage 1 hands over are the block devices it
/// label-checked and mounted (`/dev/vda2` style). Anything else
/// in the env/handoff pair is forged or corrupt.
fn valid_handoff_device(device: &str) -> bool {
    device.starts_with("/dev/")
        && device.len() > "/dev/".len()
        && device
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
        && !device.contains("..")
}

fn decide_stage(
    pid: u32,
    stage: Option<&str>,
    root_device: Option<&str>,
    var_device: Option<&str>,
    handoff: Option<&str>,
) -> StageDecision {
    let Some(stage) = stage else {
        return StageDecision::Stage1;
    };
    if stage != "2" {
        return StageDecision::Refused(format!(
            "unknown OX_PURE_STAGE value {stage:?}; refusing to guess the stage"
        ));
    }
    if pid != 1 {
        return StageDecision::Refused(format!(
            "OX_PURE_STAGE=2 in a non-PID-1 process (pid {pid}); only PID 1 may be stage 2"
        ));
    }
    let (Some(root_device), Some(var_device)) = (root_device, var_device) else {
        return StageDecision::Refused(
            "OX_PURE_STAGE=2 without OX_PURE_ROOT_DEVICE/OX_PURE_VAR_DEVICE".into(),
        );
    };
    if !valid_handoff_device(root_device) || !valid_handoff_device(var_device) {
        return StageDecision::Refused(format!(
            "OX_PURE_STAGE=2 with implausible root/var devices {root_device:?}/{var_device:?}"
        ));
    }
    // The env trio is forgeable via the kernel cmdline; the
    // root-only handoff file stage 1 left on the moved /run is
    // the actual proof, and it must name the same devices.
    if handoff != Some(stage2_handoff_contents(root_device, var_device).as_str()) {
        return StageDecision::Refused(
            "OX_PURE_STAGE=2 without a matching stage-1 handoff on /run;              treating the marker as forged (cmdline-fed env is not proof)"
                .into(),
        );
    }
    StageDecision::Stage2 {
        root_device: root_device.to_owned(),
        var_device: var_device.to_owned(),
    }
}

/// Write the one-shot handoff stage 2 will require. `create_new`
/// after unlink so a pre-planted symlink at the path is never
/// followed; mode 0600 root-only from creation.
fn write_stage2_handoff(root_device: &str, var_device: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    fs::create_dir_all("/run/oxidation").map_err(|e| format!("mkdir /run/oxidation: {e}"))?;
    let _ = fs::remove_file(STAGE2_HANDOFF_PATH);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(STAGE2_HANDOFF_PATH)
        .map_err(|e| format!("create {STAGE2_HANDOFF_PATH}: {e}"))?;
    file.write_all(stage2_handoff_contents(root_device, var_device).as_bytes())
        .map_err(|e| format!("write {STAGE2_HANDOFF_PATH}: {e}"))
}

/// switch_root into the verified slot root at /sysroot. On success
/// this execs stage 2 PID 1 and never returns. On failure before
/// the chroot, moved mounts are rolled back and the caller fails
/// closed with the console as rescue. The initramfs contents are
/// deleted before the chroot (that is what frees the RAM; the
/// running stage-1 binary's inode survives deletion until exec).
fn switch_root(
    config: &PureConfig,
    var_device: &str,
    root_device: &str,
) -> Result<std::convert::Infallible, String> {
    use std::os::unix::process::CommandExt as _;
    // Verify the new root can actually run PID 1 before touching
    // any mount: init binary, parseable config, slot release.
    let new_init = Path::new("/sysroot/bin/oxidation-init");
    if !new_init.is_file() {
        return Err("/sysroot/bin/oxidation-init missing; refusing switch_root".into());
    }
    let new_config = fs::read_to_string("/sysroot/etc/oxidation/pure.conf")
        .map_err(|e| format!("read /sysroot pure.conf: {e}"))?;
    PureConfig::parse(&new_config).map_err(|e| format!("sysroot pure.conf invalid: {e}"))?;
    let release = fs::read_to_string("/sysroot/etc/oxidation/slot-release").unwrap_or_default();
    if release.trim().is_empty() {
        return Err("/sysroot slot-release missing/empty; refusing switch_root".into());
    }
    for dir in ["var", "dev", "proc", "sys", "run", "tmp"] {
        let target = format!("/sysroot/{dir}");
        if !Path::new(&target).is_dir() {
            return Err(format!("{target} mountpoint missing in slot root"));
        }
    }
    // Proof for stage 2, left on the /run tmpfs that is about
    // to be moved into the slot root. Written before any mount
    // moves so a failure here aborts cleanly in stage 1; the
    // caller deletes it if the switch then fails.
    write_stage2_handoff(root_device, var_device)?;
    // Private propagation so moves do not leak back to peers.
    let _ = rustix::mount::mount_change("/", rustix::mount::MountPropagationFlags::PRIVATE);
    let moves: [(&str, &str); 6] = [
        ("/var", "/sysroot/var"),
        ("/dev", "/sysroot/dev"),
        ("/proc", "/sysroot/proc"),
        ("/sys", "/sysroot/sys"),
        ("/run", "/sysroot/run"),
        ("/tmp", "/sysroot/tmp"),
    ];
    let mut moved: Vec<(&str, &str)> = Vec::new();
    for (source, target) in moves {
        match rustix::mount::mount_move(source, target) {
            Ok(()) => moved.push((source, target)),
            Err(error) => {
                // Roll back in reverse so stage 1 keeps a working
                // /var, /dev, /proc for the rescue console.
                for (source, target) in moved.into_iter().rev() {
                    let _ = rustix::mount::mount_move(target, source);
                }
                return Err(format!("move {source} -> {target}: {error}"));
            }
        }
    }
    log(&format!(
        "OXIDATION_PURE_SWITCH_ROOT root={root_device} var={var_device} slot={} release={} stage=1->2",
        config.slot.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
        release.trim()
    ));
    // Free the initramfs: delete everything except the new root
    // and the mountpoints whose mounts moved into it.
    if let Ok(entries) = fs::read_dir("/") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(
                name.as_str(),
                "sysroot" | "var" | "dev" | "proc" | "sys" | "run" | "tmp"
            ) {
                continue;
            }
            let path = entry.path();
            if path.is_dir() && !path.is_symlink() {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
    rustix::fs::sync();
    env::set_current_dir("/sysroot").map_err(|e| format!("chdir /sysroot: {e}"))?;
    // Move the slot root onto / and chroot(".") instead of
    // chroot("/sysroot"): a process whose fs root differs from its
    // mount-namespace root is chrooted, and the kernel refuses
    // unshare(CLONE_NEWUSER) with EPERM for every descendant, which
    // broke rootless compose for uid 1000 system-wide (measured
    // 2026-12-31; chroot("/") succeeds, chroot(subdir) EPERMs).
    // After MS_MOVE the slot root IS the mount-namespace root, so
    // chroot(".") leaves fs root == mount root and user namespaces
    // work. This is the util-linux switch_root sequence.
    rustix::mount::mount_move(".", "/").map_err(|e| format!("move slot root onto /: {e}"))?;
    rustix::process::chroot(".").map_err(|e| format!("chroot . after move: {e}"))?;
    env::set_current_dir("/").map_err(|e| format!("chdir / after switch_root: {e}"))?;
    // Point of no return: exec stage 2 from the persistent root.
    let error = Command::new("/bin/oxidation-init")
        .arg("--pure")
        .env("OX_PURE_STAGE", "2")
        .env("OX_PURE_ROOT_DEVICE", root_device)
        .env("OX_PURE_VAR_DEVICE", var_device)
        .exec();
    Err(format!("exec stage2 /bin/oxidation-init: {error}"))
}

/// Run a boot oneshot, mirroring its output to the console log.
/// Returns true only on exit 0. With a loaded SELinux policy the
/// oneshot transitions to its domain through the exec launcher
/// trampoline; without one (alpha permissive fallback) it runs
/// in init_t and the boot marker already said so.
/// Whether var already carries a first credential, mirroring
/// oxidation-pure-firstboot's `identity_exists` closely enough to
/// decide if seed discovery will run at all: admin authorized_keys
/// (configured or recorded admin name) or a console shadow. Only
/// used to skip the seed-label wait on configured machines, so a
/// false positive here would skip the wait, never the seeding
/// itself -- firstboot re-checks identity authoritatively.
fn seed_identity_present(var_dir: &Path, admin_user: &str) -> bool {
    let mut candidates = vec![admin_user.to_owned()];
    if let Ok(recorded) = fs::read_to_string(var_dir.join("lib/oxidation/admin-user")) {
        let recorded = recorded.trim();
        if valid_admin_user(recorded) && recorded != admin_user {
            candidates.push(recorded.to_owned());
        }
    }
    candidates.iter().any(|user| {
        fs::read_to_string(var_dir.join("home").join(user).join(".ssh/authorized_keys"))
            .is_ok_and(|text| !text.trim().is_empty())
    }) || fs::read_to_string(var_dir.join("lib/oxidation/console/shadow"))
        .is_ok_and(|text| !text.trim().is_empty())
}

/// Give seed media a chance to become discoverable before
/// firstboot looks for it. firstboot polls
/// `/dev/disk/by-label/{OXSEED,cidata}` for 5s, but PID 1 only
/// created those links at coldplug and in the main loop (after
/// firstboot): a seed disk that enumerated after the coldplug
/// refresh -- the direct-kernel boot is fast enough for virtio
/// probe to lag it -- stayed invisible for the whole poll and
/// the boot fell through to the console wizard with the seed
/// attached. Drain uevents (loads late drivers) and refresh
/// by-label links over the same 5s window firstboot would have
/// waited anyway, stopping as soon as a seed label appears.
/// Configured machines never reach here (identity check above),
/// so this adds no delay to a normal boot. Returns true when
/// PID 1 owned the wait window: the caller then passes
/// `--seed-wait-secs 0` to firstboot, because firstboot polling
/// the same labels for another 5s after this wait doubled the
/// no-seed first-boot delay to 10s (measured 2026-12-25 phase
/// timing: firstboot phase 10,040 ms on an ephemeral boot,
/// 5s here + 5s in firstboot). One window, owned by PID 1
/// because only PID 1 can refresh the by-label links.
fn wait_for_seed_labels(devmgr: Option<&mut DeviceManager>) -> bool {
    let labels = ["OXSEED", "cidata", "CIDATA"];
    let present = |labels: &[&str]| {
        labels
            .iter()
            .find(|label| Path::new("/dev/disk/by-label").join(label).exists())
            .map(|label| (*label).to_owned())
    };
    if let Some(label) = present(&labels) {
        log(&format!(
            "seed volume label={label} present before firstboot"
        ));
        return true;
    }
    let Some(manager) = devmgr else {
        // No devmgr: PID 1 cannot refresh links, so firstboot
        // keeps its own poll window.
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut poll_attempt = 0u32;
    loop {
        for event in manager.drain_uevents() {
            log(&format!(
                "devmgr: uevent {} subsystem={} devname={} modalias={}",
                event.action,
                event.subsystem,
                event.devname.as_deref().unwrap_or("-"),
                event.modalias.as_deref().unwrap_or("-"),
            ));
        }
        let _ = manager.refresh_by_label(Path::new("/dev"));
        if let Some(label) = present(&labels) {
            log(&format!(
                "seed volume label={label} enumerated during pre-firstboot wait"
            ));
            return true;
        }
        if Instant::now() >= deadline {
            log("no seed volume enumerated before firstboot (wizard/fail-closed decides)");
            return true;
        }
        // Adaptive to the old flat 200 ms (see poll_delay): a seed
        // disk enumerating just after coldplug is seen (and its
        // uevents drained, loading late drivers) without sitting
        // out the interval; the 5 s window still ends on the
        // deadline. The ramp adds at most ~11 drain/refresh scans
        // in the first 200 ms, each over the handful of block
        // devices present this early in boot.
        thread::sleep(
            poll_delay(poll_attempt, Duration::from_millis(200))
                .min(deadline.saturating_duration_since(Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    }
}

fn run_oneshot(
    name: &str,
    program: &str,
    args: &[&str],
    selinux: &crate::selinux::Outcome,
) -> bool {
    let mut command = if selinux.transitions_active() {
        match crate::selinux::service_context(name) {
            Some(context) => {
                let exe =
                    env::current_exe().unwrap_or_else(|_| PathBuf::from("/bin/oxidation-init"));
                let mut command = Command::new(exe);
                command
                    .arg("--selinux-launch")
                    .arg(context)
                    .arg("--")
                    .arg(program);
                command
            }
            None => Command::new(program),
        }
    } else {
        Command::new(program)
    };
    // Cleared like the getty and the services: firstboot and the
    // guard are privileged and read no environment, so nothing
    // cmdline-fed in PID 1's environment may reach them.
    match command
        .args(args)
        .env_clear()
        .env("PATH", "/bin:/usr/bin:/sbin:/usr/sbin")
        .output()
    {
        Ok(output) => {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                log(&format!("{name}: {line}"));
            }
            for line in String::from_utf8_lossy(&output.stderr).lines() {
                log(&format!("{name}: {line}"));
            }
            if output.status.success() {
                true
            } else {
                log(&format!("{name}: exited {}", output.status));
                false
            }
        }
        Err(error) => {
            log(&format!("{name}: cannot run {program}: {error}"));
            false
        }
    }
}

fn service_name(entry: &str) -> &str {
    let head = entry.split(['@', ':', '[']).next().unwrap_or(entry);
    head.trim()
}

/// Readiness is a claim about services, not about PID 1 reaching
/// the end of its boot sequence. A fail-closed boot (switch_root
/// failure, guard failure, no first-boot credential, ...) withholds
/// the network services, and a config with no services starts
/// nothing: neither may print OXIDATION_PURE_READY. The 2.3.0-alpha
/// boot proof saw READY on a guest whose switch_root had failed
/// with zero services and no SSH/web/agent, which is exactly the
/// false signal proof scripts must never be given. Fail-closed
/// boots log OXIDATION_PURE_NOT_READY instead; the healthy path
/// marker is unchanged.
fn boot_ready(fail_closed: Option<&str>, service_count: usize) -> bool {
    fail_closed.is_none() && service_count > 0
}

/// Fail closed: when identity or firewall setup fails, network
/// services do not start. Console/getty is unaffected.
fn fail_closed_services(services: &[String]) -> Vec<String> {
    services
        .iter()
        .filter(|entry| !matches!(service_name(entry), "ssh" | "web" | "agent"))
        .cloned()
        .collect()
}

fn is_wireless(name: &str) -> bool {
    Path::new(&format!("/sys/class/net/{name}/phy80211")).exists()
}

/// Interface choice: an associated wireless interface when
/// `prefer` names one, else the first wired interface (a
/// wireless NIC that never associated must not win DHCP by
/// sort order), else whatever exists.
fn choose_interface(
    names: &[String],
    prefer: Option<&str>,
    wireless: impl Fn(&str) -> bool,
) -> Option<String> {
    if let Some(preferred) = prefer {
        if names.iter().any(|name| name == preferred) {
            return Some(preferred.to_string());
        }
    }
    names
        .iter()
        .find(|name| !wireless(name))
        .or_else(|| names.first())
        .cloned()
}

/// Configure loopback + the chosen interface. Returns true when
/// addressing is settled as configured (DHCP lease obtained, or
/// static/none mode chosen by the operator); false when DHCP
/// fell back to the static address, so a late Wi-Fi association
/// may still earn a real lease.
fn configure_network(config: &PureConfig, prefer: Option<&str>) -> bool {
    if let Some(index) = ifindex("lo") {
        match link_up(index).and_then(|()| addr_add(index, Ipv4Addr::LOCALHOST, 8)) {
            Ok(()) => log("lo up 127.0.0.1/8"),
            Err(error) => log(&format!("loopback setup failed: {error}")),
        }
    }
    if config.ip_mode == IpMode::None {
        log("network: ip_mode=none, loopback only");
        return true;
    }
    let names = interfaces();
    let Some(interface) = choose_interface(&names, prefer, is_wireless) else {
        log("network: no non-loopback interface found (module missing?)");
        return false;
    };
    let interface = &interface;
    let Some(index) = ifindex(interface) else {
        log(&format!("network: no ifindex for {interface}"));
        return false;
    };
    if let Err(error) = link_up(index) {
        log(&format!("network: link up {interface} failed: {error}"));
        return false;
    }
    log(&format!(
        "network: {interface} up (mac {})",
        fs::read_to_string(format!("/sys/class/net/{interface}/address"))
            .map(|text| text.trim().to_owned())
            .unwrap_or_else(|_| "unknown".into())
    ));

    let lease = if config.ip_mode == IpMode::Dhcp {
        match dhcp_once(interface, index, config.dhcp_timeout) {
            Some(lease) => {
                log(&format!(
                    "network: DHCP lease {}/{} via {interface}",
                    lease.addr, lease.prefix
                ));
                Some(lease)
            }
            None => {
                log(&format!(
                    "network: DHCP no answer in {:?}; static fallback {}/{}",
                    config.dhcp_timeout, config.static_addr, config.static_prefix
                ));
                None
            }
        }
    } else {
        None
    };
    let lease_obtained = lease.is_some();
    let (addr, prefix, gateway, dns) = match lease {
        Some(lease) => (
            lease.addr,
            lease.prefix,
            lease.gateway.or(config.gateway),
            if lease.dns.is_empty() {
                config.dns.clone()
            } else {
                lease.dns
            },
        ),
        None => (
            config.static_addr,
            config.static_prefix,
            config.gateway,
            config.dns.clone(),
        ),
    };
    match addr_add(index, addr, prefix) {
        Ok(()) => log(&format!("network: {interface} {addr}/{prefix}")),
        Err(error) => log(&format!("network: addr add failed: {error}")),
    }
    if let Some(gateway) = gateway {
        match route_default(index, gateway) {
            Ok(()) => log(&format!("network: default via {gateway} dev {interface}")),
            Err(error) => log(&format!("network: default route failed: {error}")),
        }
    }
    write_resolv_conf(&dns);
    // Record the address for the shell, web UI, and proof scripts.
    let _ = fs::write("/run/oxidation/address", format!("{addr}\n"));
    // Settled unless DHCP was wanted and only the static
    // fallback answered.
    config.ip_mode != IpMode::Dhcp || lease_obtained
}

// --- Boot-time Wi-Fi (oxidation-wpa boot daemon) ---

/// Restart decision for an exited supplicant: `None` = never
/// restart (exit 0 is the wired-only gate decision; the budget
/// is bounded), `Some(delay)` = restart after the delay.
fn wifi_restart_delay(restarts_done: u32, exit_success: bool) -> Option<Duration> {
    if exit_success || restarts_done >= WIFI_MAX_RESTARTS {
        return None;
    }
    Some(Duration::from_secs(match restarts_done {
        0 => 5,
        1 => 15,
        _ => 45,
    }))
}

/// Whether a fresh association (ready file newly appeared)
/// should trigger DHCP: only in DHCP mode, and only when no
/// lease is settled yet or the settled lease lives on the
/// wireless interface (a reconnect may land on a new lease).
/// A wired lease is never disturbed by Wi-Fi coming and going.
fn wifi_dhcp_needed(
    new_association: bool,
    ip_mode_dhcp: bool,
    lease_settled: bool,
    lease_on_wifi: bool,
) -> bool {
    new_association && ip_mode_dhcp && (!lease_settled || lease_on_wifi)
}

/// Parse the supplicant ready file (`iface=` line; the SSID is
/// for humans and is not needed here).
fn wifi_ready_iface(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        line.strip_prefix("iface=")
            .map(str::trim)
            .filter(|iface| !iface.is_empty())
            .map(str::to_string)
    })
}

struct WifiBoot {
    child: Option<Child>,
    restarts: u32,
    restart_at: Option<Instant>,
    /// Ready file currently present (association up). A
    /// false->true transition is a new association.
    ready_present: bool,
    lease_settled: bool,
    lease_on_wifi: bool,
}

impl WifiBoot {
    fn inactive() -> Self {
        Self {
            child: None,
            restarts: 0,
            restart_at: None,
            ready_present: false,
            lease_settled: false,
            lease_on_wifi: false,
        }
    }
}

fn spawn_wifi_boot(selinux: &crate::selinux::Outcome) -> io::Result<Child> {
    let mut command = if selinux.transitions_active() {
        match crate::selinux::service_context("wpa") {
            Some(context) => {
                let exe =
                    env::current_exe().unwrap_or_else(|_| PathBuf::from("/bin/oxidation-init"));
                let mut command = Command::new(exe);
                command
                    .arg("--selinux-launch")
                    .arg(context)
                    .arg("--")
                    .arg("/bin/oxidation-wpa");
                command
            }
            None => Command::new("/bin/oxidation-wpa"),
        }
    } else {
        Command::new("/bin/oxidation-wpa")
    };
    let mut child = command
        .args([
            "boot",
            "--wifi-config",
            WIFI_CONF_PATH,
            "--ready-file",
            WIFI_READY_PATH,
        ])
        // Cleared like the getty and the services: the
        // supplicant takes its config path from argv and reads
        // no environment, so nothing cmdline-fed may reach it.
        .env_clear()
        .env("PATH", "/bin:/usr/bin")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Forward supplicant lines into the PID 1 log. Credentials
    // are never in them (the supplicant never logs the PMK).
    for stream in [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        thread::spawn(move || {
            for line in io::BufReader::new(stream).lines() {
                match line {
                    Ok(line) => log(&format!("wpa: {line}")),
                    Err(_) => break,
                }
            }
        });
    }
    Ok(child)
}

/// Boot gate + first-association wait. Returns the daemon state
/// and, when association completed inside the wait window, the
/// wireless interface DHCP should prefer. Every wired-only
/// outcome is one loud log line and no retry: absent config,
/// group/world-readable config, no wireless interface, Wi-Fi
/// disabled, fail-closed boot, or the supplicant's own gate
/// decision (exit 0). The supplicant re-checks the gate itself;
/// PID 1 checks first so a wired-only machine never spawns it.
fn start_wifi_boot(
    config: &PureConfig,
    selinux: &crate::selinux::Outcome,
    fail_closed: bool,
) -> (WifiBoot, Option<String>) {
    let mut boot = WifiBoot::inactive();
    if !config.wifi {
        log("wifi: disabled by config (wifi=off / ox.wifi=off); wired-only");
        return (boot, None);
    }
    if config.ip_mode == IpMode::None {
        log("wifi: ip_mode=none; wired-only (loopback only)");
        return (boot, None);
    }
    if fail_closed {
        log("wifi: fail-closed boot; supplicant not started, network withheld");
        return (boot, None);
    }
    use std::os::unix::fs::PermissionsExt as _;
    match fs::metadata(WIFI_CONF_PATH) {
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                log(&format!(
                    "wifi: {WIFI_CONF_PATH} mode {mode:04o} is group/world accessible; refusing, wired-only (chmod 600)"
                ));
                return (boot, None);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            log("wifi: no wifi.conf provisioned; wired-only");
            return (boot, None);
        }
        Err(error) => {
            log(&format!(
                "wifi: cannot stat {WIFI_CONF_PATH}: {error}; wired-only"
            ));
            return (boot, None);
        }
    }
    let wireless: Vec<String> = interfaces()
        .into_iter()
        .filter(|name| is_wireless(name))
        .collect();
    if wireless.is_empty() {
        log("wifi: wifi.conf provisioned but no wireless interface present; wired-only");
        return (boot, None);
    }
    let _ = fs::remove_file(WIFI_READY_PATH);
    match spawn_wifi_boot(selinux) {
        Ok(child) => boot.child = Some(child),
        Err(error) => {
            log(&format!(
                "wifi: cannot spawn /bin/oxidation-wpa boot: {error}; wired-only"
            ));
            return (boot, None);
        }
    }
    log(&format!(
        "wifi: supplicant starting on {} (waiting up to {:?} for association before DHCP)",
        wireless.join(","),
        WIFI_BOOT_WAIT
    ));
    let deadline = Instant::now() + WIFI_BOOT_WAIT;
    let mut poll_attempt = 0u32;
    loop {
        if let Ok(text) = fs::read_to_string(WIFI_READY_PATH) {
            if let Some(iface) = wifi_ready_iface(&text) {
                boot.ready_present = true;
                log(&format!("wifi: associated on {iface}; DHCP on wireless"));
                return (boot, Some(iface));
            }
        }
        if let Some(child) = boot.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    boot.child = None;
                    if status.success() {
                        log("wifi: supplicant decided wired-only; continuing wired");
                    } else {
                        log(&format!(
                            "wifi: supplicant exited {status} during boot wait; continuing wired"
                        ));
                        if let Some(delay) = wifi_restart_delay(boot.restarts, false) {
                            boot.restart_at = Some(Instant::now() + delay);
                        }
                    }
                    return (boot, None);
                }
                Ok(None) => {}
                Err(_) => {
                    boot.child = None;
                    return (boot, None);
                }
            }
        }
        if Instant::now() >= deadline {
            log(
                "wifi: no association within boot wait; DHCP wired now, supplicant keeps retrying in background",
            );
            return (boot, None);
        }
        thread::sleep(
            poll_delay(poll_attempt, Duration::from_millis(100))
                .min(deadline.saturating_duration_since(Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    }
}

/// Main-loop supervision: bounded restart of a dead supplicant,
/// and DHCP on a fresh association when the lease needs it
/// (late first association, or reconnect under a wireless
/// lease). A settled wired lease is left alone.
fn wifi_tick(boot: &mut WifiBoot, config: &PureConfig, selinux: &crate::selinux::Outcome) {
    if let Some(child) = boot.child.as_mut() {
        match child.try_wait() {
            Ok(Some(status)) => {
                boot.child = None;
                boot.ready_present = false;
                match wifi_restart_delay(boot.restarts, status.success()) {
                    Some(delay) => {
                        log(&format!(
                            "wifi: supplicant exited {status}; restart {} of {WIFI_MAX_RESTARTS} in {delay:?}",
                            boot.restarts + 1
                        ));
                        boot.restart_at = Some(Instant::now() + delay);
                    }
                    None => {
                        if status.success() {
                            log("wifi: supplicant decided wired-only; not restarting");
                        } else {
                            log(&format!(
                                "wifi: supplicant exited {status}; restart budget exhausted, wired-only"
                            ));
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(_) => boot.child = None,
        }
    }
    if boot.child.is_none() {
        if let Some(at) = boot.restart_at {
            if Instant::now() >= at {
                boot.restart_at = None;
                boot.restarts += 1;
                let _ = fs::remove_file(WIFI_READY_PATH);
                match spawn_wifi_boot(selinux) {
                    Ok(child) => {
                        log(&format!("wifi: supplicant restarted ({})", boot.restarts));
                        boot.child = Some(child);
                    }
                    Err(error) => {
                        log(&format!("wifi: supplicant respawn failed: {error}"));
                        if let Some(delay) = wifi_restart_delay(boot.restarts, false) {
                            boot.restart_at = Some(Instant::now() + delay);
                        }
                    }
                }
            }
        }
    }
    let ready = fs::read_to_string(WIFI_READY_PATH)
        .ok()
        .and_then(|text| wifi_ready_iface(&text));
    let new_association = ready.is_some() && !boot.ready_present;
    boot.ready_present = ready.is_some();
    if wifi_dhcp_needed(
        new_association,
        config.ip_mode == IpMode::Dhcp,
        boot.lease_settled,
        boot.lease_on_wifi,
    ) {
        if let Some(iface) = ready {
            log(&format!(
                "wifi: association on {iface}; running DHCP on wireless"
            ));
            boot.lease_settled = configure_network(config, Some(&iface));
            boot.lease_on_wifi = true;
        }
    }
}

/// Resolve a bare service `argv[0]` (no path separator)
/// against the pinned service search path (`/bin`, `/usr/bin` —
/// the `PATH` every Pure service is spawned with) and rewrite
/// it to the absolute path found, so PID 1 never resolves a
/// service program through its own inherited environment.
/// Absolute and relative-with-separator programs are the
/// root-authored `pure.conf` author's explicit choice and are
/// left as given; a bare name found nowhere is also left as
/// given, so the failure stays a per-service spawn error
/// instead of failing the whole boot. Shipped service lines
/// already use absolute paths; this only removes the implicit
/// PATH dependence for bare ones. `exists` is the test seam.
fn resolve_service_program(argv: &mut [String], exists: impl Fn(&Path) -> bool) {
    let Some(program) = argv.first_mut() else {
        return;
    };
    if program.contains('/') {
        return;
    }
    if let Some(found) = ["/bin", "/usr/bin"]
        .iter()
        .map(|dir| Path::new(dir).join(&*program))
        .find(|candidate| exists(candidate))
    {
        *program = found.to_string_lossy().into_owned();
    }
}

fn build_services(
    config: &PureConfig,
    selinux: &crate::selinux::Outcome,
) -> Result<Vec<spec::ServiceSpec>, String> {
    let mut services = Vec::new();
    for entry in &config.services {
        // `name@uid:gid:argv...` drops privileges; plain entries go
        // through the shared spec parser unchanged.
        if let Some((head, rest)) = entry.split_once('@') {
            if !head.contains(':') && !head.contains('[') {
                let mut parts = rest.splitn(3, ':');
                let (Some(uid), Some(gid), Some(argv)) = (parts.next(), parts.next(), parts.next())
                else {
                    return Err(format!(
                        "pure service {entry:?}: expected name@uid:gid:argv"
                    ));
                };
                let mut parsed = spec::parse(&format!("{head}:{argv}"))?;
                for service in &mut parsed {
                    service.user = Some(
                        uid.parse()
                            .map_err(|_| format!("pure service {entry:?}: bad uid"))?,
                    );
                    service.group = Some(
                        gid.parse()
                            .map_err(|_| format!("pure service {entry:?}: bad gid"))?,
                    );
                    service.environment.set("HOME".into(), "/root".into());
                    service
                        .environment
                        .set("PATH".into(), "/bin:/usr/bin".into());
                }
                services.extend(parsed);
                continue;
            }
        }
        let mut parsed = spec::parse(entry)?;
        for service in &mut parsed {
            service.environment.set("HOME".into(), "/root".into());
            service
                .environment
                .set("PATH".into(), "/bin:/usr/bin".into());
        }
        services.extend(parsed);
    }
    // Every Pure service spawns with a cleared environment plus
    // an explicit allowlist (HOME/PATH set above, any env_file=
    // assignments, and the supervisor protocol variables),
    // mirroring spawn_getty: PID 1's environment carries
    // kernel-cmdline-fed variables, so inheritance would let the
    // cmdline set service knobs such as OXIDATION_WEB_ALLOW_LAN
    // or OX_AGENT_ADDR. Documented OXIDATION_WEB_*/OX_AGENT_*
    // operator config stays available through argv flags or an
    // env_file= on the service line (for example
    // service=agent[env_file=/var/lib/oxidation/agent.env]:...),
    // never by forwarding PID 1's environment.
    for service in &mut services {
        service.clear_environment = true;
        resolve_service_program(&mut service.argv, |candidate| candidate.is_file());
    }
    // The ssh service is the admin's session entry point: it must
    // live inside the delegated user slice, sibling to the
    // container cgroups, or cgroup v2's common-ancestor migration
    // rule stops the admin session moving containers into the
    // delegated subtree (docs/pure-containers.md). An explicit
    // cgroup_parent= in pure.conf wins over this default.
    for service in &mut services {
        if service.name == "ssh" && service.cgroup_parent.is_none() {
            service.cgroup_parent = Some(format!("user-{}.slice", config.admin_uid));
        }
    }
    if selinux.transitions_active() {
        for service in &mut services {
            match crate::selinux::service_context(&service.name) {
                Some(context) => service.selinux_context = Some(context.into()),
                None => log(&format!(
                    "selinux: service {} has no policy domain; it runs in init_t",
                    service.name
                )),
            }
        }
    }
    Ok(services)
}

/// One getty per console. A console whose device is absent
/// (ttyS0 node with no UART on bare metal) fails to spawn or
/// exits at once; that console backs off to a 30 s retry and
/// logs its spawn failure once, while the other console's
/// getty is unaffected.
struct GettyState {
    console: PathBuf,
    child: Option<Child>,
    respawn_at: Instant,
    started_at: Option<Instant>,
    respawn_delay_secs: u64,
    spawn_failure_logged: bool,
}

fn spawn_getty(
    config: &PureConfig,
    selinux: &crate::selinux::Outcome,
    console: &Path,
) -> io::Result<Child> {
    // O_NONBLOCK|O_NOCTTY on the open: a serial device with no
    // carrier (or no UART behind the node on bare metal) must
    // never block PID 1's main loop in open(). The flag is
    // cleared before spawn so the getty's reads block normally.
    let flags = rustix::fs::OFlags::RDWR
        | rustix::fs::OFlags::NONBLOCK
        | rustix::fs::OFlags::NOCTTY
        | rustix::fs::OFlags::CLOEXEC;
    let console_in = File::from(
        rustix::fs::open(console, flags, rustix::fs::Mode::empty()).map_err(io::Error::from)?,
    );
    if !console_in.is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a TTY", console.display()),
        ));
    }
    rustix::fs::fcntl_setfl(&console_in, rustix::fs::OFlags::empty()).map_err(io::Error::from)?;
    let console_out = console_in.try_clone()?;
    let console_err = console_in.try_clone()?;
    // Session-launch through our own binary so the getty gets its
    // own session (setsid) without any unsafe pre_exec hook, then
    // acquires this console as its controlling tty (--ctty:
    // rustix's safe ioctl_tiocsctty + tcsetpgrp in the launcher,
    // best-effort). Each console has its own getty/session, so
    // VGA and serial each get a controlling tty of their own --
    // unlike the dual-console wizard, which is one process and
    // handles Ctrl-C itself. The ctty and foreground process
    // group survive the exec into the login shell, which is what
    // makes Ctrl-C/Ctrl-Z and brush job control work there. If
    // the kernel refuses (aliased console already another
    // session's ctty, stdin not a tty), the launcher warns on the
    // console and the getty still runs, just without job
    // control on that console.
    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("/init"));
    // The getty program is always oxsh: it is the only component
    // that understands OX_GETTY console authentication. The
    // configured login shell (brush as /bin/sh by default) is
    // exec'd by oxsh only after authentication succeeds and the
    // process has dropped to the admin uid; exec'ing the login
    // shell directly here would hand an unauthenticated root
    // shell to anyone at the console.
    let mut command = Command::new(exe);
    if selinux.transitions_active() {
        // Getty authenticates in getty_t (shadow read, console),
        // then transitions the login shell to admin_t/root_t.
        command
            .arg("--selinux-launch")
            .arg(crate::selinux::GETTY_CONTEXT)
            .arg("--setsid")
            .arg("--ctty");
    } else {
        command.arg("--session-launch").arg("--ctty");
    }
    // The getty is pre-auth and root: it must not inherit
    // PID 1's environment. The kernel passes unknown cmdline
    // parameters to init as environment, so inheritance would
    // let whoever controls the cmdline (or any other PID 1
    // env source) feed variables into the login path -- the
    // class of knob the fixed getty deadlines and fixed
    // shadow path close individually. Clear, then set exactly
    // the allowlist below; the login shell and firstboot
    // rerun exec from this cleaned environment plus their own
    // explicit sets.
    command.env_clear();
    command
        .arg("--")
        .arg("/bin/oxsh")
        .env("OX_GETTY", "1")
        .env("OX_CONSOLE", console)
        .env("OX_LOGIN_SHELL", &config.shell)
        .env("SHELL", &config.shell)
        .env("OX_ADMIN_USER", &config.admin_user)
        .env("OX_ADMIN_UID", config.admin_uid.to_string())
        .env("OX_ADMIN_GID", config.admin_gid.to_string())
        // Same parsed config (pure.conf + cmdline overrides) the
        // boot-time firstboot run got, so a getty rerun of
        // first-boot setup uses the configured per-answer idle
        // limit, not a hardcoded one.
        .env(
            "OX_WIZARD_TIMEOUT_SECS",
            config.firstboot_wizard_timeout_secs.to_string(),
        )
        .env("HOME", format!("/var/home/{}", config.admin_user))
        .env("PATH", "/bin:/usr/bin")
        .env("TERM", "linux");
    // Non-shipped proof builds only: forward the short-deadline
    // override the getty-test-timeout feature reads, so the
    // QEMU timeout proof keeps working despite env_clear. In
    // shipped builds neither the forwarding nor the env name
    // is compiled in, and the builders refuse a binary
    // carrying it.
    #[cfg(feature = "getty-test-timeout")]
    if let Ok(value) = env::var("OX_GETTY_INPUT_TIMEOUT_MS") {
        command.env("OX_GETTY_INPUT_TIMEOUT_MS", value);
    }
    command
        .stdin(Stdio::from(console_in))
        .stdout(Stdio::from(console_out))
        .stderr(Stdio::from(console_err))
        .spawn()
}

fn shutdown(action: &str) -> ! {
    log(&format!("{action}: syncing filesystems"));
    rustix::fs::sync();
    let command = if action == "reboot" {
        rustix::system::RebootCommand::Restart
    } else {
        rustix::system::RebootCommand::PowerOff
    };
    match rustix::system::reboot(command) {
        Ok(()) => loop {
            thread::sleep(Duration::from_secs(3600));
        },
        Err(error) => {
            // Not PID 1 / no permission (host-side test): exit so the
            // caller sees the request was honoured as far as possible.
            log(&format!(
                "{action}: reboot syscall failed: {error}; exiting"
            ));
            std::process::exit(0);
        }
    }
}

/// Host PID 1 entry point (`--pure`, or `/init` in the Pure image).
pub fn run_pure() -> io::Result<()> {
    let boot_start = Instant::now();
    let pid = std::process::id();
    install_panic_hook();
    log(&format!(
        "Oxidation Pure {} Bronze host PID 1 starting (pid {pid})",
        env!("CARGO_PKG_VERSION")
    ));

    let mut config = match fs::read_to_string(PURE_CONFIG_PATH) {
        Ok(text) => PureConfig::parse(&text).unwrap_or_else(|error| {
            eprintln!("oxidation-init[pure]: {error}; using defaults");
            PureConfig::default()
        }),
        Err(_) => PureConfig::default(),
    };
    if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
        config.apply_cmdline(&cmdline);
    }
    set_log_consoles(config.consoles());

    // Stage decision, before mount_pseudo_filesystems covers
    // the moved /run with a fresh tmpfs. The env marker alone
    // proves nothing (kernel cmdline tokens land in init's
    // env); decide_stage requires PID 1 plus the one-shot
    // root-only handoff stage 1 left on /run, consumed here
    // whatever the outcome so it can never be replayed.
    let stage_env = env::var("OX_PURE_STAGE").ok();
    let root_env = env::var("OX_PURE_ROOT_DEVICE").ok();
    let var_env = env::var("OX_PURE_VAR_DEVICE").ok();
    let handoff = fs::read_to_string(STAGE2_HANDOFF_PATH).ok();
    let _ = fs::remove_file(STAGE2_HANDOFF_PATH);
    let stage_decision = decide_stage(
        pid,
        stage_env.as_deref(),
        root_env.as_deref(),
        var_env.as_deref(),
        handoff.as_deref(),
    );
    let stage2 = matches!(stage_decision, StageDecision::Stage2 { .. });
    let mut stage_refusal: Option<String> = None;
    match &stage_decision {
        StageDecision::Stage1 => {
            if handoff.is_some() {
                log("stage handoff present without OX_PURE_STAGE=2; ignoring stale handoff");
            }
        }
        StageDecision::Stage2 { .. } => {}
        StageDecision::Refused(reason) => {
            log(&format!(
                "OXIDATION_PURE_STAGE_REFUSED {reason}; running stage 1, network services withheld unless switch_root reaches a legitimate stage 2"
            ));
            stage_refusal = Some(format!("stage marker refused: {reason}"));
        }
    }
    // Scrub the marker trio so no child or later code path can
    // re-trust it; services/getty/oneshots already env_clear,
    // this keeps PID 1's own environment honest too.
    env::remove_var("OX_PURE_STAGE");
    env::remove_var("OX_PURE_ROOT_DEVICE");
    env::remove_var("OX_PURE_VAR_DEVICE");
    mount_pseudo_filesystems();
    // Re-read config/cmdline now that /proc exists (first read above
    // covers the initramfs case where /etc is already present).
    if let Ok(text) = fs::read_to_string(PURE_CONFIG_PATH) {
        if let Ok(parsed) = PureConfig::parse(&text) {
            config = parsed;
        }
    }
    if let Ok(cmdline) = fs::read_to_string("/proc/cmdline") {
        config.apply_cmdline(&cmdline);
    }
    set_log_consoles(config.consoles());
    log(&format!(
        "consoles: {} (wizard/getty/log on each present TTY)",
        config
            .consoles()
            .iter()
            .map(|device| device.display().to_string())
            .collect::<Vec<_>>()
            .join(",")
    ));

    let selinux = apply_selinux(&config);

    match rustix::system::sethostname(config.hostname.as_bytes()) {
        Ok(()) => log(&format!("hostname {}", config.hostname)),
        Err(error) => log(&format!("sethostname failed: {error}")),
    }
    if let Ok(uname) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        log(&format!("kernel {}", uname.trim()));
    }

    load_modules(&config.modules);
    log(&format!(
        "boot phase=modules elapsed_ms={}",
        boot_start.elapsed().as_millis()
    ));

    // Device manager: coldplug drivers for whatever sysfs already
    // knows about (storage for var/root may arrive here, not only
    // from the static list), stable by-label names, firmware path,
    // and the hotplug socket the main loop drains. Never fatal:
    // devtmpfs + static modules remain the floor.
    let mut devmgr = if config.devmgr {
        let mut manager = DeviceManager::new(config.module_dir.clone());
        let report = manager.coldplug(Path::new("/sys"));
        log(&format!(
            "OXIDATION_PURE_DEVMGR coldplug modaliases={} matched={} loaded={} present={} failed={} alias_rules={}",
            report.modaliases,
            report.matched_modules.join(","),
            report.loaded.join(","),
            report.already_present.join(","),
            if report.failed.len() > 3 {
                format!(
                    "{} (+{} more not shipped)",
                    report.failed[..3].join(";"),
                    report.failed.len() - 3
                )
            } else {
                report.failed.join(";")
            },
            manager.alias_rules(),
        ));
        let links = manager.refresh_by_label(Path::new("/dev"));
        if !links.is_empty() {
            log(&format!(
                "devmgr: by-label {}",
                links
                    .iter()
                    .map(|(label, device)| format!("{label}->{device}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        let firmware = manager.configure_firmware(&config.firmware_dir);
        log(&format!(
            "devmgr: firmware bundle {} at {}",
            if firmware {
                "present"
            } else {
                "absent (optional)"
            },
            config.firmware_dir.display()
        ));
        match manager.open_uevent_socket() {
            Ok(()) => log("devmgr: uevent hotplug socket open"),
            Err(error) => log(&format!(
                "devmgr: uevent socket failed: {error} (coldplug only)"
            )),
        }
        Some(manager)
    } else {
        log("devmgr: disabled by config (ox.devmgr=off); devtmpfs + static modules only");
        None
    };

    log(&format!(
        "boot phase=devmgr elapsed_ms={}",
        boot_start.elapsed().as_millis()
    ));
    // Persistent identity + firewall before networking/services.
    // Stage 2 already runs from the persistent root with var
    // moved in by stage 1; it must not remount either.
    let (var_outcome, root_device) = if let StageDecision::Stage2 {
        root_device,
        var_device,
    } = &stage_decision
    {
        log(&format!(
            "OXIDATION_PURE_SWITCH_ROOT_OK root={root_device} var={var_device} root_persistent=yes stage=2"
        ));
        (
            VarOutcome::Mounted(var_device.clone()),
            Some(root_device.clone()),
        )
    } else {
        mount_persistent_var(&config)
    };
    let mut fail_closed: Option<String> = None;
    match &var_outcome {
        VarOutcome::Mounted(device) => {
            log(&format!("OXIDATION_PURE_VAR_OK device={device} mount=/var"));
        }
        VarOutcome::Ephemeral(reason) => {
            log(&format!(
                "OXIDATION_PURE_VAR_EPHEMERAL {reason}; host identity will not survive reboot"
            ));
        }
        VarOutcome::Failed(reason) => {
            log(&format!("OXIDATION_PURE_VAR_FAIL {reason}"));
            fail_closed = Some(format!("persistent var unavailable: {reason}"));
        }
    }
    // Installed disk, stage 1: switch into the persistent slot
    // root before firstboot/guard/network, so everything after
    // this point runs from the real root, not the initramfs.
    let mut switch_fail_closed: Option<String> = None;
    if !stage2 {
        if let (VarOutcome::Mounted(var_device), Some(root_device)) = (&var_outcome, &root_device) {
            if config.switch_root {
                match switch_root(&config, var_device, root_device) {
                    Ok(never) => match never {},
                    Err(error) => {
                        // No stage 2 will consume it; do not leave
                        // a live handoff lying on /run.
                        let _ = fs::remove_file(STAGE2_HANDOFF_PATH);
                        log(&format!(
                            "OXIDATION_PURE_SWITCH_ROOT_FAIL {error}; staying in initramfs, network services withheld, console is rescue"
                        ));
                        switch_fail_closed = Some(format!("switch_root failed: {error}"));
                    }
                }
            } else {
                log("switch_root: disabled by config (ox.switch_root=off rescue); running from initramfs");
            }
        }
    }
    // Var is mounted (or ephemeral) and switch_root is done:
    // label the writable trees before firstboot creates identity
    // files, so filename transitions stamp the crown jewels.
    log(&format!(
        "boot phase=var-root elapsed_ms={}",
        boot_start.elapsed().as_millis()
    ));
    // Adopt an installer/seed-chosen admin name from var
    // BEFORE relabelling: the relabel map is keyed by admin
    // name, and an installed disk stages home/<chosen> with
    // no SELinux labels (ext4 image staging), so relabelling for the
    // image default would leave the real home var_t and the
    // admin could not write it / SSH could not read
    // authorized_keys under enforcing (hub proof 2026-12-29).
    if let Ok(name) = fs::read_to_string("/var/lib/oxidation/admin-user") {
        let name = name.trim();
        if valid_admin_user(name) && name != config.admin_user {
            log(&format!(
                "admin user {name} (from var, pre-firstboot; image default {})",
                config.admin_user
            ));
            config.admin_user = name.to_string();
        }
    }
    relabel_selinux(&config, &selinux, "pre-firstboot");
    if config.firstboot {
        let uid = config.admin_uid.to_string();
        let gid = config.admin_gid.to_string();
        let wizard_timeout = config.firstboot_wizard_timeout_secs.to_string();
        let wizard_flag = if config.firstboot_wizard {
            "--wizard"
        } else {
            "--no-wizard"
        };
        // Seed volumes (OXSEED/cidata) and the console wizard run
        // inside firstboot, before guard/network/services: a
        // keyless machine either gains its first credential here
        // or stays fail-closed with networking withheld. Refresh
        // by-label links first (see wait_for_seed_labels): a seed
        // disk enumerating after coldplug must not be invisible
        // to firstboot's poll.
        let mut seed_wait_secs = "5";
        if !seed_identity_present(Path::new("/var"), &config.admin_user)
            && wait_for_seed_labels(devmgr.as_mut())
        {
            seed_wait_secs = "0";
        }
        // The wizard is offered on every console (VGA + serial):
        // firstboot mirrors prompts to each present TTY and
        // accepts answers from any of them, so a headless
        // serial operator and a bare-metal operator both see
        // first-boot setup. Timeout/no-input stays fail-closed.
        let mut firstboot_args: Vec<String> = vec![
            "--var".into(),
            "/var".into(),
            "--admin-user".into(),
            config.admin_user.clone(),
            "--admin-uid".into(),
            uid.clone(),
            "--admin-gid".into(),
            gid.clone(),
            wizard_flag.into(),
            "--wizard-timeout-secs".into(),
            wizard_timeout.clone(),
            "--seed-wait-secs".into(),
            seed_wait_secs.into(),
        ];
        if config.install_first {
            firstboot_args.push("--install-first".into());
        }
        for console in config.consoles() {
            firstboot_args.push("--wizard-console".into());
            firstboot_args.push(console.to_string_lossy().into_owned());
        }
        let firstboot_arg_refs: Vec<&str> = firstboot_args.iter().map(String::as_str).collect();
        let ok = run_oneshot(
            "firstboot",
            "/bin/oxidation-pure-firstboot",
            &firstboot_arg_refs,
            &selinux,
        );
        // Crown jewels now exist; fix any label firstboot could
        // not stamp (pre-existing var from a permissive alpha).
        relabel_selinux(&config, &selinux, "post-firstboot");
        if !ok && fail_closed.is_none() {
            fail_closed = Some("first-boot identity failed".into());
        }
        // Adopt a seed/wizard/installer-chosen admin name from
        // var so the getty, shell env and service identity match
        // the credential firstboot just staged.
        if let Ok(name) = fs::read_to_string("/var/lib/oxidation/admin-user") {
            let name = name.trim();
            if valid_admin_user(name) && name != config.admin_user {
                log(&format!(
                    "admin user {name} (from var; image default {})",
                    config.admin_user
                ));
                config.admin_user = name.to_string();
                // Wizard-chosen name: relabel its home tree too.
                relabel_selinux(&config, &selinux, "post-adopt");
            }
        }
        // Adopt seed static network config from var unless the
        // kernel command line already chose an IP mode. The file
        // is pure.conf syntax, parsed by the same parser, so a
        // corrupt file is a loud fail-closed, not a silent DHCP
        // fallback on an address the operator did not choose.
        if !config.ip_from_cmdline {
            if let Ok(text) = fs::read_to_string("/var/lib/oxidation/network.conf") {
                match PureConfig::parse(&text) {
                    Ok(net) => {
                        config.ip_mode = net.ip_mode;
                        config.static_addr = net.static_addr;
                        config.static_prefix = net.static_prefix;
                        config.gateway = net.gateway;
                        config.dns = net.dns;
                        log(&format!(
                            "network config from var: mode={:?} static={}/{}",
                            config.ip_mode, config.static_addr, config.static_prefix
                        ));
                    }
                    Err(error) => {
                        log(&format!(
                            "OXIDATION_PURE_NETWORK_CONF_FAIL {error}; network services withheld"
                        ));
                        if fail_closed.is_none() {
                            fail_closed = Some("seed network config on var is invalid".into());
                        }
                    }
                }
            }
        }
        // Machine identity from var wins over the image default;
        // an explicit cmdline hostname wins over both.
        if !config.hostname_from_cmdline {
            if let Ok(name) = fs::read_to_string("/var/lib/oxidation/hostname") {
                let name = name.trim();
                if !name.is_empty() && rustix::system::sethostname(name.as_bytes()).is_ok() {
                    config.hostname = name.to_string();
                    log(&format!("hostname {name} (from var)"));
                }
            }
        }
    } else {
        log("firstboot: disabled by config");
    }
    if let Err(error) = ensure_admin_account_files(&config) {
        log(&format!(
            "OXIDATION_PURE_ADMIN_ACCOUNT_FAIL {error}; network services withheld"
        ));
        if fail_closed.is_none() {
            fail_closed = Some("admin account materialisation failed".into());
        }
    }
    log(&format!(
        "boot phase=firstboot elapsed_ms={}",
        boot_start.elapsed().as_millis()
    ));
    if config.guard {
        // Default-deny before DHCP: the ruleset explicitly allows
        // DHCP replies (udp 67->68) and SSH (tcp 22).
        let ok = run_oneshot(
            "guard",
            "/bin/oxidation-guard",
            &["apply", "--config", "/etc/oxidation/guard.conf"],
            &selinux,
        );
        if ok {
            log("OXIDATION_GUARD_OK policy=default-deny allow=dhcp,ssh");
        } else if fail_closed.is_none() {
            fail_closed = Some("guard apply failed".into());
        }
    } else {
        log("guard: disabled by config (ox.guard=off rescue path)");
    }
    if fail_closed.is_none() {
        fail_closed = switch_fail_closed;
    }
    // A refused stage marker fails closed too, unless this
    // process already exec'd into a legitimate stage 2 (in
    // which case this stage-1 refusal never reaches here).
    if fail_closed.is_none() {
        fail_closed = stage_refusal;
    }
    if let Some(reason) = &fail_closed {
        log(&format!(
            "OXIDATION_PURE_FAIL_CLOSED {reason}; network services withheld"
        ));
        config.services = fail_closed_services(&config.services);
    }

    if config.unprivileged_ports {
        match fs::write("/proc/sys/net/ipv4/ip_unprivileged_port_start", "0\n") {
            Ok(()) => log(
                "unprivileged port start=0 (admin SSH binds 22; ambient caps are the replacement)",
            ),
            Err(error) => log(&format!("unprivileged port start failed: {error}")),
        }
    }

    // Unprivileged ping for the admin group only: the shipped
    // `ping` (oxidation-net-tools) uses the kernel ICMP datagram
    // socket, which the kernel allows only to groups in
    // net.ipv4.ping_group_range (default "1 0", nobody). No
    // setuid binary and no file capabilities anywhere; the
    // SELinux policy already grants admin_t icmp_socket. Other
    // groups (service accounts, container holders in their own
    // netns) get nothing from this.
    match fs::write(
        "/proc/sys/net/ipv4/ping_group_range",
        format!("{} {}\n", config.admin_gid, config.admin_gid),
    ) {
        Ok(()) => log(&format!(
            "ping_group_range={} {} (admin group may ping unprivileged)",
            config.admin_gid, config.admin_gid
        )),
        Err(error) => log(&format!("ping_group_range failed: {error}")),
    }

    // Shutdown request channel: the authenticated admin (console
    // or SSH; admin is the operator) writes /run/oxidation/shutdown
    // and PID 1 polls it, because a non-root shell can neither
    // write a root-owned /run nor signal PID 1. Directory is
    // root:admin 0770 so only the admin group can ask.
    let _ = fs::remove_file(SHUTDOWN_REQUEST_PATH);
    // A rotation request left over from before a crash/reboot must
    // not fire unattended after boot; the admin re-asks explicitly.
    let _ = fs::remove_file(WEB_TOKEN_ROTATE_REQUEST_PATH);
    let _ = fs::remove_file(WEB_TOKEN_ROTATE_DONE_PATH);
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::os::unix::fs::chown("/run/oxidation", Some(0), Some(config.admin_gid));
        let _ = fs::set_permissions("/run/oxidation", fs::Permissions::from_mode(0o770));
    }

    // Wi-Fi before DHCP: association first, then the existing
    // network path runs DHCP on the wireless interface. Any
    // wired-only gate outcome falls through to wired DHCP.
    let (mut wifi_boot, wifi_iface) = start_wifi_boot(&config, &selinux, fail_closed.is_some());
    wifi_boot.lease_settled = configure_network(&config, wifi_iface.as_deref());
    log(&format!(
        "boot phase=network elapsed_ms={}",
        boot_start.elapsed().as_millis()
    ));
    wifi_boot.lease_on_wifi = wifi_iface.is_some();

    if let Err(error) = become_child_subreaper() {
        log(&format!("child-subreaper setup failed: {error}"));
    }
    let mut catcher = SignalCatcher::new()?;
    // Ctrl-Alt-Del delivers SIGINT to PID 1 instead of rebooting.
    let _ = rustix::system::reboot(rustix::system::RebootCommand::CadOff);

    let services = build_services(&config, &selinux).map_err(io::Error::other)?;
    let names: Vec<String> = services
        .iter()
        .map(|service| service.name.clone())
        .collect();
    let journal = JournalSink::append_file(Path::new(PURE_LOG_PATH)).unwrap_or(JournalSink::Stderr);
    let mut supervisor = Supervisor::new(
        services,
        CgroupManager::default(),
        journal,
        Some(PathBuf::from("/run/oxidation-init")),
    )
    .map_err(io::Error::other)?;
    if let Ok(exe) = env::current_exe() {
        supervisor.set_launcher(exe);
    }
    let _ = supervisor.enable_control_socket(Path::new("/run/oxidation-init/control.sock"));
    // Delegate the admin's cgroup subtree before any service
    // starts: rootless containers (oxctl compose / youki) create
    // their cgroups under it, and the ssh/console session services
    // are placed inside it. Failure is logged, not fatal: the
    // machine still serves ssh/web, compose up fails loudly at
    // cgroup creation instead of silently running unconfined.
    match CgroupManager::default().delegate_user_slice(config.admin_uid, config.admin_gid) {
        Ok(delegation) => {
            log(&format!(
                "OXIDATION_PURE_CGROUP_DELEGATION_OK path={} controllers={}",
                delegation.path.display(),
                delegation.controllers.join(",")
            ));
            for failure in &delegation.failures {
                log(&format!("cgroup delegation: {failure}"));
            }
        }
        Err(error) => log(&format!(
            "OXIDATION_PURE_CGROUP_DELEGATION_FAIL {error}; rootless compose up will fail"
        )),
    }
    supervisor.spawn_all();
    log(&format!("services started: {}", names.join(", ")));
    log(&format!(
        "boot to services in {:?} (PID 1 start to spawn complete)",
        boot_start.elapsed()
    ));
    // Machine-readable readiness marker for proof scripts. Only a
    // boot that actually started its services is ready; a
    // fail-closed boot says so in both the file and the log marker
    // (see boot_ready).
    let ready = boot_ready(fail_closed.as_deref(), names.len());
    let _ = fs::write(
        "/run/oxidation/ready",
        format!(
            "{} pid={pid} services={} var={} guard={} slot={} root={} selinux={}\n",
            if ready { "ready" } else { "not-ready" },
            names.join(","),
            match &var_outcome {
                VarOutcome::Mounted(_) => "persistent",
                VarOutcome::Ephemeral(_) => "ephemeral",
                VarOutcome::Failed(_) => "failed",
            },
            if config.guard { "on" } else { "off" },
            config
                .slot
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into()),
            if stage2 { "persistent" } else { "initramfs" },
            selinux.state,
        ),
    );
    if ready {
        log(&format!("OXIDATION_PURE_READY pid={pid}"));
    } else {
        log(&format!(
            "OXIDATION_PURE_NOT_READY pid={pid} reason={}",
            fail_closed.as_deref().unwrap_or("no services started")
        ));
    }

    let mut gettys: Vec<GettyState> = config
        .consoles()
        .into_iter()
        .map(|console| GettyState {
            console,
            child: None,
            respawn_at: Instant::now(),
            started_at: None,
            respawn_delay_secs: 1,
            spawn_failure_logged: false,
        })
        .collect();
    loop {
        for signal in catcher.poll() {
            match signal {
                Signal::Term | Signal::Quit | Signal::Int => {
                    let requested = fs::read_to_string(SHUTDOWN_REQUEST_PATH)
                        .map(|text| text.trim().to_owned())
                        .unwrap_or_default();
                    let action = if requested == "reboot" || signal != Signal::Term {
                        "reboot"
                    } else {
                        "poweroff"
                    };
                    log(&format!("{signal:?} received; stopping services"));
                    supervisor.stop_all();
                    if let Some(mut child) = wifi_boot.child.take() {
                        let _ = child.kill();
                    }
                    for getty in &mut gettys {
                        if let Some(mut child) = getty.child.take() {
                            let _ = child.kill();
                        }
                    }
                    shutdown(action);
                }
                Signal::Child => {
                    supervisor.reap_orphans();
                }
                other => {
                    supervisor.forward_signal(other);
                }
            }
        }
        if let Ok(requested) = fs::read_to_string(SHUTDOWN_REQUEST_PATH) {
            let action = requested.trim();
            if action == "reboot" || action == "poweroff" {
                log(&format!("shutdown request: {action}; stopping services"));
                supervisor.stop_all();
                if let Some(mut child) = wifi_boot.child.take() {
                    let _ = child.kill();
                }
                for getty in &mut gettys {
                    if let Some(mut child) = getty.child.take() {
                        let _ = child.kill();
                    }
                }
                shutdown(action);
            }
        }
        poll_web_token_rotation(&config, &selinux, &mut supervisor);
        supervisor.tick(Instant::now());
        wifi_tick(&mut wifi_boot, &config, &selinux);

        if let Some(manager) = devmgr.as_mut() {
            for event in manager.drain_uevents() {
                log(&format!(
                    "devmgr: uevent {} subsystem={} devname={} modalias={}",
                    event.action,
                    event.subsystem,
                    event.devname.as_deref().unwrap_or("-"),
                    event.modalias.as_deref().unwrap_or("-"),
                ));
                if event.action == "add" && event.subsystem == "block" {
                    let links = manager.refresh_by_label(Path::new("/dev"));
                    if !links.is_empty() {
                        log(&format!(
                            "devmgr: by-label {}",
                            links
                                .iter()
                                .map(|(label, device)| format!("{label}->{device}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        ));
                    }
                }
            }
        }

        if config.getty {
            for getty in &mut gettys {
                let exited = match getty.child.as_mut() {
                    Some(child) => match child.try_wait() {
                        Ok(Some(status)) => {
                            log(&format!(
                                "console shell on {} exited ({status}); respawning",
                                getty.console.display()
                            ));
                            true
                        }
                        Ok(None) => false,
                        // Reaped by the orphan scanner first.
                        Err(_) => true,
                    },
                    None => false,
                };
                if exited {
                    // A getty that dies at once (dead serial
                    // device) backs off to 30 s instead of
                    // respawn-spamming the log; a long-lived
                    // session resets to the 1 s respawn.
                    let lived = getty
                        .started_at
                        .map(|started| started.elapsed())
                        .unwrap_or_default();
                    if lived >= Duration::from_secs(30) {
                        getty.respawn_delay_secs = 1;
                    }
                    getty.child = None;
                    getty.started_at = None;
                    getty.respawn_at =
                        Instant::now() + Duration::from_secs(getty.respawn_delay_secs);
                    getty.respawn_delay_secs = (getty.respawn_delay_secs * 2).min(30);
                }
                if getty.child.is_none() && Instant::now() >= getty.respawn_at {
                    match spawn_getty(&config, &selinux, &getty.console) {
                        Ok(child) => {
                            // Console session inside the delegated
                            // user slice, like ssh, so compose up
                            // works from the console too
                            // (common-ancestor rule). One cgroup
                            // leaf per console.
                            let parent = format!("user-{}.slice", config.admin_uid);
                            let leaf = format!(
                                "console-{}",
                                getty
                                    .console
                                    .file_name()
                                    .map(|name| name.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| "tty".into())
                            );
                            match CgroupManager::default().place_in(
                                Some(&parent),
                                &leaf,
                                child.id(),
                            ) {
                                crate::cgroup::CgroupOutcome::Placed { .. } => {}
                                crate::cgroup::CgroupOutcome::Skipped { reason } => {
                                    log(&format!("console cgroup placement skipped: {reason}"))
                                }
                            }
                            getty.child = Some(child);
                            getty.started_at = Some(Instant::now());
                            getty.spawn_failure_logged = false;
                        }
                        Err(error) => {
                            if !getty.spawn_failure_logged {
                                log(&format!(
                                    "getty spawn on {} failed: {error}; retrying every 30s",
                                    getty.console.display()
                                ));
                                getty.spawn_failure_logged = true;
                            }
                            getty.respawn_at = Instant::now() + Duration::from_secs(30);
                        }
                    }
                }
            }
        }
        // Same 50 ms tick cadence for control/timers/files, but a
        // signal (shutdown, forward, SIGCHLD reap) wakes PID 1 at
        // once instead of up to 50 ms later.
        catcher.wait_tick(Duration::from_millis(50));
    }
}

/// Generate a fresh web token and atomically replace `path`:
/// temp file in the same directory (0600 from creation), fsync,
/// admin ownership, explicit `web_token_t` relabel when SELinux
/// transitions are active (the temp name does not match the
/// policy's filename transition, so rename alone would install a
/// var_lib_t token the web domain could not read as web_token_t),
/// rename, directory fsync. A symlink at `path` is refused, like
/// firstboot: var is operator-writable storage and PID 1 must not
/// follow a planted link when writing credential material. The
/// token value is never returned, logged or printed.
fn rotate_web_token(
    path: &Path,
    admin_uid: u32,
    admin_gid: u32,
    relabel: bool,
) -> Result<(), String> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to rotate {}: it is a symlink",
                path.display()
            ));
        }
    }
    let parent = path.parent().ok_or("web token path has no parent")?;
    let mut bytes = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|e| format!("read /dev/urandom for web token: {e}"))?;
    if bytes.iter().all(|b| *b == 0) {
        return Err("/dev/urandom returned zero bytes; refusing web token".into());
    }
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = parent.join(format!(".web-token.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let install = (|| -> Result<(), String> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        file.write_all(format!("{token}\n").as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        drop(file);
        // Ownership like firstboot: enforced as root, skipped only
        // where chown is impossible (host-side tests/staging).
        match std::os::unix::fs::chown(&tmp, Some(admin_uid), Some(admin_gid)) {
            Ok(()) => {}
            Err(e) if !running_as_root() => {
                let _ = e;
            }
            Err(e) => {
                return Err(format!(
                    "chown {} to {admin_uid}:{admin_gid}: {e}",
                    tmp.display()
                ))
            }
        }
        if relabel {
            rustix::fs::setxattr(
                &tmp,
                "security.selinux",
                b"system_u:object_r:web_token_t",
                rustix::fs::XattrFlags::empty(),
            )
            .map_err(|e| format!("relabel {} web_token_t: {e}", tmp.display()))?;
        }
        fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", path.display()))?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if install.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    install
}

/// True when the effective uid is root (PID 1 in the guest).
fn running_as_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("Uid:"))
                .and_then(|line| line.split_whitespace().nth(2).map(str::to_owned))
        })
        .is_some_and(|euid| euid == "0")
}

/// Service one web-token rotation request, if present. Called from
/// the PID 1 main loop beside the shutdown-request poll. The
/// request file is consumed before acting so a failure cannot
/// loop; the result lands in the done file for `oxctl web-token
/// rotate` to report. Rotation replaces the token first and then
/// restarts the web service, so the old token (and session cookies
/// keyed by it) stop working once the new incarnation is up; if
/// the web service is not configured, the new token simply takes
/// effect at its next start.
fn poll_web_token_rotation(
    config: &PureConfig,
    selinux: &crate::selinux::Outcome,
    supervisor: &mut Supervisor,
) {
    let Ok(requested) = fs::read_to_string(WEB_TOKEN_ROTATE_REQUEST_PATH) else {
        return;
    };
    let _ = fs::remove_file(WEB_TOKEN_ROTATE_REQUEST_PATH);
    let done = |text: &str| {
        let _ = fs::write(WEB_TOKEN_ROTATE_DONE_PATH, text);
    };
    if requested.trim() != "rotate" {
        log("web token rotation request ignored: unexpected content");
        done("error: unexpected rotation request content\n");
        return;
    }
    match rotate_web_token(
        Path::new(WEB_TOKEN_PATH),
        config.admin_uid,
        config.admin_gid,
        selinux.transitions_active(),
    ) {
        Ok(()) => {
            if supervisor.restart_service("web", Instant::now()) {
                log("web token rotated by operator request; web service restarting");
                done("ok\n");
            } else {
                log("web token rotated by operator request; no web service configured");
                done("ok-no-web-service\n");
            }
        }
        Err(error) => {
            log(&format!("web token rotation failed: {error}"));
            done(&format!("error: {error}\n"));
        }
    }
}

// --- oxsh: the built-in Rust shell ---

fn shell_help() {
    println!("oxsh - Oxidation Pure shell (built into oxidation-init)");
    println!("  help                 this text");
    println!("  uname / hostname     kernel and host identity");
    println!("  id / whoami          current user");
    println!("  ls [path]            list a directory");
    println!("  cat <path>           print a file");
    println!("  ps [aux|-ef|-p PID]  processes from /proc");
    println!("  ip                   interfaces and addresses");
    println!("  free                 memory from /proc/meminfo");
    println!("  uptime               seconds since boot");
    println!("  services             Pure services: state, PID, RSS");
    println!("  oxhelp               operator cheat sheet (also a command)");
    println!("  echo <text>          print text");
    println!("  cd <path> / pwd      working directory");
    println!("  env                  environment");
    println!("  run <program> [..]   execute a program");
    println!("  get <host:port/path> plain HTTP GET (proof/health checks)");
    println!("  reboot / poweroff    ask PID 1 to restart or stop");
    println!("  exit / logout        leave the shell");
}

const PS_USAGE: &str = "usage: ps [aux | -ef | -p PID[,PID...] | --help]";
const SERVICES_USAGE: &str = "usage: services [--help]";

/// Parsed `ps` arguments. The output format never changes with the
/// flags: `aux`/`-ef` are accepted for muscle memory and list every
/// process (there is no per-user/session filtering to honour yet),
/// `-p` restricts to the named PIDs. Anything else is an error, so
/// a script passing an unsupported flag fails loudly instead of
/// silently getting the full list.
#[derive(Debug, PartialEq, Eq)]
enum PsAction {
    List(Option<Vec<u32>>),
    Help,
}

fn parse_pid_list(text: &str) -> Result<Vec<u32>, String> {
    let mut pids = Vec::new();
    for part in text.split(',') {
        let pid: u32 = part
            .trim()
            .parse()
            .map_err(|_| format!("ps: bad pid {part:?}"))?;
        if pid == 0 {
            return Err("ps: pid 0 is not a process".into());
        }
        if !pids.contains(&pid) {
            pids.push(pid);
        }
    }
    if pids.is_empty() {
        return Err("ps: -p needs a pid".into());
    }
    Ok(pids)
}

fn parse_ps_args(args: &[String]) -> Result<PsAction, String> {
    let mut only: Option<Vec<u32>> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        index += 1;
        match arg {
            "--help" | "-h" | "help" => return Ok(PsAction::Help),
            // BSD-style clusters without a dash, and the common
            // SysV forms. Only letters whose meaning (list all /
            // full format) this reader already satisfies.
            "aux" | "ax" | "a" | "u" | "x" | "ef" | "e" | "f" | "-aux" | "-ax" | "-a" | "-u"
            | "-x" | "-ef" | "-e" | "-f" => {}
            "-p" | "--pid" => {
                let Some(value) = args.get(index) else {
                    return Err(format!("ps: {arg} needs a pid"));
                };
                index += 1;
                let mut pids = only.take().unwrap_or_default();
                for pid in parse_pid_list(value)? {
                    if !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
                only = Some(pids);
            }
            _ if arg.starts_with("--pid=") => {
                let mut pids = only.take().unwrap_or_default();
                for pid in parse_pid_list(&arg["--pid=".len()..])? {
                    if !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
                only = Some(pids);
            }
            _ if arg.starts_with("-p") && arg.len() > 2 => {
                let mut pids = only.take().unwrap_or_default();
                for pid in parse_pid_list(&arg[2..])? {
                    if !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
                only = Some(pids);
            }
            // `ps 123` is long-standing procps behaviour.
            _ if arg.chars().all(|ch| ch.is_ascii_digit() || ch == ',') && !arg.is_empty() => {
                let mut pids = only.take().unwrap_or_default();
                for pid in parse_pid_list(arg)? {
                    if !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
                only = Some(pids);
            }
            other => return Err(format!("ps: unsupported argument {other:?}")),
        }
    }
    Ok(PsAction::List(only))
}

fn proc_rss(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmRSS:"))
                .map(|line| line.trim().to_owned())
        })
        .unwrap_or_default()
}

/// Print the process table (stable format, see `parse_ps_args`).
/// Returns false when a `-p` filter named no live process, so the
/// argv0 applet can exit nonzero like procps does.
fn shell_ps(only: Option<&[u32]>) -> bool {
    let mut rows: Vec<(u32, String)> = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Ok(pid) = name.parse::<u32>() {
                if only.is_some_and(|pids| !pids.contains(&pid)) {
                    continue;
                }
                let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
                    .map(|text| text.trim().to_owned())
                    .unwrap_or_else(|_| "?".into());
                rows.push((pid, format!("{pid:>6}  {comm:<24} {}", proc_rss(pid))));
            }
        }
    }
    rows.sort();
    // One write, broken pipe ignored: `ps aux | head` must not
    // panic the way println! does on EPIPE.
    let mut out = String::from("   PID  COMMAND                  RSS\n");
    for (_, row) in &rows {
        out.push_str(row);
        out.push('\n');
    }
    let _ = io::stdout().write_all(out.as_bytes());
    only.is_none() || !rows.is_empty()
}

/// One row of the `services` listing.
#[derive(Debug, PartialEq, Eq)]
struct ServiceRow {
    name: String,
    state: String,
    pid: Option<u32>,
    rss: String,
}

/// Service names from the readiness marker (`services=a,b,c`), the
/// same source the oxsh `services` builtin has always read: it is
/// the set PID 1 actually started, after fail-closed stripping.
fn parse_ready_services(ready: &str) -> Vec<String> {
    for field in ready.split_whitespace() {
        if let Some(names) = field.strip_prefix("services=") {
            return names
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect();
        }
    }
    Vec::new()
}

/// `name -> executable basename` from pure.conf `service=` entries
/// (`name[attrs]:argv...` and `name@uid:gid:argv...`). A lenient
/// scan, not `PureConfig::parse`: the listing must still work when
/// some unrelated config key is broken.
fn parse_service_executables(config: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in config.lines() {
        let line = line.trim();
        let Some(entry) = line.strip_prefix("service=") else {
            continue;
        };
        let entry = entry.trim();
        // Name ends at the first of '[', '@' or ':'.
        let name_end = entry.find(['[', '@', ':']).unwrap_or(entry.len());
        let name = &entry[..name_end];
        if name.is_empty() {
            continue;
        }
        // argv is after the last ':' of the head for the @uid:gid
        // form, after the first ':' otherwise; attrs may contain
        // ':' too (cgroup_parent=...), so anchor on "]:" there.
        let argv = if let Some(rest) = entry[name_end..].strip_prefix('@') {
            match rest.splitn(3, ':').nth(2) {
                Some(argv) => argv,
                None => continue,
            }
        } else if entry[name_end..].starts_with('[') {
            match entry.find("]:") {
                Some(at) => &entry[at + 2..],
                None => continue,
            }
        } else {
            match entry[name_end..].strip_prefix(':') {
                Some(argv) => argv,
                None => continue,
            }
        };
        let program = argv.split_whitespace().next().unwrap_or_default();
        let base = Path::new(program)
            .file_name()
            .map(|base| base.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !base.is_empty() {
            out.push((name.to_owned(), base));
        }
    }
    out
}

/// Snapshot of one /proc process, as much as `services` needs.
#[derive(Debug, Clone)]
struct ProcInfo {
    pid: u32,
    ppid: u32,
    state: char,
    comm: String,
    exe_base: String,
    rss: String,
}

/// `(state, ppid)` from /proc/<pid>/stat. comm is parenthesised
/// and may itself contain spaces or parens, so anchor on the
/// last ')'.
fn parse_proc_stat(stat: &str) -> Option<(char, u32)> {
    let rest = stat.rsplit_once(')')?.1.trim_start();
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid: u32 = fields.next()?.parse().ok()?;
    Some((state, ppid))
}

fn proc_snapshot() -> Vec<ProcInfo> {
    let mut procs = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let (state, ppid) = fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| parse_proc_stat(&stat))
                .unwrap_or(('?', 0));
            let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|text| text.trim().to_owned())
                .unwrap_or_else(|_| "?".into());
            // exe symlink needs ptrace access to other users'
            // processes and can fail; comm (15-byte truncated) is
            // the fallback matcher.
            let exe_base = fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .and_then(|path| {
                    path.file_name()
                        .map(|base| base.to_string_lossy().into_owned())
                })
                .unwrap_or_default();
            procs.push(ProcInfo {
                pid,
                ppid,
                state,
                comm,
                exe_base,
                rss: proc_rss(pid),
            });
        }
    }
    procs
}

fn proc_state_word(state: char) -> &'static str {
    match state {
        'R' => "running",
        'S' => "sleeping",
        'D' => "disk-wait",
        'Z' => "zombie",
        'T' | 't' => "stopped",
        'I' => "idle",
        'X' | 'x' => "dead",
        _ => "unknown",
    }
}

/// Match started service names to live processes. The supervisor
/// control socket would be the exact source, but it is root-only
/// (0600, same-uid peer gate) and widening it for a listing is the
/// wrong trade; services are PID 1's children running the argv
/// pure.conf names, so match on executable basename (comm as the
/// truncated fallback), preferring PID 1 children, never reusing
/// one process for two services. No match means the service is
/// not currently running (crashed/restarting/stopped) -- stated
/// as such, never guessed.
fn service_rows(
    names: &[String],
    executables: &[(String, String)],
    procs: &[ProcInfo],
) -> Vec<ServiceRow> {
    let mut claimed: Vec<u32> = Vec::new();
    names
        .iter()
        .map(|name| {
            let exe = executables
                .iter()
                .find(|(service, _)| service == name)
                .map(|(_, exe)| exe.as_str());
            let found = exe.and_then(|exe| {
                let matches = |proc: &ProcInfo| {
                    !claimed.contains(&proc.pid)
                        && (proc.exe_base == exe
                            || proc.comm == exe
                            || (exe.len() > 15 && proc.comm == exe[..15]))
                };
                procs
                    .iter()
                    .filter(|proc| proc.ppid == 1 && matches(proc))
                    .min_by_key(|proc| proc.pid)
                    .or_else(|| {
                        procs
                            .iter()
                            .filter(|proc| matches(proc))
                            .min_by_key(|proc| proc.pid)
                    })
            });
            match found {
                Some(proc) => {
                    claimed.push(proc.pid);
                    ServiceRow {
                        name: name.clone(),
                        state: proc_state_word(proc.state).to_owned(),
                        pid: Some(proc.pid),
                        rss: proc.rss.clone(),
                    }
                }
                None => ServiceRow {
                    name: name.clone(),
                    state: "not running".to_owned(),
                    pid: None,
                    rss: String::new(),
                },
            }
        })
        .collect()
}

/// The `services` listing shared by the oxsh builtin and the
/// argv0 applet: the readiness marker line first (unchanged, so
/// anything grepping it keeps working), then one row per started
/// service with live state/PID/RSS from /proc. False when the
/// marker is absent (not booted under Pure PID 1, or not ready).
fn shell_services() -> bool {
    let ready = match fs::read_to_string("/run/oxidation/ready") {
        Ok(text) => text,
        Err(_) => {
            println!("services: readiness marker not present");
            return false;
        }
    };
    let names = parse_ready_services(&ready);
    let executables = fs::read_to_string(PURE_CONFIG_PATH)
        .map(|config| parse_service_executables(&config))
        .unwrap_or_default();
    // One write, broken pipe ignored (see shell_ps).
    let mut out = ready.clone();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!(
        "{:<24} {:<12} {:>6}  RSS\n",
        "SERVICE", "STATE", "PID"
    ));
    for row in service_rows(&names, &executables, &proc_snapshot()) {
        let pid = row
            .pid
            .map(|pid| pid.to_string())
            .unwrap_or_else(|| "-".into());
        out.push_str(&format!(
            "{:<24} {:<12} {:>6}  {}\n",
            row.name, row.state, pid, row.rss
        ));
    }
    let _ = io::stdout().write_all(out.as_bytes());
    true
}

fn shell_ip() {
    // One write, broken pipe ignored (see shell_ps): as the `ip`
    // command this output is routinely piped to head/grep, and
    // println! would panic on EPIPE.
    let mut out = String::new();
    for name in std::iter::once("lo".to_string()).chain(interfaces()) {
        let mac = fs::read_to_string(format!("/sys/class/net/{name}/address"))
            .map(|text| text.trim().to_owned())
            .unwrap_or_default();
        let state = fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
            .map(|text| text.trim().to_owned())
            .unwrap_or_default();
        out.push_str(&format!("{name}: state {state} mac {mac}\n"));
    }
    if let Ok(address) = fs::read_to_string("/run/oxidation/address") {
        out.push_str(&format!("primary address: {}\n", address.trim()));
    }
    if let Ok(routes) = fs::read_to_string("/proc/net/route") {
        for line in routes.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 3 && fields[1] == "00000000" {
                if let Ok(gateway) = u32::from_str_radix(fields[2], 16) {
                    out.push_str(&format!(
                        "default via {} dev {}\n",
                        Ipv4Addr::from(gateway.to_be()),
                        fields[0]
                    ));
                }
            }
        }
    }
    let _ = io::stdout().write_all(out.as_bytes());
}

fn shell_http_get(target: &str) {
    let (authority, path) = match target.split_once('/') {
        Some((authority, rest)) => (authority, format!("/{rest}")),
        None => (target, "/".to_string()),
    };
    match std::net::TcpStream::connect(authority) {
        Ok(mut stream) => {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let request =
                format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
            if let Err(error) = stream.write_all(request.as_bytes()) {
                println!("get: {error}");
                return;
            }
            let mut response = String::new();
            match stream.read_to_string(&mut response) {
                Ok(_) => print!("{response}"),
                Err(error) => println!("get: {error}"),
            }
        }
        Err(error) => println!("get: connect {authority}: {error}"),
    }
}

/// `poweroff` / `reboot` argv0 entry point (symlinks to this
/// binary in the Pure rootfs), so a brush login shell -- which has
/// no shutdown builtin, unlike oxsh -- can still ask PID 1 to stop.
/// Returns the process exit code: refusal is nonzero, so scripts
/// and SSH callers can tell it did not happen.
pub fn request_shutdown_command(action: &str) -> i32 {
    if request_shutdown(action) {
        0
    } else {
        1
    }
}

/// `ps` argv0 entry point: the shipped brush + coreutils shell has
/// no procps, so process inspection was /proc-only in the alpha
/// image (bench finding 2026-12-25). Same /proc reader and flag
/// parsing as the oxsh `ps` builtin. Returns the exit code: 0
/// listed (or help), 1 a `-p` pid matched nothing, 2 bad usage.
pub fn ps_command(args: &[String]) -> i32 {
    match parse_ps_args(args) {
        Ok(PsAction::Help) => {
            println!("{PS_USAGE}");
            println!("  aux, -ef     list every process (the only format)");
            println!("  -p PID,...   only the named processes");
            0
        }
        Ok(PsAction::List(only)) => {
            if shell_ps(only.as_deref()) {
                0
            } else {
                1
            }
        }
        Err(error) => {
            eprintln!("{error}");
            eprintln!("{PS_USAGE}");
            2
        }
    }
}

/// `services` argv0 entry point: brush has no service listing and
/// there is no systemctl in Pure, so the oxsh builtin's listing
/// (readiness marker + live state/PID/RSS per started service) is
/// also an argv0 mode of this binary. Returns the exit code: 0
/// listed (or help), 1 no readiness marker, 2 bad usage.
pub fn services_command(args: &[String]) -> i32 {
    match args {
        [] => {
            if shell_services() {
                0
            } else {
                1
            }
        }
        [arg] if arg == "--help" || arg == "-h" || arg == "help" => {
            println!("{SERVICES_USAGE}");
            println!("  list Pure services with state, PID and RSS");
            0
        }
        _ => {
            eprintln!("services: unsupported argument {:?}", args[0]);
            eprintln!("{SERVICES_USAGE}");
            2
        }
    }
}

/// Canonical login PATH: same value SSH sessions get and
/// /etc/profile sets, so console, SSH and scripts agree and the
/// sbin/local dirs are discoverable even if profile is missing.
const LOGIN_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const IP_USAGE: &str = "usage: ip [addr|link|route] [--help]";
const OXHELP_USAGE: &str = "usage: oxhelp [--help]";

/// Accepted `ip` forms. brush + coreutils ship no iproute2, so the
/// first command every operator types on a headless box failed
/// with "not found" even though oxsh had an `ip` builtin. This
/// argv0 mode runs that same reader (interfaces, primary address
/// from /run/oxidation/address, default route). The common
/// subcommands all print the one listing -- there is no netlink
/// writer behind this, so mutating forms (`ip addr add ...`) are
/// refused loudly instead of being silently ignored.
fn parse_ip_args(args: &[String]) -> Result<bool, String> {
    // Ok(true) = print usage, Ok(false) = list.
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] => Ok(false),
        ["--help" | "-h" | "help"] => Ok(true),
        ["addr" | "address" | "a" | "link" | "l" | "route" | "r"] => Ok(false),
        ["addr" | "address" | "a" | "link" | "l" | "route" | "r", "show" | "list" | "ls"] => {
            Ok(false)
        }
        _ => Err(format!("ip: unsupported arguments {:?}", args.join(" "))),
    }
}

/// `ip` argv0 entry point (see `parse_ip_args`). Exit codes match
/// `ps`/`services`: 0 listed or help, 2 bad usage.
pub fn ip_command(args: &[String]) -> i32 {
    match parse_ip_args(args) {
        Ok(true) => {
            println!("{IP_USAGE}");
            println!("  list interfaces, primary address and default route");
            println!("  (read-only; address changes go in pure.conf + reboot)");
            0
        }
        Ok(false) => {
            shell_ip();
            0
        }
        Err(error) => {
            eprintln!("{error}");
            eprintln!("{IP_USAGE}");
            2
        }
    }
}

/// The operator cheat sheet behind `oxhelp` and the login banner:
/// where this box is, how to reach the web UI, and the handful of
/// commands that replace systemctl/procps/iproute2 habits. Pure
/// function of (hostname, address, user) so the wording -- in
/// particular that the web UI is loopback-only by default and
/// needs an SSH tunnel from the LAN -- is unit-tested, not
/// rediscovered on a headless console.
fn format_oxhelp(hostname: &str, address: Option<&str>, user: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("Oxidation Pure on {hostname}"));
    match address {
        Some(addr) => {
            out.push_str(&format!(" ({addr})\n"));
            out.push_str(&format!("  SSH:    ssh {user}@{addr}\n"));
        }
        None => out.push_str("\n  Address not assigned yet; run: ip  (or oxctl net for why)\n"),
    }
    out.push_str("  Web UI: http://127.0.0.1:9091 (loopback by default;\n");
    match address {
        Some(addr) => out.push_str(&format!(
            "          from another machine: ssh -L 9091:127.0.0.1:9091 {user}@{addr},\n          then open that URL)\n"
        )),
        None => out.push_str(
            "          tunnel in with ssh -L 9091:127.0.0.1:9091, then open that URL)\n",
        ),
    }
    out.push_str(
        "Commands that matter here (no systemctl, procps or iproute2 in Pure):\n           services        list Pure services: state, PID, RSS\n           ps aux          processes from /proc\n           ip              interfaces, primary address, default route\n           oxctl doctor    health checks: what is broken, next step\n           oxctl net       network diagnosis (link/address/route/DNS/Wi-Fi)\n           oxctl service   list services (status/logs <name> for one)\n           oxctl help      full admin CLI (status, disk, compose, ...)\n           oxpkg help      package manager\n           reboot          ask PID 1 to restart (poweroff stops)\n           oxsh            rescue shell (help lists its builtins)\n         Services are supervised by PID 1 from /etc/oxidation/pure.conf;\n         there is no start/stop command yet -- edit pure.conf and reboot.\n",
    );
    out
}

/// `oxhelp` argv0 entry point: the login banner's pointer, as a
/// real command so it works from any shell, not only a login one.
pub fn oxhelp_command(args: &[String]) -> i32 {
    match args {
        [] => print_oxhelp(),
        [arg] if matches!(arg.as_str(), "--help" | "-h" | "help") => print_oxhelp(),
        _ => {
            eprintln!("oxhelp: unsupported argument {:?}", args[0]);
            eprintln!("{OXHELP_USAGE}");
            2
        }
    }
}

fn print_oxhelp() -> i32 {
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_string())
        .unwrap_or_else(|_| "oxidation".into());
    let address = fs::read_to_string("/run/oxidation/address")
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty());
    let user = env::var("USER").unwrap_or_else(|_| "oxidation".into());
    print!("{}", format_oxhelp(&hostname, address.as_deref(), &user));
    0
}

/// Who may ask PID 1 to stop: root, or the configured admin uid.
/// The admin is the same principal whether they arrived by console
/// password or SSH key -- the alpha image refused SSH poweroff by
/// an env-var console marker (`OX_CONSOLE_USER`), which any admin
/// process could set for itself anyway, and the shutdown request
/// file was already admin-group writable. Authorizing the admin
/// uid directly (from pure.conf, never from the environment) is
/// the honest form of the same privilege; other uids stay refused.
fn shutdown_authorized(uid: u32, admin_uid: u32) -> bool {
    uid == 0 || uid == admin_uid
}

fn configured_admin_uid() -> u32 {
    fs::read_to_string(PURE_CONFIG_PATH)
        .ok()
        .and_then(|text| PureConfig::parse(&text).ok())
        .map(|config| config.admin_uid)
        .unwrap_or_else(|| PureConfig::default().admin_uid)
}

fn request_shutdown(action: &str) -> bool {
    let uid = rustix::process::getuid().as_raw();
    if !shutdown_authorized(uid, configured_admin_uid()) {
        println!("{action}: only root or the admin user may do this");
        return false;
    }
    match fs::write(SHUTDOWN_REQUEST_PATH, format!("{action}\n")) {
        Ok(()) => {
            println!("{action}: asking PID 1 to stop services");
            // PID 1 polls the request file; signalling it directly
            // only works for root and is just a wakeup hint.
            let signal = if action == "reboot" {
                rustix::process::Signal::QUIT
            } else {
                rustix::process::Signal::TERM
            };
            let _ = rustix::process::kill_process(rustix::process::Pid::INIT, signal);
            thread::sleep(Duration::from_secs(30));
            true
        }
        Err(error) => {
            println!("{action}: cannot write shutdown request: {error}");
            false
        }
    }
}

/// `oxsh` entry point. With `OX_GETTY=1` it first runs console
/// authentication (`crate::console_auth`): admin password required,
/// root locked unless explicitly given a hash, no passwordless
/// path. The authenticated shell runs as the admin uid. A
/// `-c <command>` argument runs one command, which is what the SSH
/// daemon's exec channel uses (key-only, already authenticated).
pub fn run_shell(args: &[String]) -> io::Result<()> {
    if args.first().map(String::as_str) == Some("-c") {
        if let Some(command) = args.get(1) {
            shell_command(command);
        }
        return Ok(());
    }
    if env::var_os("OX_GETTY").is_some() {
        return run_console_login();
    }
    shell_repl()
}

fn shell_repl() -> io::Result<()> {
    // Interactive oxsh (configured login shell or brush-failure
    // fallback): with a controlling tty, Ctrl-C must interrupt
    // the foreground `run` child, not kill the shell, and
    // Ctrl-Z must not stop the shell itself (oxsh has no job
    // control to resume it with). The guards are caught-signal
    // handlers, so they reset to default on exec and never leak
    // into a real login shell. VSUSP is disabled for the repl
    // session (restored on exit) so Ctrl-Z cannot stop a `run`
    // child either and wedge the shell in waitpid with no fg;
    // Ctrl-C still interrupts it. Brush, the shipped shell,
    // does full job control and is unaffected.
    install_console_signal_guards();
    let _suspend_guard = disable_oxsh_suspend();
    println!("oxsh: type `help` for commands");
    let stdin = io::stdin();
    loop {
        let cwd = env::current_dir()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| "?".into());
        let sigil = if rustix::process::getuid().as_raw() == 0 {
            "#"
        } else {
            "$"
        };
        print!("oxsh:{cwd}{sigil} ");
        io::stdout().flush()?;
        let mut line = String::new();
        match read_line_retry(&stdin, &mut line) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(_) => {
                if !shell_command(line.trim()) {
                    return Ok(());
                }
            }
        }
    }
}

/// The login shell the getty execs after authentication:
/// `OX_LOGIN_SHELL` from pure.conf `shell=` (brush as `/bin/sh`
/// in shipped images). Anything that is not an absolute path
/// falls back to the built-in oxsh, which is also the fallback
/// when the configured shell cannot be exec'd at all (missing or
/// corrupt brush must not lock the operator out of the console).
fn login_shell() -> PathBuf {
    match env::var_os("OX_LOGIN_SHELL") {
        Some(value) if Path::new(&value).is_absolute() => PathBuf::from(value),
        _ => PathBuf::from("/bin/sh"),
    }
}

/// Arguments for exec'ing the login shell. oxsh is this binary and
/// needs its mode flag; a real shell (brush) is invoked as a login
/// shell with `-l`, the same convention the SSH daemon uses.
fn login_shell_args(shell: &Path) -> Vec<&'static str> {
    if shell == Path::new("/bin/oxsh") {
        vec!["--pure-shell"]
    } else {
        vec!["-l"]
    }
}

/// Exec the configured login shell for an authenticated console
/// user, dropped to `uid`/`gid` when given. On exec failure, fall
/// back to a spawned oxsh (same uid drop) so a broken brush still
/// leaves a rescue shell; the fallback is announced, never silent.
fn exec_login_shell(
    user: &str,
    home: &str,
    uid_gid: Option<(u32, u32)>,
    admin_user: &str,
    admin_uid: u32,
    admin_gid: u32,
) -> io::Result<()> {
    use std::os::unix::process::CommandExt as _;
    let shell = login_shell();
    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("/bin/oxsh"));
    let program = if shell == Path::new("/bin/oxsh") {
        exe.clone()
    } else {
        shell.clone()
    };
    let mut command = Command::new(&program);
    command
        .args(login_shell_args(&shell))
        .env_remove("OX_GETTY")
        .env("OX_CONSOLE_USER", user)
        .env("OX_ADMIN_USER", admin_user)
        .env("OX_ADMIN_UID", admin_uid.to_string())
        .env("OX_ADMIN_GID", admin_gid.to_string())
        .env("HOME", home)
        .env("USER", user)
        .env("LOGNAME", user)
        .env("SHELL", &shell)
        .env("PATH", LOGIN_PATH)
        .env("TERM", "linux")
        .current_dir(home);
    if let Some((uid, gid)) = uid_gid {
        command.gid(gid).uid(uid);
    }
    // Transition out of getty_t: the login shell runs in admin_t
    // (root_t for a root console login), never with the getty's
    // shadow-read domain. Under enforcing a failed transition
    // refuses the shell; permissive/no-policy boots log and
    // continue (documented alpha fallback).
    let shell_context = if uid_gid.is_some() {
        crate::selinux::ADMIN_CONTEXT
    } else {
        crate::selinux::ROOT_CONTEXT
    };
    if let Err(error) = crate::selinux::set_exec_context(shell_context) {
        if crate::selinux::is_enforcing() {
            println!(
                "console login shell refused: SELinux transition to {shell_context} failed: {error}"
            );
            thread::sleep(Duration::from_secs(5));
            return Ok(());
        }
        println!(
            "console login shell: SELinux transition to {shell_context} unavailable ({error}); permissive fallback"
        );
    }
    // Exec, not spawn+wait: the root getty (and its Argon2 working
    // memory) is replaced by the login shell, and PID 1 respawns a
    // fresh getty when the shell exits. Exec only returns on
    // failure, still as the root getty process.
    let error = command.exec();
    println!(
        "console login shell {} failed to start: {error}; falling back to oxsh",
        shell.display()
    );
    crate::console_auth::audit(user, "shell-fallback-oxsh");
    if shell == Path::new("/bin/oxsh") {
        // Even oxsh would not exec (broken rootfs); a REPL in this
        // process would run as root, so refuse rather than widen
        // privilege. PID 1 respawns the getty.
        thread::sleep(Duration::from_secs(5));
        return Ok(());
    }
    let mut fallback = Command::new(&exe);
    fallback
        .arg("--pure-shell")
        .env_remove("OX_GETTY")
        .env("OX_CONSOLE_USER", user)
        .env("OX_ADMIN_USER", admin_user)
        .env("OX_ADMIN_UID", admin_uid.to_string())
        .env("OX_ADMIN_GID", admin_gid.to_string())
        .env("HOME", home)
        .env("USER", user)
        .env("SHELL", "/bin/oxsh")
        .env("PATH", LOGIN_PATH)
        .env("TERM", "linux")
        .current_dir(home);
    if let Some((uid, gid)) = uid_gid {
        fallback.gid(gid).uid(uid);
    }
    match fallback.status() {
        Ok(_) => Ok(()),
        Err(spawn_error) => {
            println!("console fallback shell failed to start: {spawn_error}");
            thread::sleep(Duration::from_secs(5));
            Ok(())
        }
    }
}

/// Caught-signal guards for the console getty and the oxsh
/// repl: SIGINT/SIGQUIT/SIGTSTP set a flag and do nothing else,
/// so Ctrl-C/Ctrl-\\/Ctrl-Z at the login prompt (or in oxsh)
/// flush the typed line via the line discipline instead of
/// killing/stopping the getty -- a killed getty would also
/// trip PID 1's respawn backoff and lock the console for up
/// to 30 s. Caught handlers reset to default on exec, so the
/// brush login shell and the firstboot rerun start with stock
/// dispositions; only SIG_IGN would have leaked across, which
/// is why this is a handler and not an ignore. Safe API only
/// (signal-hook flag registration, already a dependency).
static CONSOLE_SIGNAL_SEEN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn install_console_signal_guards() {
    use signal_hook::consts::signal::{SIGINT, SIGQUIT, SIGTSTP};
    for signal in [SIGINT, SIGQUIT, SIGTSTP] {
        let _ = signal_hook::flag::register(signal, &CONSOLE_SIGNAL_SEEN);
    }
}

/// Read one line, retrying on EINTR: a guarded Ctrl-C can
/// interrupt the read (signal-hook uses SA_RESTART, so this is
/// belt-and-braces for any other caught signal), and that must
/// not be mistaken for EOF and exit the repl. This is the
/// post-auth oxsh repl only; pre-auth getty lines go through
/// the capped strict-UTF-8 deadline reader in
/// `console_auth` (`GettyInput`).
fn read_line_retry(stdin: &io::Stdin, line: &mut String) -> io::Result<usize> {
    loop {
        match stdin.lock().read_line(line) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Local modes a fresh getty forces on its console, agetty
/// style: signal generation, canonical input, and echo back
/// on, whatever a previous session (or a SIGKILLed wizard,
/// whose termios restore cannot run) left behind. Without
/// ISIG the controlling tty alone would not make Ctrl-C work.
fn sane_console_local_modes(modes: rustix::termios::LocalModes) -> rustix::termios::LocalModes {
    use rustix::termios::LocalModes;
    modes
        | LocalModes::ISIG
        | LocalModes::ICANON
        | LocalModes::ECHO
        | LocalModes::ECHOE
        | LocalModes::ECHOK
        | LocalModes::IEXTEN
}

/// Best-effort sane termios for the getty's console (see
/// `sane_console_local_modes`); the special codes are reset
/// too, so a VSUSP left disabled by a killed oxsh repl does
/// not silently break brush job control for the next login.
/// Baud/control modes are untouched. A non-tty stdin is left
/// alone.
fn ensure_sane_console_termios() {
    use rustix::termios::SpecialCodeIndex as Code;
    let stdin = io::stdin();
    let Ok(mut termios) = rustix::termios::tcgetattr(&stdin) else {
        return;
    };
    termios.local_modes = sane_console_local_modes(termios.local_modes);
    termios.special_codes[Code::VINTR] = 3; // Ctrl-C
    termios.special_codes[Code::VQUIT] = 28; // Ctrl-\\
    termios.special_codes[Code::VSUSP] = 26; // Ctrl-Z
    termios.special_codes[Code::VERASE] = 127; // DEL
    termios.special_codes[Code::VKILL] = 21; // Ctrl-U
    termios.special_codes[Code::VEOF] = 4; // Ctrl-D
    let _ = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &termios);
}

/// Restores the console termios saved by `disable_oxsh_suspend`
/// when the oxsh repl exits, so the next getty/login shell on
/// this console inherits stock VSUSP (Ctrl-Z) again.
struct OxshSuspendGuard(Option<rustix::termios::Termios>);

impl Drop for OxshSuspendGuard {
    fn drop(&mut self) {
        if let Some(termios) = &self.0 {
            let _ = rustix::termios::tcsetattr(
                io::stdin(),
                rustix::termios::OptionalActions::Now,
                termios,
            );
        }
    }
}

/// Disable VSUSP (Ctrl-Z) for the oxsh repl session; see
/// `shell_repl`. 0 is _POSIX_VDISABLE on Linux. Best-effort:
/// a non-tty stdin keeps the guard empty.
fn disable_oxsh_suspend() -> OxshSuspendGuard {
    let stdin = io::stdin();
    let Ok(original) = rustix::termios::tcgetattr(&stdin) else {
        return OxshSuspendGuard(None);
    };
    let mut session = original.clone();
    session.special_codes[rustix::termios::SpecialCodeIndex::VSUSP] = 0;
    if rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &session).is_err()
    {
        return OxshSuspendGuard(None);
    }
    OxshSuspendGuard(Some(original))
}

/// Per-answer wizard idle limit for a getty rerun of
/// first-boot setup. PID 1 passes the value it already parsed
/// (pure.conf `firstboot_wizard_timeout_secs` plus any
/// `ox.wizard_timeout=` cmdline override -- the exact value
/// the boot-time run used) in `OX_WIZARD_TIMEOUT_SECS`, the
/// same channel as the admin identity. The pure.conf re-read
/// covers a manually started getty; an invalid value at
/// either layer falls through instead of reaching firstboot,
/// which would reject an out-of-range timeout and fail the
/// rerun outright.
fn wizard_timeout_secs(env_value: Option<&str>, pure_conf: Option<&str>) -> u64 {
    env_value
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|secs| (5..=3600).contains(secs))
        .or_else(|| {
            pure_conf
                .and_then(|text| PureConfig::parse(text).ok())
                .map(|config| config.firstboot_wizard_timeout_secs)
        })
        .unwrap_or_else(|| PureConfig::default().firstboot_wizard_timeout_secs)
}

fn configured_wizard_timeout_secs() -> u64 {
    wizard_timeout_secs(
        env::var("OX_WIZARD_TIMEOUT_SECS").ok().as_deref(),
        fs::read_to_string(PURE_CONFIG_PATH).ok().as_deref(),
    )
}

/// Arguments for the getty's first-boot setup rerun. Pure
/// function so the configured timeout (not a hardcoded 600)
/// reaching `--wizard-timeout-secs` is unit-tested.
fn firstboot_setup_args(
    admin_user: &str,
    admin_uid: u32,
    admin_gid: u32,
    wizard_timeout_secs: u64,
    console: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "--var".into(),
        "/var".into(),
        "--admin-user".into(),
        admin_user.into(),
        "--admin-uid".into(),
        admin_uid.to_string(),
        "--admin-gid".into(),
        admin_gid.to_string(),
        "--wizard".into(),
        "--wizard-timeout-secs".into(),
        wizard_timeout_secs.to_string(),
        "--seed-wait-secs".into(),
        "0".into(),
    ];
    // Rerun setup on this getty's own console (serial getty ->
    // serial wizard), not /dev/console, which is the other
    // console under the shipped cmdline. The other console's
    // getty keeps running untouched.
    if let Some(console) = console {
        args.push("--wizard-console".into());
        args.push(console.into());
    }
    args
}

/// Exec first-boot setup from the getty when no console identity
/// exists yet (live ISO, wizard aborted/timed out). Physical
/// console presence is the authorization, same as the wizard at
/// boot. Transitions getty_t -> firstboot_t; PID 1 respawns the
/// getty when setup exits, and the shadow then exists. Network
/// services withheld by a failed first boot stay withheld until
/// reboot; setup says so on completion via the normal report.
fn exec_firstboot_setup(
    admin_user: &str,
    admin_uid: u32,
    admin_gid: u32,
    wizard_timeout_secs: u64,
) -> io::Result<()> {
    use std::os::unix::process::CommandExt as _;
    if let Err(error) = crate::selinux::set_exec_context("system_u:system_r:firstboot_t") {
        if crate::selinux::is_enforcing() {
            println!("first-boot setup refused: SELinux transition failed: {error}");
            thread::sleep(Duration::from_secs(5));
            return Ok(());
        }
        println!("first-boot setup: SELinux transition unavailable ({error}); permissive fallback");
    }
    let mut command = Command::new("/bin/oxidation-pure-firstboot");
    command.args(firstboot_setup_args(
        admin_user,
        admin_uid,
        admin_gid,
        wizard_timeout_secs,
        env::var("OX_CONSOLE").ok().as_deref(),
    ));
    let error = command.exec();
    println!("first-boot setup failed to start: {error}");
    thread::sleep(Duration::from_secs(5));
    Ok(())
}

/// Console getty: authenticate, then exec the configured login
/// shell (brush as `/bin/sh` by default) dropped to the admin uid
/// (std applies setgroups/setgid/setuid before exec; a failure to
/// drop fails the spawn rather than running as root). oxsh is the
/// authenticator and the documented fallback shell.
fn run_console_login() -> io::Result<()> {
    use crate::console_auth::{
        audit, failure_delay, getty_timeouts, read_password, shadow_path, wipe_secret, ConsoleLine,
        ConsoleShadow, GettyInput, MAX_CONSOLE_LINE_BYTES,
    };

    let admin_user = env::var("OX_ADMIN_USER").unwrap_or_else(|_| "oxidation".into());
    let admin_uid: u32 = env::var("OX_ADMIN_UID")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);
    let admin_gid: u32 = env::var("OX_ADMIN_GID")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);

    // Ctrl-C/Ctrl-Z at the login prompt must not kill or stop
    // the getty (see install_console_signal_guards), and the
    // console termios must generate those signals in the
    // first place (see ensure_sane_console_termios). Both are
    // undone by the exec into the login shell / firstboot:
    // caught handlers reset on exec, and the shell sets its
    // own termios.
    install_console_signal_guards();
    ensure_sane_console_termios();
    println!();
    println!("Oxidation Pure {} Bronze", env!("CARGO_PKG_VERSION"));
    // One buffered deadline reader for every prompt, so
    // typeahead past a newline survives to the next prompt
    // and every prompt is bounded (see console_auth for the
    // policy: fixed 600 s username / press-Enter, 180 s
    // password in shipped builds; only a non-shipped
    // getty-test-timeout proof build can shorten them). A
    // timeout re-prompts in this loop rather than exiting
    // into PID 1's respawn backoff: the console stays
    // immediately available, the shadow is reloaded on the
    // next pass, and no respawn
    // churn or banner reprint is needed to clear a stale
    // partial line.
    let mut input = GettyInput::new(io::stdin());
    let (username_timeout, password_timeout) = getty_timeouts();
    let mut failures: u32 = 0;
    let mut announced_password_login = false;
    loop {
        // Load the shadow before prompting: with no identity yet
        // (wizard timed out or was aborted on live media) a
        // password prompt is a dead end and, if echo suppression
        // is denied, leaks the typed password on screen. Offer
        // the physical-console recovery instead: rerun first-boot
        // setup right here. No shell is offered either way.
        let shadow = match ConsoleShadow::load(&shadow_path()) {
            Ok(shadow) => shadow,
            Err(error) => {
                println!("Console login unavailable: {error}");
                println!("First-boot setup did not finish, so no console password exists yet.");
                print!("Press Enter to run first-boot setup now: ");
                io::stdout().flush()?;
                // Capped, strict-UTF-8, deadline-bounded read
                // like every getty line: only a clean line
                // reruns setup; an over-long or non-UTF-8
                // paste re-prompts instead of triggering the
                // rerun, and a timeout re-prompts (rechecking
                // the shadow) instead of holding this prompt
                // forever or triggering setup by itself.
                // Neither is a failed attempt or audit-logged:
                // an idle unfinished-setup console must not
                // grow the audit log by sitting there.
                match input.read_line(MAX_CONSOLE_LINE_BYTES, username_timeout) {
                    Ok(ConsoleLine::Line(_)) => {}
                    Ok(ConsoleLine::TooLong | ConsoleLine::InvalidUtf8 | ConsoleLine::Timeout) => {
                        println!();
                        continue;
                    }
                    Ok(ConsoleLine::Eof) | Err(_) => return Ok(()),
                }
                audit(&admin_user, "setup-rerun");
                return exec_firstboot_setup(
                    &admin_user,
                    admin_uid,
                    admin_gid,
                    configured_wizard_timeout_secs(),
                );
            }
        };
        if !shadow.has_password(&admin_user) && !shadow.has_password("root") {
            // SSH-key-only identity: firstboot materialises a
            // locked shadow for this state, so reaching here
            // means setup finished and the console is locked by
            // design. A password prompt would be a dead end and
            // rerunning setup would loop (identity exists).
            // Say so, point at SSH, and recheck on Enter in
            // case a password is set by other means.
            let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
                .map(|name| name.trim().to_string())
                .unwrap_or_else(|_| "oxidation".into());
            println!(
                "No console password is set for {admin_user} (SSH-key identity), so console login is locked."
            );
            println!("Log in over SSH as {admin_user}@{hostname} (address in the boot log above),");
            println!("or reboot with a seed / wizard password to enable console login.");
            print!("Press Enter to recheck: ");
            io::stdout().flush()?;
            // A timeout here is just the periodic recheck
            // happening on its own: same re-prompt, no
            // failure count, no audit line (see above).
            match input.read_line(MAX_CONSOLE_LINE_BYTES, username_timeout) {
                Ok(
                    ConsoleLine::Line(_)
                    | ConsoleLine::TooLong
                    | ConsoleLine::InvalidUtf8
                    | ConsoleLine::Timeout,
                ) => {
                    println!();
                    continue;
                }
                Ok(ConsoleLine::Eof) | Err(_) => return Ok(()),
            }
        }
        if !announced_password_login {
            println!("Console login requires the {admin_user} password; root is locked.");
            announced_password_login = true;
        }
        print!("oxidation login: ");
        io::stdout().flush()?;
        // Bounded strict-UTF-8 username: an over-long or
        // non-UTF-8 line is a failed attempt with the usual
        // delay, not an unbounded allocation in the root
        // getty and not a getty exit into respawn backoff
        // (which is what read_line's UTF-8 error used to do).
        // No password prompt follows a refused username; that
        // reveals only that the line was malformed, never
        // whether an account exists. A timeout is different:
        // nobody completed a line, so it is not a failed
        // attempt, feeds no lockout delay, and is not
        // audit-logged (an idle console would otherwise log
        // forever); the partial line is already discarded
        // and flushed by the reader, and the fresh prompt
        // starts on its own line.
        let user = match input.read_line(MAX_CONSOLE_LINE_BYTES, username_timeout) {
            Ok(ConsoleLine::Line(line)) => line.trim().to_string(),
            Ok(ConsoleLine::TooLong | ConsoleLine::InvalidUtf8) => {
                failures += 1;
                audit("-", "failure");
                println!("Login incorrect");
                thread::sleep(failure_delay(failures));
                continue;
            }
            Ok(ConsoleLine::Timeout) => {
                println!();
                continue;
            }
            Ok(ConsoleLine::Eof) | Err(_) => return Ok(()),
        };
        if user.is_empty() {
            continue;
        }
        // Same refusal rule for the password: an over-long or
        // non-UTF-8 line is never truncated or lossy-decoded
        // into a credential to verify. It fails like a bad
        // password, dummy verify included, so timing does not
        // distinguish it from a wrong password. A timeout
        // verifies nothing (there is no complete credential
        // to check, and a dummy verify would only pretend
        // otherwise), counts as no failure, and takes no
        // lockout delay: a slow typist or a walk-away must
        // not grief the account into the growing delay, and
        // echo is already restored by read_password. It is
        // audit-logged with the typed username (sanitized by
        // audit) because a half-authenticated prompt expiring
        // is a real event, unlike an idle username prompt;
        // reaching it costs a full password deadline, so it
        // cannot be spammed faster than that.
        let password = match read_password("Password: ", &mut input, password_timeout)? {
            ConsoleLine::Line(password) => password,
            ConsoleLine::TooLong | ConsoleLine::InvalidUtf8 => {
                let _ = shadow.verify(&user, "");
                failures += 1;
                audit(&user, "failure");
                println!("Login incorrect");
                thread::sleep(failure_delay(failures));
                continue;
            }
            ConsoleLine::Timeout => {
                audit(&user, "timeout");
                println!("Login timed out");
                continue;
            }
            ConsoleLine::Eof => return Ok(()),
        };
        // Only the admin account (or root with an explicit hash)
        // may use the console; other names fail like a bad password.
        let allowed = user == admin_user || (user == "root" && shadow.has_password("root"));
        // Verify first, allow-list second: an unknown or locked
        // name spends the dummy Argon2 verify
        // instead of short-circuiting past it, so failure
        // timing does not enumerate accounts.
        let verified = shadow.verify(&user, &password) && allowed;
        wipe_secret(password);
        if verified {
            audit(&user, "success");
            println!("Welcome, {user}.");
            if user == "root" {
                return exec_login_shell("root", "/root", None, &admin_user, admin_uid, admin_gid);
            }
            let home = format!("/var/home/{admin_user}");
            return exec_login_shell(
                &admin_user,
                &home,
                Some((admin_uid, admin_gid)),
                &admin_user,
                admin_uid,
                admin_gid,
            );
        }
        failures += 1;
        audit(&user, "failure");
        println!("Login incorrect");
        thread::sleep(failure_delay(failures));
    }
}

/// Run one shell command. Returns `false` when the shell should exit.
fn shell_command(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(command) = parts.next() else {
        return true;
    };
    let args: Vec<&str> = parts.collect();
    match command {
        "help" => shell_help(),
        "exit" | "logout" | "quit" => return false,
        "echo" => println!("{}", args.join(" ")),
        "pwd" => println!(
            "{}",
            env::current_dir()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|_| "?".into())
        ),
        "cd" => {
            let target = args.first().copied().unwrap_or("/root");
            if let Err(error) = env::set_current_dir(target) {
                println!("cd: {error}");
            }
        }
        "ls" => {
            let target = args.first().copied().unwrap_or(".");
            match fs::read_dir(target) {
                Ok(entries) => {
                    let mut names: Vec<String> = entries
                        .flatten()
                        .map(|entry| {
                            let name = entry.file_name().to_string_lossy().into_owned();
                            if entry.path().is_dir() {
                                format!("{name}/")
                            } else {
                                name
                            }
                        })
                        .collect();
                    names.sort();
                    for name in names {
                        println!("{name}");
                    }
                }
                Err(error) => println!("ls: {error}"),
            }
        }
        "cat" => match args.first() {
            Some(path) => match fs::read_to_string(path) {
                Ok(text) => print!("{text}"),
                Err(error) => println!("cat: {error}"),
            },
            None => println!("cat: needs a path"),
        },
        "ps" => {
            let ps_args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            let _ = ps_command(&ps_args);
        }
        "ip" => shell_ip(),
        "free" => {
            if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
                for line in meminfo.lines().take(4) {
                    println!("{line}");
                }
            }
        }
        "uptime" => {
            if let Ok(text) = fs::read_to_string("/proc/uptime") {
                println!(
                    "up {} seconds",
                    text.split_whitespace().next().unwrap_or("?")
                );
            }
        }
        "uname" => {
            let release = fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|text| text.trim().to_owned())
                .unwrap_or_else(|_| "?".into());
            let host = fs::read_to_string("/proc/sys/kernel/hostname")
                .map(|text| text.trim().to_owned())
                .unwrap_or_else(|_| "oxidation".into());
            println!("Linux {host} {release} x86_64 Oxidation/Pure");
        }
        "hostname" => println!(
            "{}",
            fs::read_to_string("/proc/sys/kernel/hostname")
                .map(|text| text.trim().to_owned())
                .unwrap_or_else(|_| "oxidation".into())
        ),
        "id" | "whoami" => {
            let uid = rustix::process::getuid().as_raw();
            let gid = rustix::process::getgid().as_raw();
            let user = env::var("OX_CONSOLE_USER")
                .or_else(|_| env::var("USER"))
                .unwrap_or_else(|_| "-".into());
            println!("uid={uid} gid={gid} user={user}");
        }
        "env" => {
            for (key, value) in env::vars() {
                println!("{key}={value}");
            }
        }
        "services" => {
            let svc_args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            let _ = services_command(&svc_args);
        }
        "run" => match args.split_first() {
            Some((program, rest)) => match Command::new(program).args(rest).status() {
                Ok(status) => println!("[{status}]"),
                Err(error) => println!("run: {error}"),
            },
            None => println!("run: needs a program"),
        },
        "get" | "wget" => match args.first() {
            Some(target) => shell_http_get(target),
            None => println!("get: needs host:port/path"),
        },
        "reboot" => {
            let _ = request_shutdown("reboot");
        }
        "poweroff" | "shutdown" | "halt" => {
            let _ = request_shutdown("poweroff");
        }
        other => {
            // Fall through to executing a program of that name, like
            // a real shell, so /bin tools work without `run`.
            match Command::new(other).args(&args).status() {
                Ok(_) => {}
                Err(error) => println!("oxsh: {other}: {error} (try `help`)"),
            }
        }
    }
    true
}

/// Read a whole file to a string; small helper for tests and shell.
pub fn read_trimmed(path: &Path) -> Option<String> {
    let mut text = String::new();
    File::open(path).ok()?.read_to_string(&mut text).ok()?;
    Some(text.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn poll_delay_backs_off_to_the_old_flat_poll() {
        for cap in [
            Duration::from_millis(10),
            Duration::from_millis(100),
            Duration::from_millis(200),
        ] {
            assert_eq!(poll_delay(0, cap), Duration::from_micros(100));
            assert!(poll_delay(3, cap) < Duration::from_millis(1));
            for attempt in 0..32 {
                assert!(poll_delay(attempt, cap) <= poll_delay(attempt + 1, cap));
                assert!(poll_delay(attempt, cap) <= cap);
            }
            assert_eq!(poll_delay(u32::MAX, cap), cap);
        }
        assert_eq!(
            poll_delay(7, Duration::from_millis(10)),
            Duration::from_millis(10)
        );
        assert_eq!(
            poll_delay(10, Duration::from_millis(100)),
            Duration::from_millis(100)
        );
        assert_eq!(
            poll_delay(11, Duration::from_millis(200)),
            Duration::from_millis(200)
        );
    }

    #[test]
    fn stage2_requires_pid1_env_and_matching_handoff() {
        let handoff = stage2_handoff_contents("/dev/vda2", "/dev/vda4");
        // Legitimate stage-1 -> stage-2 handoff.
        assert_eq!(
            decide_stage(
                1,
                Some("2"),
                Some("/dev/vda2"),
                Some("/dev/vda4"),
                Some(&handoff)
            ),
            StageDecision::Stage2 {
                root_device: "/dev/vda2".into(),
                var_device: "/dev/vda4".into(),
            }
        );
        // No marker: ordinary stage 1 (initramfs / direct kernel).
        assert_eq!(
            decide_stage(1, None, None, None, None),
            StageDecision::Stage1
        );
        // A stale handoff alone never promotes stage 1.
        assert_eq!(
            decide_stage(1, None, None, None, Some(&handoff)),
            StageDecision::Stage1
        );
    }

    #[test]
    fn forged_stage2_marker_is_refused() {
        let handoff = stage2_handoff_contents("/dev/vda2", "/dev/vda4");
        // Cmdline-fed env trio, no handoff file: the kernel puts
        // unknown NAME=value tokens in init's env, so this is
        // exactly what a bootloader-edited cmdline produces.
        assert!(matches!(
            decide_stage(1, Some("2"), Some("/dev/vda2"), Some("/dev/vda4"), None),
            StageDecision::Refused(_)
        ));
        // Handoff naming different devices than the env.
        assert!(matches!(
            decide_stage(
                1,
                Some("2"),
                Some("/dev/sda2"),
                Some("/dev/sda4"),
                Some(&handoff)
            ),
            StageDecision::Refused(_)
        ));
        // Missing device env, implausible devices, empty handoff.
        assert!(matches!(
            decide_stage(1, Some("2"), None, Some("/dev/vda4"), Some(&handoff)),
            StageDecision::Refused(_)
        ));
        assert!(matches!(
            decide_stage(
                1,
                Some("2"),
                Some("unknown"),
                Some("/dev/vda4"),
                Some(&handoff)
            ),
            StageDecision::Refused(_)
        ));
        assert!(matches!(
            decide_stage(1, Some("2"), Some("/dev/vda2"), Some("/dev/vda4"), Some("")),
            StageDecision::Refused(_)
        ));
        // Even a perfect trio+handoff is refused outside PID 1
        // (an admin shell re-running --pure is not stage 2).
        assert!(matches!(
            decide_stage(
                4242,
                Some("2"),
                Some("/dev/vda2"),
                Some("/dev/vda4"),
                Some(&handoff)
            ),
            StageDecision::Refused(_)
        ));
    }

    #[test]
    fn unknown_stage_value_fails_closed() {
        for value in ["", "1", "3", "2 ", " 2", "true", "stage2"] {
            assert!(
                matches!(
                    decide_stage(1, Some(value), None, None, None),
                    StageDecision::Refused(_)
                ),
                "OX_PURE_STAGE={value:?} must be refused, not guessed"
            );
        }
    }

    #[test]
    fn build_services_clears_every_service_environment() {
        // agent/web/ssh (plain and uid-dropped forms) all spawn
        // cleared with only the HOME/PATH allowlist configured;
        // documented OXIDATION_WEB_*/OX_AGENT_* knobs arrive via
        // argv or env_file=, never PID 1 inheritance.
        let config = PureConfig::parse(
            "service=agent:/bin/oxidation-agent\n\
             service=web:/bin/oxidation-web --bind 127.0.0.1:9091\n\
             service=ssh@1000:1000:/bin/oxidation-ssh-beta serve --listen 0.0.0.0:22\n",
        )
        .unwrap();
        let services = build_services(
            &config,
            &crate::selinux::Outcome {
                state: "permissive-fallback",
                policy_loaded: false,
                detail: String::new(),
            },
        )
        .unwrap();
        assert_eq!(services.len(), 3);
        for service in &services {
            assert!(service.clear_environment, "{}", service.name);
            assert_eq!(
                service.environment.0,
                [
                    ("HOME".to_owned(), "/root".to_owned()),
                    ("PATH".to_owned(), "/bin:/usr/bin".to_owned()),
                ],
                "{}",
                service.name
            );
        }
    }

    #[test]
    fn bare_service_program_resolves_against_pinned_path_only() {
        let mut bare = vec!["oxidation-agent".to_string(), "--flag".to_string()];
        resolve_service_program(&mut bare, |candidate| {
            candidate == Path::new("/usr/bin/oxidation-agent")
        });
        assert_eq!(bare, ["/usr/bin/oxidation-agent", "--flag"]);
        // Absolute and relative-with-separator programs are the
        // config author's explicit choice, left as given.
        for given in ["/bin/oxidation-agent", "./agent"] {
            let mut argv = vec![given.to_string()];
            resolve_service_program(&mut argv, |_| true);
            assert_eq!(argv, [given]);
        }
        // Found nowhere: left bare so the spawn fails per
        // service, not the whole boot.
        let mut missing = vec!["nope".to_string()];
        resolve_service_program(&mut missing, |_| false);
        assert_eq!(missing, ["nope"]);
    }

    #[test]
    fn run_oneshot_clears_the_environment() {
        std::env::set_var("OX_TEST_ONESHOT_MARKER", "cmdline-fed");
        let temp = crate::test_support::TempDir::new();
        let out = temp.0.join("oneshot.out");
        let script = format!(
            "printf '%s|%s' \"${{OX_TEST_ONESHOT_MARKER-unset}}\" \"$PATH\" > {}",
            out.display()
        );
        let ok = run_oneshot(
            "test",
            "/bin/sh",
            &["-c", &script],
            &crate::selinux::Outcome {
                state: "permissive-fallback",
                policy_loaded: false,
                detail: String::new(),
            },
        );
        std::env::remove_var("OX_TEST_ONESHOT_MARKER");
        assert!(ok);
        assert_eq!(
            fs::read_to_string(&out).unwrap(),
            "unset|/bin:/usr/bin:/sbin:/usr/sbin"
        );
    }

    #[test]
    fn rotate_web_token_replaces_value_and_keeps_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = crate::test_support::TempDir::new();
        let path = temp.0.join("web-token");
        std::fs::write(&path, format!("{}\n", "a".repeat(64))).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        rotate_web_token(&path, 1000, 1000, false).unwrap();
        let first = std::fs::read_to_string(&path).unwrap();
        assert_eq!(first.len(), 65, "64 hex chars + newline");
        assert!(first.trim().bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(first.trim(), "a".repeat(64));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        rotate_web_token(&path, 1000, 1000, false).unwrap();
        let second = std::fs::read_to_string(&path).unwrap();
        assert_ne!(first, second, "rotation must change the token");
        // No temp file is left behind.
        assert!(!temp
            .0
            .join(format!(".web-token.tmp-{}", std::process::id()))
            .exists());
    }

    #[test]
    fn rotate_web_token_refuses_symlink() {
        let temp = crate::test_support::TempDir::new();
        let target = temp.0.join("elsewhere");
        std::fs::write(&target, "keep me\n").unwrap();
        let path = temp.0.join("web-token");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let error = rotate_web_token(&path, 1000, 1000, false).unwrap_err();
        assert!(error.contains("symlink"), "{error}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me\n");
    }

    #[test]
    fn shutdown_authorizes_root_and_admin_only() {
        assert!(shutdown_authorized(0, 1000));
        assert!(shutdown_authorized(1000, 1000));
        assert!(!shutdown_authorized(1001, 1000));
        assert!(!shutdown_authorized(999, 1000));
    }

    #[test]
    fn config_parse_and_cmdline_override() {
        let mut config = PureConfig::parse(
            "hostname=pure-test\nip_mode=static\nstatic_addr=192.168.1.50/24\ngateway=192.168.1.1\ndns=1.1.1.1, 9.9.9.9\nmodule=/lib/modules/virtio_net.ko\nservice=agent:/bin/oxidation-agent\nservice=ssh@1000:1000:/bin/oxidation-ssh-beta serve --listen 0.0.0.0:2222\n",
        )
        .unwrap();
        assert_eq!(config.hostname, "pure-test");
        assert_eq!(config.ip_mode, IpMode::Static);
        assert_eq!(config.dns.len(), 2);
        assert_eq!(config.modules.len(), 1);
        let services = build_services(
            &config,
            &crate::selinux::Outcome {
                state: "permissive-fallback",
                policy_loaded: false,
                detail: String::new(),
            },
        )
        .unwrap();
        assert_eq!(services.len(), 2);
        assert_eq!(services[1].user, Some(1000));
        assert_eq!(services[1].group, Some(1000));
        // ssh is the admin session entry: inside the delegated
        // user slice. Other services stay under oxidation.slice.
        assert_eq!(
            services[1].cgroup_parent.as_deref(),
            Some("user-1000.slice")
        );
        assert_eq!(services[0].cgroup_parent, None);

        config.apply_cmdline("console=ttyS0 ox.ip=10.0.2.15/24,10.0.2.2,10.0.2.3 ox.hostname=vm1");
        assert_eq!(config.hostname, "vm1");
        assert_eq!(config.static_addr, Ipv4Addr::new(10, 0, 2, 15));
        assert_eq!(config.gateway, Some(Ipv4Addr::new(10, 0, 2, 2)));
        assert!(config.ip_from_cmdline);
    }

    #[test]
    fn dual_console_from_pure_conf_and_cmdline() {
        // Shipped shape: pure.conf lists tty0 first (bare-metal
        // VGA), GRUB cmdline names ttyS0 then tty0. Both must be
        // served, tty0 first, no duplicates.
        let mut config = PureConfig::parse("console=/dev/tty0,/dev/ttyS0\n").unwrap();
        config.apply_cmdline("console=ttyS0,115200 console=tty0 loglevel=7");
        assert_eq!(
            config.consoles(),
            vec![PathBuf::from("/dev/tty0"), PathBuf::from("/dev/ttyS0")]
        );
        // Installed disk: bootloader passes only console=ttyS0,
        // pure.conf still contributes tty0.
        let mut installed = PureConfig::parse("console=/dev/tty0,/dev/ttyS0\n").unwrap();
        installed.apply_cmdline("console=ttyS0 oxidation.slot=a");
        assert_eq!(
            installed.consoles(),
            vec![PathBuf::from("/dev/tty0"), PathBuf::from("/dev/ttyS0")]
        );
        // Legacy single-console config + serial cmdline still
        // gains the serial console.
        let mut legacy = PureConfig::parse("console=/dev/tty0\n").unwrap();
        legacy.apply_cmdline("console=ttyS0,115200 console=tty0");
        assert_eq!(
            legacy.consoles(),
            vec![PathBuf::from("/dev/tty0"), PathBuf::from("/dev/ttyS0")]
        );
        // apply_cmdline runs twice at boot; no duplicates.
        legacy.apply_cmdline("console=ttyS0,115200 console=tty0");
        assert_eq!(legacy.consoles().len(), 2);
        // A traversal-shaped console= token is ignored, never
        // opened as a path by PID 1.
        let mut hostile = PureConfig::default();
        hostile.apply_cmdline("console=../../etc/passwd console=ttyS0");
        assert_eq!(
            hostile.consoles(),
            vec![PathBuf::from("/dev/tty0"), PathBuf::from("/dev/ttyS0")]
        );
        // Empty console list is a config error, not silence.
        assert!(PureConfig::parse("console=\n").is_err());
    }

    #[test]
    fn log_mirror_reaches_serial_without_duplicating_vga() {
        let consoles = vec![PathBuf::from("/dev/tty0"), PathBuf::from("/dev/ttyS0")];
        // Shipped GRUB: stderr is /dev/console == tty0 (active
        // list last entry), so only serial needs the copy.
        assert_eq!(
            mirror_targets("/dev/console", Some("tty0"), &consoles),
            vec![PathBuf::from("/dev/ttyS0")]
        );
        // Installed disk: /dev/console == ttyS0, mirror to VGA.
        assert_eq!(
            mirror_targets("/dev/console", Some("ttyS0"), &consoles),
            vec![PathBuf::from("/dev/tty0")]
        );
        // No sysfs evidence: assume tty0 (shipped order).
        assert_eq!(
            mirror_targets("/dev/console", None, &consoles),
            vec![PathBuf::from("/dev/ttyS0")]
        );
        // stderr directly on a device: mirror to the other.
        assert_eq!(
            mirror_targets("/dev/ttyS0", Some("ttyS0"), &consoles),
            vec![PathBuf::from("/dev/tty0")]
        );
        // stderr elsewhere (pipe/file): mirror to both.
        assert_eq!(mirror_targets("pipe:[123]", None, &consoles), consoles);
    }

    #[test]
    fn wifi_defaults_on_and_can_be_disabled() {
        assert!(PureConfig::default().wifi);
        let mut config = PureConfig::parse("wifi=off\n").unwrap();
        assert!(!config.wifi);
        config.apply_cmdline("ox.wifi=on");
        assert!(config.wifi);
        config.apply_cmdline("ox.wifi=off");
        assert!(!config.wifi);
    }

    #[test]
    fn wifi_interface_choice_prefers_associated_then_wired() {
        let names = vec!["eth0".to_string(), "wlan0".to_string()];
        let wireless = |name: &str| name == "wlan0";
        assert_eq!(
            choose_interface(&names, Some("wlan0"), wireless).as_deref(),
            Some("wlan0"),
            "associated wireless wins DHCP"
        );
        assert_eq!(
            choose_interface(&names, None, wireless).as_deref(),
            Some("eth0"),
            "unassociated wireless must not win by sort order"
        );
        let wifi_only = vec!["wlan0".to_string()];
        assert_eq!(
            choose_interface(&wifi_only, None, wireless).as_deref(),
            Some("wlan0")
        );
        assert_eq!(choose_interface(&[], None, wireless), None);
        assert_eq!(
            choose_interface(&names, Some("wlan9"), wireless).as_deref(),
            Some("eth0"),
            "stale ready iface falls back to wired"
        );
    }

    #[test]
    fn wifi_restart_budget_is_bounded_and_decision_not_restarted() {
        assert_eq!(wifi_restart_delay(0, true), None, "wired-only decision");
        assert_eq!(wifi_restart_delay(0, false), Some(Duration::from_secs(5)));
        assert_eq!(wifi_restart_delay(1, false), Some(Duration::from_secs(15)));
        assert_eq!(wifi_restart_delay(2, false), Some(Duration::from_secs(45)));
        assert_eq!(wifi_restart_delay(WIFI_MAX_RESTARTS, false), None);
    }

    #[test]
    fn wifi_dhcp_only_when_lease_needs_it() {
        // Late first association, no settled lease: DHCP.
        assert!(wifi_dhcp_needed(true, true, false, false));
        // Reconnect under a wireless lease: DHCP again.
        assert!(wifi_dhcp_needed(true, true, true, true));
        // Settled wired lease: never disturbed.
        assert!(!wifi_dhcp_needed(true, true, true, false));
        // Static mode: operator chose addressing.
        assert!(!wifi_dhcp_needed(true, false, false, false));
        // No new association: nothing.
        assert!(!wifi_dhcp_needed(false, true, false, false));
        assert_eq!(
            wifi_ready_iface("iface=wlan0\nssid=IEEE\n").as_deref(),
            Some("wlan0")
        );
        assert_eq!(wifi_ready_iface("ssid=IEEE\n"), None);
        assert_eq!(wifi_ready_iface("iface=\n"), None);
    }

    #[test]
    fn wizard_defaults_on_and_cmdline_can_disable() {
        let config = PureConfig::default();
        assert!(config.firstboot_wizard);
        assert_eq!(config.firstboot_wizard_timeout_secs, 600);
        assert!(!config.ip_from_cmdline);

        let mut config =
            PureConfig::parse("firstboot_wizard=off\nfirstboot_wizard_timeout_secs=30\n").unwrap();
        assert!(!config.firstboot_wizard);
        assert_eq!(config.firstboot_wizard_timeout_secs, 30);
        config.apply_cmdline("ox.wizard=on ox.wizard_timeout=45");
        assert!(config.firstboot_wizard);
        assert_eq!(config.firstboot_wizard_timeout_secs, 45);
        config.apply_cmdline("ox.wizard=off ox.wizard_timeout=1");
        assert!(!config.firstboot_wizard);
        assert_eq!(
            config.firstboot_wizard_timeout_secs, 45,
            "out-of-range cmdline timeout is ignored, not clamped silently"
        );
        assert!(PureConfig::parse("firstboot_wizard_timeout_secs=1\n").is_err());
    }

    #[test]
    fn getty_rerun_uses_configured_wizard_timeout() {
        // PID 1's env value (pure.conf + cmdline override, the
        // boot-time value) wins over the file.
        assert_eq!(
            wizard_timeout_secs(Some("45"), Some("firstboot_wizard_timeout_secs=30\n")),
            45
        );
        // Manually started getty: pure.conf is the source.
        assert_eq!(
            wizard_timeout_secs(None, Some("firstboot_wizard_timeout_secs=30\n")),
            30
        );
        // Invalid values fall through, never reach firstboot
        // (it rejects out-of-range timeouts outright).
        assert_eq!(
            wizard_timeout_secs(Some("1"), Some("firstboot_wizard_timeout_secs=30\n")),
            30
        );
        assert_eq!(wizard_timeout_secs(Some("soon"), Some("bogus")), 600);
        assert_eq!(wizard_timeout_secs(None, None), 600);
        // The rerun argv carries the configured value, on this
        // getty's own console.
        let args = firstboot_setup_args("oxidation", 1000, 1000, 45, Some("/dev/ttyS0"));
        let timeout_at = args
            .iter()
            .position(|arg| arg == "--wizard-timeout-secs")
            .unwrap();
        assert_eq!(args[timeout_at + 1], "45");
        assert_eq!(args[args.len() - 2], "--wizard-console");
        assert_eq!(args[args.len() - 1], "/dev/ttyS0");
        let args = firstboot_setup_args("oxidation", 1000, 1000, 600, None);
        assert!(!args.iter().any(|arg| arg == "--wizard-console"));
    }

    #[test]
    fn sane_console_modes_restore_signal_canonical_echo() {
        use rustix::termios::LocalModes;
        // A wizard/oxsh leftover: no ISIG/ICANON/ECHO.
        let modes = sane_console_local_modes(LocalModes::empty());
        assert!(modes.contains(LocalModes::ISIG));
        assert!(modes.contains(LocalModes::ICANON));
        assert!(modes.contains(LocalModes::ECHO));
        assert!(modes.contains(LocalModes::IEXTEN));
        // Unrelated modes are preserved, not blanket-set.
        assert!(!modes.contains(LocalModes::NOFLSH));
    }

    #[test]
    fn login_shell_defaults_to_brush_bin_sh_with_oxsh_fallback() {
        // Shipped default: brush as /bin/sh is the login shell.
        assert_eq!(PureConfig::default().shell, PathBuf::from("/bin/sh"));
        assert_eq!(login_shell_args(Path::new("/bin/sh")), vec!["-l"]);
        assert_eq!(login_shell_args(Path::new("/bin/brush")), vec!["-l"]);
        // oxsh stays selectable (pure.conf shell=/bin/oxsh) and is
        // the exec-failure fallback; it needs its mode flag.
        assert_eq!(
            login_shell_args(Path::new("/bin/oxsh")),
            vec!["--pure-shell"]
        );
        let config = PureConfig::parse("shell=/bin/oxsh\n").unwrap();
        assert_eq!(config.shell, PathBuf::from("/bin/oxsh"));
    }

    #[test]
    fn var_choice_foreign_partition_does_not_fail_close_live_boot() {
        let foreign = vec![("/dev/sda4".to_string(), Some("Recovery".to_string()))];
        assert!(matches!(
            choose_var_device(&foreign, false),
            VarChoice::Ephemeral(_)
        ));
        assert!(matches!(
            choose_var_device(&foreign, true),
            VarChoice::Failed(_)
        ));
        // Labelled var later in the list beats a foreign device first.
        let mixed = vec![
            ("/dev/sda4".to_string(), Some("Recovery".to_string())),
            (
                "/dev/nvme0n1p4".to_string(),
                Some("oxidation-var".to_string()),
            ),
        ];
        assert_eq!(
            choose_var_device(&mixed, false),
            VarChoice::Mount("/dev/nvme0n1p4".to_string())
        );
        assert!(matches!(
            choose_var_device(&[], false),
            VarChoice::Ephemeral(_)
        ));
        assert!(matches!(choose_var_device(&[], true), VarChoice::Failed(_)));
    }

    #[test]
    fn passwd_materialisation_adds_seed_admin_once() {
        let existing = "root:x:0:0:root:/root:/bin/oxsh\noxidation:x:1000:1000:Oxidation admin:/var/home/oxidation:/bin/oxsh\n";
        let rendered =
            passwd_with_admin(existing, "seedadmin", 1000, 1000, Path::new("/bin/oxsh")).unwrap();
        assert!(rendered
            .contains("seedadmin:x:1000:1000:Oxidation admin:/var/home/seedadmin:/bin/oxsh"));
        assert_eq!(
            passwd_with_admin(&rendered, "seedadmin", 1000, 1000, Path::new("/bin/oxsh")),
            None,
            "existing admin is not duplicated"
        );
        assert_eq!(
            passwd_with_admin(existing, "oxidation", 1000, 1000, Path::new("/bin/oxsh")),
            None
        );
        let group = group_with_admin("root:x:0:\n", "seedadmin", 1000).unwrap();
        assert!(group.contains("seedadmin:x:1000:"));
        assert_eq!(group_with_admin(&group, "seedadmin", 1000), None);
    }

    #[test]
    fn seed_network_conf_parses_with_pure_config_parser() {
        // The exact shape oxidation-pure-firstboot writes to
        // /var/lib/oxidation/network.conf from an OXSEED seed.
        let net = PureConfig::parse(
            "# Written by oxidation-pure-firstboot from the first-boot seed.\n\
             ip_mode=static\nstatic_addr=192.168.1.50/24\ngateway=192.168.1.1\ndns=1.1.1.1,9.9.9.9\n",
        )
        .unwrap();
        assert_eq!(net.ip_mode, IpMode::Static);
        assert_eq!(net.static_addr, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(net.gateway, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(net.dns.len(), 2);
    }

    #[test]
    fn guard_and_firstboot_default_on_and_slot_requires_var() {
        let mut config = PureConfig::default();
        assert!(config.guard, "guard must be on by default in Pure");
        assert!(config.firstboot);
        assert!(!config.var_required);
        config.apply_cmdline("console=ttyS0 oxidation.slot=b");
        assert_eq!(config.slot, Some('b'));
        assert!(config.var_required, "installed disk requires var");
        let parsed =
            PureConfig::parse("guard=off\nvar_device=/dev/vda4\nadmin_user=chris\n").unwrap();
        assert!(!parsed.guard);
        assert_eq!(parsed.var_device, "/dev/vda4");
        assert_eq!(parsed.admin_user, "chris");
        assert!(PureConfig::parse("guard=maybe\n").is_err());
        assert!(config.switch_root, "switch_root on by default");
        assert_eq!(config.selinux, "enforcing");
        // Alpha tries enforcing (Chris 2026-12-25); permissive is
        // the documented fallback, bogus modes are refused.
        assert_eq!(
            PureConfig::parse("selinux=enforcing\n").unwrap().selinux,
            "enforcing"
        );
        let parsed = PureConfig::parse("switch_root=off\nselinux=permissive\n").unwrap();
        assert!(!parsed.switch_root);
        assert_eq!(parsed.selinux, "permissive");
        assert!(PureConfig::parse("selinux=bogus\n").is_err());
        config.apply_cmdline("ox.switch_root=off ox.selinux=off");
        assert!(!config.switch_root);
        assert_eq!(config.selinux, "off");
        config.apply_cmdline("ox.selinux=bogus");
        assert_eq!(config.selinux, "permissive");
        assert!(PureConfig::parse("admin_uid=0\n").is_err());
        assert!(PureConfig::parse("admin_user=root\n").is_err());
    }

    #[test]
    fn ip_args_accept_read_only_forms_and_refuse_mutation() {
        let v = |x: &[&str]| x.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        for args in [
            &[][..],
            &["addr"][..],
            &["a"][..],
            &["link", "show"][..],
            &["route"][..],
            &["r", "list"][..],
        ] {
            assert_eq!(parse_ip_args(&v(args)), Ok(false), "{args:?}");
        }
        assert_eq!(parse_ip_args(&v(&["--help"])), Ok(true));
        // No netlink writer behind this: mutating forms fail loudly.
        for args in [
            &["addr", "add", "10.0.0.2/24", "dev", "eth0"][..],
            &["link", "set", "eth0", "up"][..],
            &["-j", "addr"][..],
            &["neigh"][..],
        ] {
            assert!(parse_ip_args(&v(args)).is_err(), "{args:?}");
        }
    }

    #[test]
    fn oxhelp_names_host_address_web_tunnel_and_service_truth() {
        let text = format_oxhelp("pure-01", Some("192.168.1.50"), "oxidation");
        assert!(
            text.contains("Oxidation Pure on pure-01 (192.168.1.50)"),
            "{text}"
        );
        assert!(text.contains("ssh oxidation@192.168.1.50"), "{text}");
        // Web UI is loopback by default: the tunnel, never a LAN URL.
        assert!(text.contains("http://127.0.0.1:9091"), "{text}");
        assert!(
            text.contains("ssh -L 9091:127.0.0.1:9091 oxidation@192.168.1.50"),
            "{text}"
        );
        assert!(!text.contains("http://192.168.1.50:9091"), "{text}");
        for cmd in [
            "services",
            "ps aux",
            "ip",
            "oxctl doctor",
            "oxctl net",
            "oxctl service",
            "oxctl help",
            "oxpkg help",
            "reboot",
        ] {
            assert!(text.contains(cmd), "missing {cmd}: {text}");
        }
        // Honest about the missing start/stop surface.
        assert!(text.contains("no start/stop command yet"), "{text}");
    }

    #[test]
    fn oxhelp_without_address_points_at_ip_not_a_guess() {
        let text = format_oxhelp("oxidation", None, "oxidation");
        assert!(text.contains("Address not assigned yet; run: ip"), "{text}");
        assert!(text.contains("oxctl net"), "{text}");
        assert!(text.contains("http://127.0.0.1:9091"), "{text}");
        assert!(!text.contains("ssh oxidation@"), "{text}");
    }

    #[test]
    fn ps_args_accept_common_forms() {
        let parse = |args: &[&str]| {
            parse_ps_args(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        };
        assert_eq!(parse(&[]), Ok(PsAction::List(None)));
        assert_eq!(parse(&["aux"]), Ok(PsAction::List(None)));
        assert_eq!(parse(&["-ef"]), Ok(PsAction::List(None)));
        assert_eq!(parse(&["-e", "-f"]), Ok(PsAction::List(None)));
        assert_eq!(parse(&["--help"]), Ok(PsAction::Help));
        assert_eq!(parse(&["-p", "1"]), Ok(PsAction::List(Some(vec![1]))));
        assert_eq!(
            parse(&["-p", "1,42", "-p", "7"]),
            Ok(PsAction::List(Some(vec![1, 42, 7])))
        );
        assert_eq!(parse(&["-p42"]), Ok(PsAction::List(Some(vec![42]))));
        assert_eq!(parse(&["--pid=42"]), Ok(PsAction::List(Some(vec![42]))));
        assert_eq!(parse(&["42"]), Ok(PsAction::List(Some(vec![42]))));
    }

    #[test]
    fn ps_args_reject_unknown_flags() {
        let parse = |args: &[&str]| {
            parse_ps_args(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
        };
        for args in [
            vec!["-Z"],
            vec!["--sort=-pid"],
            vec!["-o", "pid,comm"],
            vec!["auxf"],
            vec!["-p"],
            vec!["-p", "0"],
            vec!["-p", "ssh"],
            vec!["-p", "1,,2"],
        ] {
            assert!(parse(&args).is_err(), "{args:?} must be rejected");
        }
    }

    #[test]
    fn ready_marker_services_parse() {
        assert_eq!(
            parse_ready_services("ready pid=1 services=agent,web,ssh var=persistent guard=on\n"),
            vec!["agent", "web", "ssh"]
        );
        assert_eq!(
            parse_ready_services("ready pid=1 services= var=x\n"),
            Vec::<String>::new()
        );
        assert_eq!(parse_ready_services("nonsense\n"), Vec::<String>::new());
    }

    #[test]
    fn service_executables_parse_all_entry_forms() {
        let config = "hostname=x\n\
            service=agent:/bin/oxidation-agent\n\
            service=ssh@1000:1000:/bin/oxidation-ssh-beta serve --listen 0.0.0.0:22\n\
            service=web[cgroup_parent=user-1000.slice]:/bin/oxidation-web --bind 127.0.0.1:9091\n\
            service=broken\n";
        assert_eq!(
            parse_service_executables(config),
            vec![
                ("agent".to_owned(), "oxidation-agent".to_owned()),
                ("ssh".to_owned(), "oxidation-ssh-beta".to_owned()),
                ("web".to_owned(), "oxidation-web".to_owned()),
            ]
        );
    }

    #[test]
    fn proc_stat_parse_handles_parens_in_comm() {
        assert_eq!(
            parse_proc_stat("42 (oxidation-ssh-b) S 1 42 42"),
            Some(('S', 1))
        );
        assert_eq!(parse_proc_stat("7 (weird ) name) R 1 7 7"), Some(('R', 1)));
        assert_eq!(parse_proc_stat("garbage"), None);
    }

    #[test]
    fn service_rows_match_pid1_children_and_report_missing() {
        let proc = |pid, ppid, state, comm: &str, exe: &str| ProcInfo {
            pid,
            ppid,
            state,
            comm: comm.to_owned(),
            exe_base: exe.to_owned(),
            rss: "VmRSS:    1024 kB".to_owned(),
        };
        let names = vec!["agent".to_owned(), "ssh".to_owned(), "web".to_owned()];
        let executables = vec![
            ("agent".to_owned(), "oxidation-agent".to_owned()),
            ("ssh".to_owned(), "oxidation-ssh-beta".to_owned()),
            ("web".to_owned(), "oxidation-web".to_owned()),
        ];
        let procs = vec![
            // A same-named process that is not PID 1's child must
            // not win over the real service.
            proc(900, 500, 'S', "oxidation-agent", "oxidation-agent"),
            proc(10, 1, 'S', "oxidation-agent", "oxidation-agent"),
            // exe unreadable (other uid): truncated comm matches.
            proc(11, 1, 'R', "oxidation-ssh-b", ""),
        ];
        let rows = service_rows(&names, &executables, &procs);
        assert_eq!(rows[0].pid, Some(10));
        assert_eq!(rows[0].state, "sleeping");
        assert_eq!(rows[1].pid, Some(11));
        assert_eq!(rows[1].state, "running");
        assert_eq!(rows[2].pid, None);
        assert_eq!(rows[2].state, "not running");
    }

    #[test]
    fn seed_identity_present_checks_keys_and_shadow() {
        let var = std::env::temp_dir().join(format!(
            "oxidation-seed-identity-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&var);
        fs::create_dir_all(var.join("lib/oxidation")).unwrap();
        assert!(!seed_identity_present(&var, "oxidation"));
        // Recorded admin with keys counts, configured name alone
        // does not.
        fs::write(var.join("lib/oxidation/admin-user"), "seedadmin\n").unwrap();
        assert!(!seed_identity_present(&var, "oxidation"));
        let ssh_dir = var.join("home/seedadmin/.ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(ssh_dir.join("authorized_keys"), "ssh-ed25519 AAAA test\n").unwrap();
        assert!(seed_identity_present(&var, "oxidation"));
        // Console shadow alone also counts.
        let _ = fs::remove_dir_all(var.join("home"));
        fs::create_dir_all(var.join("lib/oxidation/console")).unwrap();
        fs::write(
            var.join("lib/oxidation/console/shadow"),
            "oxidation:$argon2id$hash\n",
        )
        .unwrap();
        assert!(seed_identity_present(&var, "oxidation"));
        let _ = fs::remove_dir_all(&var);
    }

    #[test]
    fn fail_closed_strips_network_services_only() {
        let services = vec![
            "agent:/bin/oxidation-agent".to_string(),
            "web:/bin/oxidation-web".to_string(),
            "ssh@1000:1000:/bin/oxidation-ssh-beta serve".to_string(),
            "metrics:/bin/metrics".to_string(),
        ];
        assert_eq!(
            fail_closed_services(&services),
            vec!["metrics:/bin/metrics".to_string()]
        );
    }

    #[test]
    fn ready_marker_requires_services_and_no_fail_closed() {
        // Healthy boot: services started, nothing withheld.
        assert!(boot_ready(None, 3));
        // Switch-root / guard / credential failure: network
        // services withheld, never ready even if a non-network
        // service survived the fail-closed filter.
        assert!(!boot_ready(Some("switch_root failed: boom"), 0));
        assert!(!boot_ready(Some("guard apply failed"), 1));
        // No services configured/started is not ready either.
        assert!(!boot_ready(None, 0));
    }

    #[test]
    fn shipped_pure_conf_parses() {
        // The canonical config both rootfs builders install
        // verbatim (packaging/pure/pure.conf) must always parse:
        // switch_root refuses a slot root whose pure.conf does not.
        let text = include_str!("../../../packaging/pure/pure.conf");
        let config = PureConfig::parse(text).expect("shipped pure.conf parses");
        assert_eq!(config.services.len(), 3);
        assert!(config.guard);
    }

    #[test]
    fn config_rejects_unknown_keys() {
        assert!(PureConfig::parse("ipmode=dhcp\n").is_err());
        assert!(PureConfig::parse("ip_mode=bogus\n").is_err());
    }

    #[test]
    fn config_caps_network_and_hostname_values() {
        // Regression (run-1955 fuzz slice 2): pure.conf accepted a
        // /0 static prefix (the seed parser refuses it), an
        // unbounded dhcp_timeout_ms (a typo stalls boot
        // networking for hours), and any hostname= value.
        for bad in [
            "static_addr=192.168.1.50/0\n",
            "static_addr=192.168.1.50/33\n",
            "dhcp_timeout_ms=0\n",
            "dhcp_timeout_ms=60001\n",
            "dhcp_timeout_ms=20009500\n",
            "hostname=\n",
            "hostname=-bad-\n",
            "hostname=Bad_Host\n",
            "hostname=a..b\n",
        ] {
            assert!(PureConfig::parse(bad).is_err(), "should reject {bad:?}");
        }
        let config = PureConfig::parse(
            "hostname=pure-01.example\nstatic_addr=192.168.1.50/32\n\
             dhcp_timeout_ms=60000\n",
        )
        .unwrap();
        assert_eq!(config.hostname, "pure-01.example");
        assert_eq!(config.static_prefix, 32);
        assert_eq!(config.dhcp_timeout, Duration::from_millis(60_000));
        // The cmdline path applies the same bounds by ignoring an
        // invalid token instead of replacing a valid value.
        let mut config = PureConfig::parse("hostname=pure-01\n").unwrap();
        config.apply_cmdline("ox.hostname=Bad_Host ox.ip=10.0.2.15/0");
        assert_eq!(config.hostname, "pure-01");
        assert_eq!(config.static_prefix, 24);
        assert_eq!(config.ip_mode, IpMode::Dhcp);
    }

    #[test]
    fn netlink_messages_are_well_formed() {
        let mut message = Vec::new();
        nl_header(&mut message, RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK, 7);
        message.extend_from_slice(&[2, 24, 0, 0]);
        message.extend_from_slice(&2u32.to_ne_bytes());
        nl_attr(&mut message, 2, &[10, 0, 2, 15]).unwrap();
        let message = nl_finish(message);
        assert_eq!(
            u32::from_ne_bytes([message[0], message[1], message[2], message[3]]) as usize,
            message.len()
        );
        assert!(message.len().is_multiple_of(4));
    }

    #[test]
    fn permissions_helper_is_used() {
        // Guards against an unused-import regression if the shell
        // grows mode-aware listing later.
        let mode = fs::metadata(".").unwrap().permissions().mode();
        assert!(mode > 0);
    }

    #[test]
    fn kernel_os_error_min_does_not_overflow() {
        assert_eq!(kernel_os_error(-17).raw_os_error(), Some(17));
        let _ = kernel_os_error(i32::MIN);
    }
    #[test]
    fn nl_attr_refuses_oversized_payload() {
        // Exact u16 boundary: 65531 payload bytes + 4-byte
        // header = 65535. One more must refuse, not truncate.
        let mut message = Vec::new();
        nl_attr(&mut message, 2, &vec![0u8; 65_531]).unwrap();
        assert_eq!(u16::from_ne_bytes([message[0], message[1]]), u16::MAX);
        let mut message = Vec::new();
        assert!(nl_attr(&mut message, 2, &vec![0u8; 65_532]).is_err());
        assert!(message.is_empty(), "refused attr must not be half-written");
    }

    fn dhcp_reply(xid: u32, mac: [u8; 6], kind: u8, yiaddr: Ipv4Addr) -> Vec<u8> {
        let mut packet = vec![0u8; 240];
        packet[0] = 2;
        packet[1] = 1;
        packet[2] = 6;
        packet[4..8].copy_from_slice(&xid.to_be_bytes());
        packet[16..20].copy_from_slice(&yiaddr.octets());
        packet[28..34].copy_from_slice(&mac);
        packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
        packet.extend_from_slice(&[53, 1, kind, 255]);
        packet
    }

    #[test]
    fn dhcp_reply_strict_validation() {
        let mac = [0x02, 0, 0, 0, 0, 1];
        let addr = Ipv4Addr::new(192, 168, 1, 50);
        let good = dhcp_reply(7, mac, 2, addr);
        assert_eq!(parse_dhcp_reply(&good, 7, mac).unwrap().0, 2);
        // Not ours / malformed: wrong xid, wrong chaddr, bad
        // cookie, BOOTREQUEST, unusable yiaddr.
        assert!(parse_dhcp_reply(&good, 8, mac).is_none());
        assert!(parse_dhcp_reply(&good, 7, [0x02, 0, 0, 0, 0, 2]).is_none());
        let mut bad = good.clone();
        bad[236] = 0;
        assert!(parse_dhcp_reply(&bad, 7, mac).is_none());
        let mut bad = good.clone();
        bad[0] = 1;
        assert!(parse_dhcp_reply(&bad, 7, mac).is_none());
        for yiaddr in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 1, 9),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            assert!(parse_dhcp_reply(&dhcp_reply(7, mac, 5, yiaddr), 7, mac).is_none());
        }
        // Duplicate message type: first wins, never the smuggled
        // second value.
        let mut dup = dhcp_reply(7, mac, 2, addr);
        dup.truncate(243);
        dup.extend_from_slice(&[53, 1, 5, 255]);
        assert_eq!(parse_dhcp_reply(&dup, 7, mac).unwrap().0, 2);
        // Truncated option rejects the packet.
        let mut truncated = dhcp_reply(7, mac, 2, addr);
        truncated.truncate(243);
        truncated.extend_from_slice(&[3, 4, 192, 168]);
        assert!(parse_dhcp_reply(&truncated, 7, mac).is_none());
        // Two-byte message type is malformed, not an OFFER.
        let mut wide = dhcp_reply(7, mac, 2, addr);
        wide.truncate(240);
        wide.extend_from_slice(&[53, 2, 2, 0, 255]);
        assert!(parse_dhcp_reply(&wide, 7, mac).is_none());
    }

    #[test]
    fn dhcp_lease_rejects_noncontiguous_mask_and_bad_servers() {
        let addr = Ipv4Addr::new(192, 168, 1, 50);
        let mut options = BTreeMap::new();
        options.insert(1, vec![255, 0, 255, 0]);
        assert!(lease_from_reply(addr, &options).is_none());
        options.insert(1, vec![255, 255, 255, 0]);
        options.insert(3, vec![0, 0, 0, 0]);
        options.insert(6, vec![0, 0, 0, 0, 1, 1, 1, 1, 224, 0, 0, 1]);
        let lease = lease_from_reply(addr, &options).unwrap();
        assert_eq!(lease.prefix, 24);
        assert_eq!(lease.gateway, None);
        assert_eq!(lease.dns, vec![Ipv4Addr::new(1, 1, 1, 1)]);
    }

    #[test]
    fn dhcp_wait_ignores_stray_packets_until_our_reply() {
        let mac = [0x02, 0, 0, 0, 0, 1];
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dest = receiver.local_addr().unwrap();
        // Another client's OFFER and junk arrive first; ours last.
        sender
            .send_to(
                &dhcp_reply(99, mac, 2, Ipv4Addr::new(10, 0, 0, 9)),
                dest,
            )
            .unwrap();
        sender.send_to(b"not dhcp", dest).unwrap();
        sender
            .send_to(
                &dhcp_reply(7, mac, 2, Ipv4Addr::new(192, 168, 1, 50)),
                dest,
            )
            .unwrap();
        let (addr, _) =
            wait_dhcp_reply(&receiver, 7, mac, 2, Duration::from_secs(5)).unwrap();
        assert_eq!(addr, Ipv4Addr::new(192, 168, 1, 50));
    }
}
