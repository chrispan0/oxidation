//! Oxidation Pure container policy layer (alpha).
//!
//! youki is the low-level OCI runtime. This crate is the policy layer
//! above it: it decides the seccomp profile, capabilities, network guard
//! and storage layout for every container, and it fails closed. It also
//! owns image pull + keyless cosign verify-before-unpack (`pull` module):
//! verified blobs land in a content-addressed store; unpacking is a
//! separate step.
//!
//! Why this layer exists, measured 2026-12-24 on BITSoc + QEMU:
//! - `youki spec` generates a config with **no seccomp profile at all**.
//!   A container started from it reports `Seccomp: 0` and can call
//!   `unshare(CLONE_NEWUSER)` freely. That was the alpha blocker.
//! - youki 0.9.0 (musl release, libseccomp statically linked) enforces a
//!   profile correctly rootless and rootful when one is present:
//!   `Seccomp: 2`, denied syscalls return EPERM.
//! - youki **silently ignores unknown syscall names** in a profile: the
//!   filter installs, the container runs, the intended deny never
//!   happens. Profile validation therefore happens here, before the
//!   spec reaches youki, and unknown names are a hard error.
//! - The youki release build forces the systemd cgroup manager for
//!   rootless containers unless `linux.cgroupsPath` points into a
//!   delegated subtree, and its cgroup-v2 eBPF device controller fails
//!   with EPERM unprivileged. Pure builds youki itself with
//!   `--no-default-features --features v2,seccomp` (no `systemd`, no
//!   `cgroupsv2_devices`); that build runs rootless in QEMU with no
//!   systemd present. See docs/pure-containers.md.

#![forbid(unsafe_code)]

pub mod compose;
pub mod dns;
pub mod guard;
#[cfg(feature = "https")]
pub mod https;
pub mod idmap;
mod inflate;
mod json;
pub mod netlink;
pub mod pull;
mod sha256;
pub mod unpack;

/// Syscalls denied by the `oxidation-strict` profile. The alpha default
/// is the containers/common allowlist profile (default ERRNO); strict is
/// opt-in because denying `unshare` breaks nested rootless containers.
pub const STRICT_DENY: &[&str] = &[
    "unshare",
    "keyctl",
    "bpf",
    "mount",
    "umount2",
    "reboot",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    "perf_event_open",
    "ptrace",
    "swapon",
    "swapoff",
    "pivot_root",
    "open_by_handle_at",
    "clock_settime",
    "settimeofday",
    "adjtimex",
    "iopl",
    "ioperm",
    "quotactl",
    "acct",
    "sethostname",
    "setdomainname",
];

/// Default capability set for alpha containers. Mirrors the Podman
/// default; notably includes CAP_NET_RAW (ping) which the bare
/// `youki spec` template omits, and excludes CAP_SYS_ADMIN.
pub const DEFAULT_CAPS: &[&str] = &[
    "CAP_AUDIT_WRITE",
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_MKNOD",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_RAW",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_CHROOT",
];

/// Abridged x86_64 syscall name table: every name this layer will pass
/// through to youki. Names not in the table are rejected, because youki
/// would otherwise drop them silently. Extend deliberately, with a test.
pub const KNOWN_SYSCALLS: &[&str] = &[
    "accept",
    "accept4",
    "access",
    "acct",
    "adjtimex",
    "alarm",
    "bind",
    "bpf",
    "brk",
    "capget",
    "capset",
    "chdir",
    "chmod",
    "chown",
    "chroot",
    "clock_getres",
    "clock_gettime",
    "clock_nanosleep",
    "clock_settime",
    "clone",
    "clone3",
    "close",
    "close_range",
    "connect",
    "copy_file_range",
    "creat",
    "delete_module",
    "dup",
    "dup2",
    "dup3",
    "epoll_create",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "epoll_wait",
    "eventfd",
    "eventfd2",
    "execve",
    "execveat",
    "exit",
    "exit_group",
    "faccessat",
    "faccessat2",
    "fadvise64",
    "fallocate",
    "fanotify_init",
    "fchdir",
    "fchmod",
    "fchmodat",
    "fchown",
    "fchownat",
    "fcntl",
    "fdatasync",
    "fgetxattr",
    "finit_module",
    "flistxattr",
    "flock",
    "fork",
    "fremovexattr",
    "fsconfig",
    "fsetxattr",
    "fsmount",
    "fsopen",
    "fspick",
    "fstat",
    "fstatfs",
    "fsync",
    "ftruncate",
    "futex",
    "futimesat",
    "get_mempolicy",
    "get_robust_list",
    "getcpu",
    "getcwd",
    "getdents",
    "getdents64",
    "getegid",
    "geteuid",
    "getgid",
    "getgroups",
    "getitimer",
    "getpeername",
    "getpgid",
    "getpgrp",
    "getpid",
    "getppid",
    "getpriority",
    "getrandom",
    "getresgid",
    "getresuid",
    "getrlimit",
    "getrusage",
    "getsid",
    "getsockname",
    "getsockopt",
    "gettid",
    "gettimeofday",
    "getuid",
    "getxattr",
    "init_module",
    "inotify_add_watch",
    "inotify_init",
    "inotify_init1",
    "inotify_rm_watch",
    "io_cancel",
    "io_destroy",
    "io_getevents",
    "io_pgetevents",
    "io_setup",
    "io_submit",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "ioctl",
    "ioperm",
    "iopl",
    "ioprio_get",
    "ioprio_set",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "kill",
    "landlock_add_rule",
    "landlock_create_ruleset",
    "landlock_restrict_self",
    "lchown",
    "lgetxattr",
    "link",
    "linkat",
    "listen",
    "listxattr",
    "llistxattr",
    "lookup_dcookie",
    "lremovexattr",
    "lseek",
    "lsetxattr",
    "lstat",
    "madvise",
    "mbind",
    "membarrier",
    "memfd_create",
    "memfd_secret",
    "migrate_pages",
    "mincore",
    "mkdir",
    "mkdirat",
    "mknod",
    "mknodat",
    "mlock",
    "mlock2",
    "mlockall",
    "mmap",
    "modify_ldt",
    "mount",
    "mount_setattr",
    "move_mount",
    "move_pages",
    "mprotect",
    "mq_getsetattr",
    "mq_notify",
    "mq_open",
    "mq_timedreceive",
    "mq_timedsend",
    "mq_unlink",
    "mremap",
    "msgctl",
    "msgget",
    "msgrcv",
    "msgsnd",
    "msync",
    "munlock",
    "munlockall",
    "munmap",
    "name_to_handle_at",
    "nanosleep",
    "newfstatat",
    "nfsservctl",
    "open",
    "open_by_handle_at",
    "open_tree",
    "openat",
    "openat2",
    "pause",
    "perf_event_open",
    "personality",
    "pidfd_getfd",
    "pidfd_open",
    "pidfd_send_signal",
    "pipe",
    "pipe2",
    "pivot_root",
    "pkey_alloc",
    "pkey_free",
    "pkey_mprotect",
    "poll",
    "ppoll",
    "prctl",
    "pread64",
    "preadv",
    "preadv2",
    "prlimit64",
    "process_madvise",
    "process_vm_readv",
    "process_vm_writev",
    "pselect6",
    "ptrace",
    "pwrite64",
    "pwritev",
    "pwritev2",
    "quotactl",
    "quotactl_fd",
    "read",
    "readahead",
    "readlink",
    "readlinkat",
    "readv",
    "reboot",
    "recvfrom",
    "recvmmsg",
    "recvmsg",
    "remap_file_pages",
    "removexattr",
    "rename",
    "renameat",
    "renameat2",
    "request_key",
    "restart_syscall",
    "rmdir",
    "rseq",
    "rt_sigaction",
    "rt_sigpending",
    "rt_sigprocmask",
    "rt_sigqueueinfo",
    "rt_sigreturn",
    "rt_sigsuspend",
    "rt_sigtimedwait",
    "rt_tgsigqueueinfo",
    "sched_getaffinity",
    "sched_getattr",
    "sched_getparam",
    "sched_get_priority_max",
    "sched_get_priority_min",
    "sched_getscheduler",
    "sched_rr_get_interval",
    "sched_setaffinity",
    "sched_setattr",
    "sched_setparam",
    "sched_setscheduler",
    "sched_yield",
    "seccomp",
    "select",
    "semctl",
    "semget",
    "semop",
    "semtimedop",
    "sendfile",
    "sendmmsg",
    "sendmsg",
    "sendto",
    "set_mempolicy",
    "set_robust_list",
    "set_tid_address",
    "setdomainname",
    "setfsgid",
    "setfsuid",
    "setgid",
    "setgroups",
    "sethostname",
    "setitimer",
    "setns",
    "setpgid",
    "setpriority",
    "setregid",
    "setresgid",
    "setresuid",
    "setreuid",
    "setrlimit",
    "setsid",
    "setsockopt",
    "settimeofday",
    "setuid",
    "setxattr",
    "shmat",
    "shmctl",
    "shmdt",
    "shmget",
    "shutdown",
    "sigaltstack",
    "signalfd",
    "signalfd4",
    "socket",
    "socketpair",
    "splice",
    "stat",
    "statfs",
    "statx",
    "swapoff",
    "swapon",
    "symlink",
    "symlinkat",
    "sync",
    "sync_file_range",
    "syncfs",
    "sysinfo",
    "syslog",
    "tee",
    "tgkill",
    "time",
    "timer_create",
    "timer_delete",
    "timer_getoverrun",
    "timer_gettime",
    "timer_settime",
    "timerfd_create",
    "timerfd_gettime",
    "timerfd_settime",
    "times",
    "tkill",
    "truncate",
    "umask",
    "umount2",
    "uname",
    "unlink",
    "unlinkat",
    "unshare",
    "uselib",
    "userfaultfd",
    "ustat",
    "utime",
    "utimensat",
    "utimes",
    "vfork",
    "vhangup",
    "vm86",
    "vm86old",
    "vmsplice",
    "wait4",
    "waitid",
    "write",
    "writev",
];

#[derive(Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// A profile named a syscall this layer does not recognise. youki
    /// would silently drop it; we refuse to start instead.
    UnknownSyscall(String),
    /// Seccomp was requested off without the explicit unconfined opt-in.
    SeccompRequired,
    /// A capability outside the alpha allowlist was requested.
    CapabilityNotAllowed(String),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::UnknownSyscall(n) => {
                write!(f, "unknown syscall in seccomp profile: {n} (refusing to start; youki would silently ignore it)")
            }
            PolicyError::SeccompRequired => {
                write!(
                    f,
                    "seccomp profile is mandatory; pass the explicit unconfined opt-in to disable"
                )
            }
            PolicyError::CapabilityNotAllowed(c) => {
                write!(f, "capability not in alpha allowlist: {c}")
            }
        }
    }
}
impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompChoice {
    /// containers/common allowlist, default action ERRNO. Alpha default.
    Default,
    /// Default-allow with STRICT_DENY denied. Opt-in; breaks nesting.
    Strict,
    /// No filter. Requires the caller to have set the explicit opt-in.
    Unconfined,
}

/// Validate every syscall name in a profile. Fail closed.
pub fn validate_syscall_names<'a, I>(names: I) -> Result<(), PolicyError>
where
    I: IntoIterator<Item = &'a str>,
{
    for name in names {
        if !KNOWN_SYSCALLS.contains(&name) {
            return Err(PolicyError::UnknownSyscall(name.to_string()));
        }
    }
    Ok(())
}

/// Resolve the seccomp choice. Unconfined without the explicit opt-in
/// flag is an error, never a silent downgrade.
pub fn resolve_seccomp(
    requested: Option<SeccompChoice>,
    unconfined_opt_in: bool,
) -> Result<SeccompChoice, PolicyError> {
    match requested {
        None => Ok(SeccompChoice::Default),
        Some(SeccompChoice::Unconfined) if !unconfined_opt_in => Err(PolicyError::SeccompRequired),
        Some(c) => Ok(c),
    }
}

/// Validate requested capabilities against the alpha allowlist.
pub fn validate_caps<'a, I>(caps: I) -> Result<(), PolicyError>
where
    I: IntoIterator<Item = &'a str>,
{
    for cap in caps {
        if !DEFAULT_CAPS.contains(&cap) {
            return Err(PolicyError::CapabilityNotAllowed(cap.to_string()));
        }
    }
    Ok(())
}

/// Network guard decision for a container network. Alpha default:
/// containers on a bridge may reach each other and declared gateway
/// services only; egress off-bridge and unsolicited inbound are dropped
/// (nft forward + input chains, proven with counters 2026-12-24).
/// Egress is opt-in per network, never implicit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkGuard {
    pub allow_egress: bool,
    pub allow_peer: bool,
    pub gateway_dns: bool,
    pub gateway_icmp_echo: bool,
}

impl Default for NetworkGuard {
    fn default() -> Self {
        NetworkGuard {
            allow_egress: false,
            allow_peer: true,
            gateway_dns: true,
            gateway_icmp_echo: true,
        }
    }
}

/// One published port for the rootful bridge guard: DNAT from
/// host address/port to a container address/port. `host_ip: None`
/// publishes on all host addresses; `Some("127.0.0.1")` must
/// never be reachable from off-host, and the rendered rules
/// enforce that by matching the destination address in
/// prerouting (external packets to a loopback publish simply do
/// not match a DNAT rule and fall to the unsolicited-inbound drop).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishRule {
    pub host_ip: Option<String>,
    pub host_port: u16,
    pub container_ip: String,
    pub container_port: u16,
    pub protocol: String,
}

fn valid_nft_ident(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 32
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Render the nftables guard for one bridge. Pure string generation;
/// applying it is the caller's job and must be verified with counters.
pub fn render_nft_guard(bridge: &str, gateway: &str, guard: &NetworkGuard) -> String {
    render_nft_guard_publish("oxidation_guard", bridge, gateway, guard, &[])
        .expect("static guard identifiers are valid")
}

/// Guard + port publishing for a rootful bridge, in a per-project
/// table. Compose networking (oxctl) isolates by construction,
/// proxies publishes, and applies the forward/input part of
/// this policy inside the holder netns (see `guard` module);
/// the DNAT chains are the auditable statement of the
/// equivalent rootful host-bridge policy, which compose does
/// not use because its bridge is not in the host netns. Policy:
/// peer + gateway DNS/ICMP only, no egress unless opted in,
/// unsolicited inbound dropped except declared published
/// ports, loopback publishes never exposed externally.
/// Identifiers and addresses are validated so a project or
/// service name can never inject nft syntax.
pub fn render_nft_guard_publish(
    table: &str,
    bridge: &str,
    gateway: &str,
    guard: &NetworkGuard,
    publish: &[PublishRule],
) -> Result<String, String> {
    render_nft_guard_publish_v6(table, bridge, gateway, None, guard, publish)
}

/// Dual-stack form: `gateway6` adds the IPv6 gateway DNS/ICMPv6/
/// neighbour-discovery input accepts beside the IPv4 ones, and
/// publish rules may carry IPv6 host/container addresses (the
/// DNAT rendering stays family-matched: a v4 host publish to a
/// v6 container address is refused here because inet NAT cannot
/// translate across families -- compose's proxy path can, and
/// that is the path compose actually applies).
pub fn render_nft_guard_publish_v6(
    table: &str,
    bridge: &str,
    gateway: &str,
    gateway6: Option<&str>,
    guard: &NetworkGuard,
    publish: &[PublishRule],
) -> Result<String, String> {
    if !valid_nft_ident(table) || !valid_nft_ident(bridge) {
        return Err(format!(
            "guard: invalid nft table/bridge name {table:?}/{bridge:?}"
        ));
    }
    if gateway.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(format!("guard: gateway {gateway:?} is not IPv4"));
    }
    if gateway6.is_some_and(|gw| gw.parse::<std::net::Ipv6Addr>().is_err()) {
        return Err(format!("guard: gateway6 {gateway6:?} is not IPv6"));
    }
    for rule in publish {
        let container = rule.container_ip.parse::<std::net::IpAddr>();
        let host = rule
            .host_ip
            .as_deref()
            .map(|ip| ip.parse::<std::net::IpAddr>());
        let family_mismatch = match (&container, &host) {
            (Ok(c), Some(Ok(h))) => c.is_ipv6() != h.is_ipv6(),
            _ => false,
        };
        if !matches!(rule.protocol.as_str(), "tcp" | "udp")
            || container.is_err()
            || host.is_some_and(|h| h.is_err())
            || family_mismatch
        {
            return Err(format!("guard: invalid publish rule {rule:?}"));
        }
    }
    let fam = |ip: &str| -> &'static str {
        if ip.contains(':') {
            "ip6"
        } else {
            "ip"
        }
    };
    let mut s = String::new();
    s.push_str(&format!("table inet {table} {{\n"));
    s.push_str("  chain forward {\n");
    s.push_str("    type filter hook forward priority -10; policy accept;\n");
    // Published-port replies and peer traffic first, then the
    // egress drop, then unsolicited inbound.
    s.push_str(&format!(
        "    iifname \"{bridge}\" oifname != \"{bridge}\" ct state established,related counter accept\n"
    ));
    if guard.allow_peer {
        s.push_str(&format!(
            "    iifname \"{bridge}\" oifname \"{bridge}\" counter accept\n"
        ));
    } else {
        s.push_str(&format!(
            "    iifname \"{bridge}\" oifname \"{bridge}\" counter drop\n"
        ));
    }
    for rule in publish {
        s.push_str(&format!(
            "    iifname != \"{bridge}\" oifname \"{bridge}\" {} daddr {} {} dport {} ct state new,established,related counter accept\n",
            fam(&rule.container_ip),
            rule.container_ip,
            rule.protocol,
            rule.container_port
        ));
    }
    if !guard.allow_egress {
        s.push_str(&format!(
            "    iifname \"{bridge}\" oifname != \"{bridge}\" counter drop\n"
        ));
    }
    s.push_str(&format!(
        "    iifname != \"{bridge}\" oifname \"{bridge}\" ct state != established,related counter drop\n"
    ));
    s.push_str("  }\n");
    s.push_str("  chain input {\n");
    s.push_str("    type filter hook input priority -10; policy accept;\n");
    // Replies to host/holder-initiated connections (published-
    // port proxy backend, host-local publish) enter via input,
    // not forward; without this accept the drop below breaks
    // them. Unsolicited new traffic still falls to the drop.
    s.push_str(&format!(
        "    iifname \"{bridge}\" ct state established,related counter accept\n"
    ));
    if guard.gateway_dns {
        s.push_str(&format!(
            "    iifname \"{bridge}\" ip daddr {gateway} udp dport 53 counter accept\n"
        ));
        s.push_str(&format!(
            "    iifname \"{bridge}\" ip daddr {gateway} tcp dport 53 counter accept\n"
        ));
        if let Some(gateway6) = gateway6 {
            s.push_str(&format!(
                "    iifname \"{bridge}\" ip6 daddr {gateway6} udp dport 53 counter accept\n"
            ));
            s.push_str(&format!(
                "    iifname \"{bridge}\" ip6 daddr {gateway6} tcp dport 53 counter accept\n"
            ));
        }
    }
    if guard.gateway_icmp_echo {
        s.push_str(&format!(
            "    iifname \"{bridge}\" ip daddr {gateway} icmp type echo-request counter accept\n"
        ));
        if let Some(gateway6) = gateway6 {
            s.push_str(&format!(
                "    iifname \"{bridge}\" ip6 daddr {gateway6} icmpv6 type echo-request counter accept\n"
            ));
        }
    }
    if gateway6.is_some() && (guard.gateway_dns || guard.gateway_icmp_echo) {
        // Neighbour discovery for the gateway ULA: solicitations
        // arrive at the solicited-node multicast group, so they
        // cannot be destination-matched to the gateway address.
        // Bridge-scoped ICMPv6 ND only; router advertisements
        // and every other ICMPv6 type still hit the drop below.
        s.push_str(&format!(
            "    iifname \"{bridge}\" icmpv6 type nd-neighbor-solicit counter accept\n"
        ));
        s.push_str(&format!(
            "    iifname \"{bridge}\" icmpv6 type nd-neighbor-advert counter accept\n"
        ));
    }
    // Forward rules do not protect the host itself; this input drop is
    // what stops a container reaching host LAN addresses.
    s.push_str(&format!("    iifname \"{bridge}\" counter drop\n"));
    s.push_str("  }\n");
    if !publish.is_empty() {
        s.push_str("  chain prerouting {\n");
        s.push_str("    type nat hook prerouting priority dstnat; policy accept;\n");
        for rule in publish {
            let daddr = match &rule.host_ip {
                Some(ip) => format!("{} daddr {ip} ", fam(ip)),
                None => String::new(),
            };
            s.push_str(&format!(
                "    {daddr}{} dport {} counter dnat {} to {}:{}\n",
                rule.protocol,
                rule.host_port,
                fam(&rule.container_ip),
                rule.container_ip,
                rule.container_port
            ));
        }
        s.push_str("  }\n");
        // Host-local access to a published port bypasses
        // prerouting; mirror the DNAT in output, destination-
        // matched so a loopback publish stays loopback-only and
        // a specific-address publish is not widened.
        s.push_str("  chain output {\n");
        s.push_str("    type nat hook output priority dstnat; policy accept;\n");
        for rule in publish {
            // Host-local mirror: a v6 container publish with no
            // host address mirrors on ::1, never 127.0.0.1.
            let daddr = rule
                .host_ip
                .as_deref()
                .unwrap_or(if rule.container_ip.contains(':') {
                    "::1"
                } else {
                    "127.0.0.1"
                });
            s.push_str(&format!(
                "    {} daddr {daddr} {} dport {} counter dnat {} to {}:{}\n",
                fam(daddr),
                rule.protocol,
                rule.host_port,
                fam(&rule.container_ip),
                rule.container_ip,
                rule.container_port
            ));
        }
        s.push_str("  }\n");
    }
    s.push_str("}\n");
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_deny_names_are_all_known() {
        validate_syscall_names(STRICT_DENY.iter().copied()).unwrap();
    }

    #[test]
    fn bogus_syscall_is_rejected_fail_closed() {
        // Measured: youki silently ignores this name and runs the
        // container. This layer must refuse instead.
        let err = validate_syscall_names(["unshare", "definitely_not_a_syscall_xyz"]).unwrap_err();
        assert_eq!(
            err,
            PolicyError::UnknownSyscall("definitely_not_a_syscall_xyz".into())
        );
    }

    #[test]
    fn seccomp_defaults_on_and_unconfined_needs_opt_in() {
        assert_eq!(
            resolve_seccomp(None, false).unwrap(),
            SeccompChoice::Default
        );
        assert_eq!(
            resolve_seccomp(Some(SeccompChoice::Unconfined), false).unwrap_err(),
            PolicyError::SeccompRequired
        );
        assert_eq!(
            resolve_seccomp(Some(SeccompChoice::Unconfined), true).unwrap(),
            SeccompChoice::Unconfined
        );
    }

    #[test]
    fn sys_admin_cap_is_not_allowed_by_default() {
        validate_caps(DEFAULT_CAPS.iter().copied()).unwrap();
        assert!(validate_caps(["CAP_SYS_ADMIN"]).is_err());
        assert!(validate_caps(["CAP_NET_RAW"]).is_ok());
    }

    #[test]
    fn guard_drops_egress_and_host_input_by_default() {
        let nft = render_nft_guard("oxbr0", "10.99.77.1", &NetworkGuard::default());
        assert!(nft.contains("iifname \"oxbr0\" oifname != \"oxbr0\" counter drop"));
        assert!(nft.contains("chain input"));
        assert!(nft.contains("iifname \"oxbr0\" ct state established,related counter accept"));
        assert!(nft.contains("iifname \"oxbr0\" counter drop"));
        let open = NetworkGuard {
            allow_egress: true,
            ..Default::default()
        };
        let nft = render_nft_guard("oxbr0", "10.99.77.1", &open);
        assert!(!nft.contains("oifname != \"oxbr0\" counter drop"));
    }

    #[test]
    fn guard_publish_dnat_and_loopback_never_exposed() {
        let publish = vec![
            PublishRule {
                host_ip: Some("127.0.0.1".into()),
                host_port: 18080,
                container_ip: "10.99.77.2".into(),
                container_port: 8080,
                protocol: "tcp".into(),
            },
            PublishRule {
                host_ip: None,
                host_port: 15353,
                container_ip: "10.99.77.3".into(),
                container_port: 53,
                protocol: "udp".into(),
            },
        ];
        let nft = render_nft_guard_publish(
            "oxidation_demo",
            "oxbr0",
            "10.99.77.1",
            &NetworkGuard::default(),
            &publish,
        )
        .unwrap();
        // Loopback publish: prerouting DNAT is destination-matched
        // to 127.0.0.1, so off-host packets never match it.
        assert!(
            nft.contains("ip daddr 127.0.0.1 tcp dport 18080 counter dnat ip to 10.99.77.2:8080")
        );
        assert!(!nft.contains("\n    tcp dport 18080"));
        // Wildcard publish DNATs without a destination match.
        assert!(nft.contains("udp dport 15353 counter dnat ip to 10.99.77.3:53"));
        // Forward accepts only the published container ports.
        assert!(nft.contains("ip daddr 10.99.77.2 tcp dport 8080"));
        // DNS tcp+udp to gateway, host input still dropped.
        assert!(nft.contains("tcp dport 53 counter accept"));
        assert!(nft.contains("iifname \"oxbr0\" counter drop"));
        // Injection through identifiers/addresses is refused.
        assert!(render_nft_guard_publish(
            "x; drop table inet y",
            "oxbr0",
            "10.99.77.1",
            &NetworkGuard::default(),
            &[]
        )
        .is_err());
        assert!(render_nft_guard_publish(
            "oxidation_demo",
            "oxbr0",
            "10.99.77.1;evil",
            &NetworkGuard::default(),
            &[]
        )
        .is_err());
    }

    #[test]
    fn guard_publish_v6_rendering_family_matched() {
        let publish = vec![PublishRule {
            host_ip: Some("::1".into()),
            host_port: 18080,
            container_ip: "fd10:9977::2".into(),
            container_port: 8080,
            protocol: "tcp".into(),
        }];
        let nft = render_nft_guard_publish_v6(
            "oxidation_demo",
            "oxbr0",
            "10.99.77.1",
            Some("fd10:9977::1"),
            &NetworkGuard::default(),
            &publish,
        )
        .unwrap();
        assert!(nft.contains("ip6 daddr fd10:9977::1 udp dport 53 counter accept"));
        assert!(nft.contains("icmpv6 type nd-neighbor-solicit counter accept"));
        assert!(nft.contains("ip6 daddr ::1 tcp dport 18080 counter dnat ip6 to fd10:9977::2:8080"));
        assert!(nft.contains("ip6 daddr fd10:9977::2 tcp dport 8080"));
        // Cross-family DNAT is refused, not rendered broken.
        let cross = vec![PublishRule {
            host_ip: Some("127.0.0.1".into()),
            host_port: 18080,
            container_ip: "fd10:9977::2".into(),
            container_port: 8080,
            protocol: "tcp".into(),
        }];
        assert!(render_nft_guard_publish_v6(
            "oxidation_demo",
            "oxbr0",
            "10.99.77.1",
            Some("fd10:9977::1"),
            &NetworkGuard::default(),
            &cross,
        )
        .is_err());
    }
}
