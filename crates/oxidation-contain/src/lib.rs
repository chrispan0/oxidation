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
#[cfg(feature = "https")]
pub mod https;
pub mod idmap;
mod inflate;
mod json;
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

/// Render the nftables guard for one bridge. Pure string generation;
/// applying it is the caller's job and must be verified with counters.
pub fn render_nft_guard(bridge: &str, gateway: &str, guard: &NetworkGuard) -> String {
    let mut s = String::new();
    s.push_str("table inet oxidation_guard {\n");
    s.push_str("  chain forward {\n");
    s.push_str("    type filter hook forward priority -10; policy accept;\n");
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
    if guard.gateway_dns {
        s.push_str(&format!(
            "    iifname \"{bridge}\" ip daddr {gateway} udp dport 53 counter accept\n"
        ));
    }
    if guard.gateway_icmp_echo {
        s.push_str(&format!(
            "    iifname \"{bridge}\" ip daddr {gateway} icmp type echo-request counter accept\n"
        ));
    }
    // Forward rules do not protect the host itself; this input drop is
    // what stops a container reaching host LAN addresses.
    s.push_str(&format!("    iifname \"{bridge}\" counter drop\n"));
    s.push_str("  }\n}\n");
    s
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
        assert!(nft.contains("iifname \"oxbr0\" counter drop"));
        let open = NetworkGuard {
            allow_egress: true,
            ..Default::default()
        };
        let nft = render_nft_guard("oxbr0", "10.99.77.1", &open);
        assert!(!nft.contains("oifname != \"oxbr0\" counter drop"));
    }
}
