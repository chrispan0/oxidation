//! Pre-auth worker sandbox: Landlock deny-all + seccomp allowlist.
//!
//! Applied in the privsep worker after the monitor Init frame,
//! host-key parse and tokio runtime construction (tokio's signal
//! driver creates a socketpair the allowlist rightly denies),
//! before `block_on` and before any client byte is read. The worker's whole job after that
//! point is russh key exchange/auth on the inherited client socket
//! plus IPC on the inherited socketpair, so it needs no filesystem
//! access, no new sockets, and no exec — and now cannot get any:
//!
//! * **Landlock** (ABI v3 filesystem + v4 network, hard
//!   requirement): a ruleset handling every filesystem access
//!   right and TCP bind/connect with *no* allow rules. Every path
//!   is denied, including `/dev/urandom` (randomness comes from
//!   the `getrandom` syscall), the host key file, the config and
//!   `authorized_keys` — defence in depth behind the uid drop.
//! * **Seccomp** (allowlist, default `EPERM`): only the syscall
//!   set russh/tokio/ring and the libc runtime need on inherited
//!   fds. `execve`, `openat`, `socket`, `connect`, `ptrace`,
//!   `mount`, namespace/module/bpf/io_uring and privilege syscalls
//!   are absent, so they return `EPERM`. `fcntl`/`ioctl`/`prctl`
//!   are argument-filtered to the few commands the runtime uses.
//!
//! Order matters: Landlock first (its syscalls are not in the
//! seccomp allowlist, so a compromised worker cannot stack or
//! weaken rulesets), then seccomp (which also denies the
//! `seccomp` syscall itself). `no_new_privs` is set before both.
//! Either layer failing, or Landlock reporting anything short of
//! fully enforced, refuses to serve: fail closed, never a
//! silently unsandboxed worker. That requires a kernel with
//! Landlock ABI v4 (Linux 6.7+; the Pure EL10 kernel qualifies).
//!
//! The allowlist is per-arch where the kernel tables differ:
//! x86_64 keeps its legacy `poll`/`select`/`epoll_wait`/`dup2`/
//! `time`/`arch_prctl`, which do not exist on aarch64 — there
//! the runtime uses `ppoll`/`pselect6`/`epoll_pwait`/`dup3`/
//! `clock_gettime` (already in the common list) and needs no
//! `arch_prctl`. Any other arch fails to compile rather than
//! serving with an unreviewed allowlist: fail closed.
//!
//! Zero `unsafe` in Oxidation code: both layers go through safe
//! wrapper crates (`landlock`, `seccompiler`), which contain
//! `unsafe` internally like every syscall layer. `libc` is used
//! for syscall-number constants only.

use std::collections::BTreeMap;

use landlock::{
    Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus, ABI,
};
use seccompiler::{
    apply_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch,
};

/// What was enforced, for the worker log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxReport {
    pub landlock: &'static str,
    pub seccomp_syscalls: usize,
}

/// Syscalls allowed unconditionally. Grouped by why the worker
/// needs them; anything not listed (or conditionally listed
/// below) returns EPERM.
fn allowed_syscalls() -> Vec<i64> {
    // `mut` is only exercised by the x86_64 extend below.
    #[allow(unused_mut)]
    let mut syscalls = vec![
        // Inherited-fd I/O: client socket, monitor IPC, session
        // socketpair, stderr log.
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_preadv,
        libc::SYS_pwritev,
        libc::SYS_close,
        libc::SYS_close_range,
        libc::SYS_lseek,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_pipe2,
        // Existing-socket operations only. socket/connect/bind/
        // listen/accept are absent: no new network endpoints.
        libc::SYS_recvmsg,
        libc::SYS_sendmsg,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_shutdown,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        // Memory management for russh/ring/tokio allocations.
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_mlock,
        libc::SYS_munlock,
        // Threads: the worker bridge spawns std threads after the
        // sandbox is on. clone/clone3 create threads only in
        // effect — exec and namespace syscalls stay denied, and
        // Landlock/seccomp are inherited by every child thread.
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_futex,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_get_robust_list,
        libc::SYS_rseq,
        libc::SYS_membarrier,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_getcpu,
        // Signals the runtime installs/handles; tgkill so abort
        // and panic paths still terminate the worker. kill/tkill
        // (signalling others) are absent.
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_tgkill,
        libc::SYS_restart_syscall,
        // Time and timeouts (auth/idle deadlines, tokio timers).
        libc::SYS_nanosleep,
        libc::SYS_clock_nanosleep,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_gettimeofday,
        libc::SYS_times,
        libc::SYS_getrusage,
        // Event loop: tokio/mio epoll + waker + timers.
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_pwait2,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
        libc::SYS_eventfd2,
        libc::SYS_timerfd_create,
        libc::SYS_timerfd_settime,
        libc::SYS_timerfd_gettime,
        // Identity, randomness, limits, exit.
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_uname,
        libc::SYS_sysinfo,
        libc::SYS_getrandom,
        libc::SYS_getrlimit,
        libc::SYS_prlimit64,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ];
    // x86_64-only legacy syscalls. None of these exist in the
    // aarch64 table (referencing them breaks the arm64 build);
    // aarch64 glibc/mio use the common-list equivalents
    // ppoll/pselect6/epoll_pwait/dup3/clock_gettime instead,
    // and TLS setup there needs no arch_prctl.
    #[cfg(target_arch = "x86_64")]
    syscalls.extend([
        libc::SYS_dup2,
        libc::SYS_arch_prctl,
        libc::SYS_time,
        libc::SYS_epoll_wait,
        libc::SYS_poll,
        libc::SYS_select,
    ]);
    // Fail closed: an unreviewed arch gets no allowlist at
    // all, not a best-effort one. (build_filter also refuses
    // archs seccompiler does not know, at runtime.)
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("oxidation-ssh sandbox: unsupported target_arch (allowlist reviewed for x86_64 and aarch64 only)");
    syscalls
}

/// Argument-filtered syscalls: (syscall, arg index, allowed
/// values). Everything else about these syscalls is denied.
// ioctl request constants are u64 on glibc, narrower on musl.
#[allow(clippy::unnecessary_cast)]
fn conditional_syscalls() -> Vec<(i64, u8, Vec<u64>)> {
    vec![
        (
            libc::SYS_fcntl,
            1,
            vec![
                libc::F_GETFD as u64,
                libc::F_SETFD as u64,
                libc::F_GETFL as u64,
                libc::F_SETFL as u64,
                libc::F_DUPFD_CLOEXEC as u64,
            ],
        ),
        (
            libc::SYS_ioctl,
            1,
            vec![
                libc::FIONBIO as u64,
                libc::FIONREAD as u64,
                libc::TCGETS as u64,
                libc::TIOCGWINSZ as u64,
            ],
        ),
        (
            libc::SYS_prctl,
            0,
            vec![
                libc::PR_SET_NO_NEW_PRIVS as u64,
                libc::PR_GET_NO_NEW_PRIVS as u64,
                libc::PR_SET_NAME as u64,
                libc::PR_GET_NAME as u64,
            ],
        ),
    ]
}

fn build_filter() -> Result<(BpfProgram, usize), String> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall in allowed_syscalls() {
        rules.insert(syscall, Vec::new());
    }
    for (syscall, arg_index, values) in conditional_syscalls() {
        let mut syscall_rules = Vec::new();
        for value in values {
            let condition =
                SeccompCondition::new(arg_index, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, value)
                    .map_err(|error| format!("seccomp condition: {error}"))?;
            syscall_rules.push(
                SeccompRule::new(vec![condition])
                    .map_err(|error| format!("seccomp rule: {error}"))?,
            );
        }
        rules.insert(syscall, syscall_rules);
    }
    let count = rules.len();
    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|error| {
        format!(
            "seccomp: unsupported arch {}: {error}",
            std::env::consts::ARCH
        )
    })?;
    // seccompiler argument order is (mismatch, match): listed
    // syscalls match -> Allow; everything else -> EPERM. Getting
    // this backwards inverts the sandbox, which is why the child
    // enforcement test probes both directions.
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        arch,
    )
    .map_err(|error| format!("seccomp filter: {error}"))?
    .try_into()
    .map_err(|error| format!("seccomp compile: {error}"))?;
    Ok((filter, count))
}

/// Enforce Landlock deny-all then the seccomp allowlist on this
/// thread (and, by inheritance, every thread/process it spawns).
/// Fail closed: any error means the caller must not serve.
pub fn apply_worker_sandbox() -> Result<SandboxReport, String> {
    rustix::thread::set_no_new_privs(true)
        .map_err(|error| format!("sandbox no_new_privs: {error}"))?;

    // Landlock first: handle every filesystem right (ABI v3,
    // incl. truncate) and TCP bind/connect (ABI v4), grant none.
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V3))
        .map_err(|error| format!("landlock handle fs: {error}"))?
        .handle_access(AccessNet::from_all(ABI::V4))
        .map_err(|error| format!("landlock handle net: {error}"))?
        .create()
        .map_err(|error| format!("landlock create: {error}"))?
        .restrict_self()
        .map_err(|error| format!("landlock restrict_self: {error}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(format!(
            "landlock not fully enforced (ruleset={:?} no_new_privs={}); refusing to serve unsandboxed",
            status.ruleset, status.no_new_privs
        ));
    }

    let (filter, count) = build_filter()?;
    apply_filter(&filter).map_err(|error| format!("seccomp apply: {error}"))?;

    Ok(SandboxReport {
        landlock: "fully_enforced",
        seccomp_syscalls: count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_excludes_dangerous_syscalls() {
        let allowed: Vec<i64> = allowed_syscalls()
            .into_iter()
            .chain(
                conditional_syscalls()
                    .into_iter()
                    .map(|(syscall, _, _)| syscall),
            )
            .collect();
        // No duplicates: a repeated entry would silently replace
        // conditional rules with an unconditional allow.
        let mut sorted = allowed.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            allowed.len(),
            "duplicate syscall in allowlist"
        );
        #[allow(unused_mut)]
        let mut denied_syscalls = vec![
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_openat,
            libc::SYS_openat2,
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_socketpair,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_pidfd_getfd,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_move_mount,
            libc::SYS_open_tree,
            libc::SYS_fsopen,
            libc::SYS_setuid,
            libc::SYS_setgid,
            libc::SYS_setreuid,
            libc::SYS_setregid,
            libc::SYS_capset,
            libc::SYS_bpf,
            libc::SYS_io_uring_setup,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_kexec_load,
            libc::SYS_reboot,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_acct,
            libc::SYS_settimeofday,
            libc::SYS_clock_settime,
            libc::SYS_personality,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_kill,
            libc::SYS_tkill,
            libc::SYS_wait4,
            libc::SYS_landlock_create_ruleset,
            libc::SYS_landlock_add_rule,
            libc::SYS_landlock_restrict_self,
            libc::SYS_seccomp,
            libc::SYS_newfstatat,
            libc::SYS_statx,
            libc::SYS_getcwd,
            libc::SYS_readlinkat,
        ];
        // open/readlink do not exist on aarch64 (openat/
        // readlinkat above cover it); assert them where the
        // constants exist.
        #[cfg(target_arch = "x86_64")]
        denied_syscalls.extend([libc::SYS_open, libc::SYS_readlink]);
        // The aarch64 equivalents of the x86_64 legacy entries
        // must stay allowed on every arch, or the worker's
        // event loop breaks there.
        for required in [
            libc::SYS_ppoll,
            libc::SYS_pselect6,
            libc::SYS_epoll_pwait,
            libc::SYS_dup3,
        ] {
            assert!(
                allowed.contains(&required),
                "syscall {required} must stay allowed"
            );
        }
        for denied in denied_syscalls {
            assert!(
                !allowed.contains(&denied),
                "syscall {denied} must stay denied"
            );
        }
        // The filter compiles for this arch.
        let (_, count) = build_filter().unwrap();
        assert_eq!(count, allowed.len());
    }

    /// Enforcement proof in a child process (the sandbox is
    /// irreversible, so it cannot run in the test harness
    /// process). The child re-runs this test with the env flag,
    /// applies the sandbox, probes denied operations, and exits.
    #[test]
    fn sandbox_denies_exec_open_socket_and_write() {
        if std::env::var_os("OX_SANDBOX_TEST_CHILD").is_some() {
            // An fd opened before the sandbox stays usable.
            let mut sink = std::fs::File::options()
                .write(true)
                .open("/dev/null")
                .unwrap();
            match apply_worker_sandbox() {
                Ok(report) => {
                    assert_eq!(report.landlock, "fully_enforced");
                }
                Err(error) => {
                    // Kernel without Landlock ABI v4: report, do
                    // not fake a pass. The worker itself fails
                    // closed in this state.
                    println!("SANDBOX_UNAVAILABLE {error}");
                    std::process::exit(3);
                }
            }
            use std::io::Write;
            sink.write_all(b"inherited fd still works").unwrap();
            assert!(
                std::fs::File::open("/etc/hostname").is_err(),
                "open must be denied"
            );
            assert!(
                std::fs::write("/tmp/ox-sandbox-probe", b"x").is_err(),
                "file creation must be denied"
            );
            assert!(
                std::process::Command::new("/bin/true").status().is_err(),
                "exec must be denied"
            );
            assert!(
                std::net::TcpListener::bind("127.0.0.1:0").is_err(),
                "socket/bind must be denied"
            );
            assert!(
                std::os::unix::net::UnixStream::pair().is_err(),
                "socketpair must be denied"
            );
            // Threads, allocation and hashing (getrandom) still work.
            let handle = std::thread::spawn(|| {
                let mut map = std::collections::HashMap::new();
                map.insert("k", 42);
                map["k"]
            });
            assert_eq!(handle.join().unwrap(), 42);
            println!("SANDBOX_PROBES_OK");
            std::process::exit(0);
        }
        let exe = std::env::current_exe().unwrap();
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "sandbox::tests::sandbox_denies_exec_open_socket_and_write",
                "--nocapture",
            ])
            .env("OX_SANDBOX_TEST_CHILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout.contains("SANDBOX_UNAVAILABLE") {
            // Explicit, visible skip: this kernel cannot enforce
            // Landlock ABI v4. Laptop + QEMU Pure proofs cover
            // enforcement; the worker fails closed here.
            eprintln!("sandbox enforcement unavailable on this kernel: {stdout}");
            return;
        }
        assert!(
            output.status.success() && stdout.contains("SANDBOX_PROBES_OK"),
            "sandbox child failed: status={} stdout={stdout} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
