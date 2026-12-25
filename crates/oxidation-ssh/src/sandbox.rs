//! Privsep sandboxes: Landlock + seccomp, three profiles.
//!
//! * **Worker** (pre-auth): applied after the monitor Init frame,
//!   host-key parse and tokio runtime construction (tokio's signal
//!   driver creates a socketpair the allowlist rightly denies),
//!   before `block_on` and before any client byte is read. The
//!   worker's whole job after that point is russh key
//!   exchange/auth on the inherited client socket plus IPC on the
//!   inherited socketpair, so it needs no filesystem access, no
//!   new sockets, and no exec — and now cannot get any.
//! * **SFTP session helper**: applied before any SFTP byte is
//!   read. Landlock grants read/write/create/remove/rename/
//!   truncate *beneath the admin home only* (no `Execute`, no
//!   symlink/device/socket/fifo creation) and the seccomp
//!   allowlist adds exactly the file syscalls the native SFTP
//!   server uses — still no exec, socket, connect, ptrace or
//!   privilege syscall. This is kernel enforcement behind the
//!   SFTP server's own path confinement: even a confinement bug
//!   (or the known check/open TOCTOU) cannot reach outside the
//!   home, and an uploaded file cannot be executed by the helper.
//! * **Shell/exec session helper proxy**: the helper must exec
//!   the admin shell, and the shell legitimately needs the whole
//!   system (including setuid `sudo`), so sandboxing the session
//!   itself would break the product. Instead the helper spawns
//!   the shell first, *then* sandboxes itself (Landlock deny-all
//!   plus seccomp, like the worker) before spawning its proxy
//!   threads, which inherit both layers. Landlock/seccomp apply
//!   to the calling thread and its future children, never to the
//!   already-exec'd shell, so the session is untouched while the
//!   helper code that parses worker-controlled session frames
//!   can no longer open files, exec, socket, or signal anything
//!   except its own session child (`kill` is argument-filtered
//!   to that one pid; `wait4` reaps it). A helper compromise
//!   after spawn is thereby contained to the channel bytes it
//!   already proxies. `no_new_privs` on the helper does not
//!   affect the shell, which was exec'd before it was set.
//!
//! All three profiles:
//!
//! * **Landlock** (ABI v3 filesystem + v4 network, hard
//!   requirement): a ruleset handling every filesystem access
//!   right and TCP bind/connect. Worker/helper-proxy grant *no*
//!   allow rules: every path is denied, including
//!   `/dev/urandom` (randomness comes from the `getrandom`
//!   syscall), the host key file, the config and
//!   `authorized_keys` — defence in depth behind the uid drop.
//!   SFTP grants the one home rule described above, nothing else.
//! * **Seccomp** (allowlist, default `EPERM`): only the syscall
//!   set the profile needs on inherited fds (plus, for SFTP, the
//!   home file operations). `execve`, `socket`, `connect`,
//!   `ptrace`, `mount`, namespace/module/bpf/io_uring and
//!   privilege syscalls are absent in every profile, so they
//!   return `EPERM`; `openat` exists only in the SFTP profile,
//!   where Landlock confines it to the home. `fcntl`/`ioctl`/
//!   `prctl` (and helper `kill`) are argument-filtered.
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
use std::path::Path;

use landlock::{
    Access, AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI,
};
use seccompiler::{
    apply_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch,
};

/// What was enforced, for the log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxReport {
    pub profile: &'static str,
    pub landlock: &'static str,
    pub seccomp_syscalls: usize,
}

/// Which privsep role is being confined. The syscall and
/// Landlock differences between profiles are the whole point:
/// see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    Worker,
    Sftp,
    HelperProxy { child_pid: u32 },
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Profile::Worker => "worker",
            Profile::Sftp => "sftp",
            Profile::HelperProxy { .. } => "helper-proxy",
        }
    }
}

/// Syscalls allowed unconditionally. Grouped by why the worker
/// needs them; anything not listed (or conditionally listed
/// below) returns EPERM.
fn allowed_syscalls(profile: Profile) -> Vec<i64> {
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
    match profile {
        Profile::Worker => {}
        Profile::Sftp => {
            // Exactly the native SFTP server's file surface
            // (sftp.rs: open/stat/lstat/fstat, readdir, mkdir,
            // rmdir/unlink, rename, readlink, truncate, chmod),
            // plus canonicalize's readlink/stat walk. Landlock
            // confines every path these can reach to the home;
            // symlink *creation* (symlinkat), linkat, mknodat,
            // chown and utimens stay denied, matching the
            // protocol surface (symlink creation is refused,
            // uid/gid/time SETSTAT is ignored, never applied).
            syscalls.extend([
                libc::SYS_openat,
                libc::SYS_newfstatat,
                libc::SYS_fstat,
                libc::SYS_statx,
                libc::SYS_getdents64,
                libc::SYS_unlinkat,
                libc::SYS_mkdirat,
                libc::SYS_renameat,
                libc::SYS_renameat2,
                libc::SYS_readlinkat,
                libc::SYS_ftruncate,
                libc::SYS_fchmod,
                libc::SYS_fchmodat,
                libc::SYS_faccessat,
                libc::SYS_faccessat2,
            ]);
            // x86_64 legacy forms std actually emits for
            // create_dir/remove_dir/remove_file/rename/read_link/
            // set_permissions/metadata (mkdir, not mkdirat — the
            // child enforcement probe caught exactly this), plus
            // `open`: musl's open() is SYS_open on x86_64, not
            // openat, so the shipped musl SFTP helper got EPERM on
            // every file open in the alpha guest while the glibc
            // host probe passed (bench finding 2026-12-25; the
            // musl child probe reproduces it). None exist on
            // aarch64, where the *at forms above are what the
            // runtime emits. Landlock confines these to the home
            // exactly like the *at forms.
            #[cfg(target_arch = "x86_64")]
            syscalls.extend([
                libc::SYS_open,
                libc::SYS_mkdir,
                libc::SYS_rmdir,
                libc::SYS_unlink,
                libc::SYS_rename,
                libc::SYS_readlink,
                libc::SYS_chmod,
                libc::SYS_stat,
                libc::SYS_lstat,
                libc::SYS_access,
            ]);
        }
        Profile::HelperProxy { .. } => {
            // Reap the session child. Signalling it is the
            // conditional `kill` below, filtered to its pid.
            // No openat/exec/socket: the shell was spawned
            // before this profile was applied and is unaffected.
            syscalls.push(libc::SYS_wait4);
        }
    }
    syscalls
}

/// Argument-filtered syscalls: (syscall, arg index, allowed
/// values). Everything else about these syscalls is denied.
// ioctl request constants are u64 on glibc, narrower on musl.
#[allow(clippy::unnecessary_cast)]
fn conditional_syscalls(profile: Profile) -> Vec<(i64, u8, Vec<u64>)> {
    #[allow(unused_mut)]
    let mut conditionals = vec![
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
    ];
    if let Profile::HelperProxy { child_pid } = profile {
        // PTY resize (TIOCSWINSZ) on the inherited master fd,
        // and kill(2) to exactly the session child pid — the
        // portable-pty killer (SIGHUP) and the piped signal path
        // (SIGTERM) both go through it. Any other pid, including
        // process-group (negative) forms, returns EPERM. The
        // signal number is unrestricted: signalling its own
        // session child is the helper's job.
        for (syscall, _, values) in &mut conditionals {
            if *syscall == libc::SYS_ioctl {
                values.push(libc::TIOCSWINSZ as u64);
            }
        }
        conditionals.push((libc::SYS_kill, 0, vec![u64::from(child_pid)]));
    }
    conditionals
}

fn build_filter(profile: Profile) -> Result<(BpfProgram, usize), String> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall in allowed_syscalls(profile) {
        rules.insert(syscall, Vec::new());
    }
    for (syscall, arg_index, values) in conditional_syscalls(profile) {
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

/// Enforce Landlock then the seccomp allowlist on this thread
/// (and, by inheritance, every thread/process it spawns from
/// here). Fail closed: any error means the caller must not
/// serve. `sftp_home` is the canonical admin home for the SFTP
/// profile and must be `None` for the deny-all profiles.
fn apply_sandbox(profile: Profile, sftp_home: Option<&Path>) -> Result<SandboxReport, String> {
    if profile == Profile::Sftp && sftp_home.is_none() {
        return Err("sftp sandbox requires the admin home".into());
    }
    if profile != Profile::Sftp && sftp_home.is_some() {
        return Err("only the sftp sandbox takes a home path".into());
    }
    if let Profile::HelperProxy { child_pid } = profile {
        if child_pid == 0 {
            return Err("helper sandbox requires the session child pid".into());
        }
    }
    rustix::thread::set_no_new_privs(true)
        .map_err(|error| format!("sandbox no_new_privs: {error}"))?;

    // Landlock first: handle every filesystem right (ABI v3,
    // incl. truncate) and TCP bind/connect (ABI v4). Worker and
    // helper-proxy grant none; SFTP grants the home rule only.
    let created = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V3))
        .map_err(|error| format!("landlock handle fs: {error}"))?
        .handle_access(AccessNet::from_all(ABI::V4))
        .map_err(|error| format!("landlock handle net: {error}"))?
        .create()
        .map_err(|error| format!("landlock create: {error}"))?;
    let created = match sftp_home {
        Some(home) => {
            // Read/write/list/create/remove/rename/truncate
            // beneath the home. Deliberately absent: Execute
            // (uploaded files cannot run), MakeSym/MakeChar/
            // MakeBlock/MakeSock/MakeFifo (no new special files
            // or escape symlinks), IoctlDev/ResolveUnix (ABI v5+
            // rights are not handled, so they are not granted).
            let access = AccessFs::ReadFile
                | AccessFs::WriteFile
                | AccessFs::ReadDir
                | AccessFs::RemoveDir
                | AccessFs::RemoveFile
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::Refer
                | AccessFs::Truncate;
            let home_fd = PathFd::new(home)
                .map_err(|error| format!("landlock home {}: {error}", home.display()))?;
            created
                .add_rule(PathBeneath::new(home_fd, access))
                .map_err(|error| format!("landlock home rule: {error}"))?
        }
        None => created,
    };
    let status = created
        .restrict_self()
        .map_err(|error| format!("landlock restrict_self: {error}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(format!(
            "landlock not fully enforced (ruleset={:?} no_new_privs={}); refusing to serve unsandboxed",
            status.ruleset, status.no_new_privs
        ));
    }

    let (filter, count) = build_filter(profile)?;
    apply_filter(&filter).map_err(|error| format!("seccomp apply: {error}"))?;

    Ok(SandboxReport {
        profile: profile.name(),
        landlock: "fully_enforced",
        seccomp_syscalls: count,
    })
}

/// Pre-auth worker: Landlock deny-all + russh/tokio allowlist.
pub fn apply_worker_sandbox() -> Result<SandboxReport, String> {
    apply_sandbox(Profile::Worker, None)
}

/// SFTP session helper: Landlock home-only (no execute) + the
/// native SFTP file syscall allowlist. `home` must already be
/// canonicalized by the caller (the SFTP root is), so the rule
/// covers the real path, not a symlink to it.
pub fn apply_sftp_sandbox(home: &Path) -> Result<SandboxReport, String> {
    apply_sandbox(Profile::Sftp, Some(home))
}

/// Shell/exec session helper, after the shell child is spawned
/// and before the proxy threads start: Landlock deny-all +
/// proxy allowlist with `kill` filtered to `child_pid`. The
/// already-exec'd shell is not affected (see module docs).
pub fn apply_helper_proxy_sandbox(child_pid: u32) -> Result<SandboxReport, String> {
    apply_sandbox(Profile::HelperProxy { child_pid }, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile_syscalls(profile: Profile) -> Vec<i64> {
        allowed_syscalls(profile)
            .into_iter()
            .chain(
                conditional_syscalls(profile)
                    .into_iter()
                    .map(|(syscall, _, _)| syscall),
            )
            .collect()
    }

    /// Denied in every profile, no exceptions.
    fn always_denied() -> Vec<i64> {
        #[allow(unused_mut)]
        let mut denied = vec![
            libc::SYS_execve,
            libc::SYS_execveat,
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
            libc::SYS_tkill,
            libc::SYS_landlock_create_ruleset,
            libc::SYS_landlock_add_rule,
            libc::SYS_landlock_restrict_self,
            libc::SYS_seccomp,
            libc::SYS_getcwd,
            libc::SYS_symlinkat,
            libc::SYS_linkat,
            libc::SYS_mknodat,
            libc::SYS_fchownat,
            libc::SYS_utimensat,
        ];
        // Legacy open/readlink are SFTP-only on x86_64 (musl
        // open() is SYS_open there), asserted per-profile below;
        // neither exists on aarch64.
        denied
    }

    #[test]
    fn allowlists_exclude_dangerous_syscalls() {
        let profiles = [
            Profile::Worker,
            Profile::Sftp,
            Profile::HelperProxy { child_pid: 4242 },
        ];
        for profile in profiles {
            let allowed = profile_syscalls(profile);
            // No duplicates: a repeated entry would silently
            // replace conditional rules with an unconditional
            // allow.
            let mut sorted = allowed.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(
                sorted.len(),
                allowed.len(),
                "duplicate syscall in {} allowlist",
                profile.name()
            );
            for denied in always_denied() {
                assert!(
                    !allowed.contains(&denied),
                    "syscall {denied} must stay denied in {}",
                    profile.name()
                );
            }
            // The aarch64 equivalents of the x86_64 legacy
            // entries must stay allowed on every arch, or the
            // event loops break there.
            for required in [
                libc::SYS_ppoll,
                libc::SYS_pselect6,
                libc::SYS_epoll_pwait,
                libc::SYS_dup3,
            ] {
                assert!(
                    allowed.contains(&required),
                    "syscall {required} must stay allowed in {}",
                    profile.name()
                );
            }
            let (_, count) = build_filter(profile).unwrap();
            assert_eq!(count, allowed.len());
        }

        // Worker: no filesystem, no signalling, no reaping.
        let worker = profile_syscalls(Profile::Worker);
        #[cfg(target_arch = "x86_64")]
        assert!(
            !worker.contains(&libc::SYS_open),
            "worker must deny legacy open"
        );
        for denied in [
            libc::SYS_openat,
            libc::SYS_newfstatat,
            libc::SYS_statx,
            libc::SYS_readlinkat,
            libc::SYS_kill,
            libc::SYS_wait4,
        ] {
            assert!(!worker.contains(&denied), "worker must deny {denied}");
        }

        // SFTP: file surface present, still no kill/wait/exec.
        let sftp = profile_syscalls(Profile::Sftp);
        for required in [
            libc::SYS_openat,
            libc::SYS_newfstatat,
            libc::SYS_getdents64,
            libc::SYS_unlinkat,
            libc::SYS_mkdirat,
            libc::SYS_renameat2,
            libc::SYS_readlinkat,
            libc::SYS_ftruncate,
            libc::SYS_fchmodat,
        ] {
            assert!(sftp.contains(&required), "sftp must allow {required}");
        }
        #[cfg(target_arch = "x86_64")]
        assert!(
            sftp.contains(&libc::SYS_open),
            "sftp must allow legacy open (musl open())"
        );
        for denied in [libc::SYS_kill, libc::SYS_wait4] {
            assert!(!sftp.contains(&denied), "sftp must deny {denied}");
        }
        // Legacy x86_64 forms std emits: SFTP-only, never worker.
        #[cfg(target_arch = "x86_64")]
        for legacy in [
            libc::SYS_mkdir,
            libc::SYS_rmdir,
            libc::SYS_unlink,
            libc::SYS_rename,
            libc::SYS_readlink,
        ] {
            assert!(sftp.contains(&legacy), "sftp must allow {legacy}");
            assert!(!worker.contains(&legacy), "worker must deny {legacy}");
        }

        // Helper proxy: wait4 + kill conditional on exactly the
        // session child pid, PTY resize ioctl, no openat.
        let helper = Profile::HelperProxy { child_pid: 4242 };
        let helper_syscalls = profile_syscalls(helper);
        assert!(helper_syscalls.contains(&libc::SYS_wait4));
        assert!(!helper_syscalls.contains(&libc::SYS_openat));
        assert!(!helper_syscalls.contains(&libc::SYS_newfstatat));
        let conditionals = conditional_syscalls(helper);
        let kill = conditionals
            .iter()
            .find(|(syscall, _, _)| *syscall == libc::SYS_kill)
            .expect("helper kill rule");
        assert_eq!(kill.1, 0, "kill filtered on pid argument");
        assert_eq!(kill.2, vec![4242], "kill filtered to the child pid");
        let ioctl = conditionals
            .iter()
            .find(|(syscall, _, _)| *syscall == libc::SYS_ioctl)
            .expect("helper ioctl rule");
        #[allow(clippy::unnecessary_cast)]
        let tiocswinsz = libc::TIOCSWINSZ as u64;
        assert!(ioctl.2.contains(&tiocswinsz), "PTY resize must work");
        // Worker/SFTP ioctl must not gain TIOCSWINSZ.
        for profile in [Profile::Worker, Profile::Sftp] {
            let ioctl = conditional_syscalls(profile)
                .into_iter()
                .find(|(syscall, _, _)| *syscall == libc::SYS_ioctl)
                .expect("ioctl rule");
            assert!(
                !ioctl.2.contains(&tiocswinsz),
                "{} must not gain TIOCSWINSZ",
                profile.name()
            );
        }
    }

    /// Enforcement proofs in child processes (the sandbox is
    /// irreversible, so it cannot run in the test harness
    /// process). Each child re-runs this test with
    /// OX_SANDBOX_TEST_CHILD=<profile>, applies that profile,
    /// probes allowed and denied operations, and exits.
    #[test]
    fn sandbox_profiles_enforce_in_child_processes() {
        if let Ok(profile) = std::env::var("OX_SANDBOX_TEST_CHILD") {
            match profile.as_str() {
                "worker" => probe_worker(),
                "sftp" => probe_sftp(),
                "helper" => probe_helper(),
                other => panic!("unknown sandbox test profile {other}"),
            }
            println!("SANDBOX_PROBES_OK {profile}");
            std::process::exit(0);
        }
        let exe = std::env::current_exe().unwrap();
        for profile in ["worker", "sftp", "helper"] {
            let output = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "sandbox::tests::sandbox_profiles_enforce_in_child_processes",
                    "--nocapture",
                ])
                .env("OX_SANDBOX_TEST_CHILD", profile)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.contains("SANDBOX_UNAVAILABLE") {
                // Explicit, visible skip: this kernel cannot
                // enforce Landlock ABI v4. Laptop + QEMU Pure
                // proofs cover enforcement; every profile fails
                // closed here.
                eprintln!("sandbox enforcement unavailable on this kernel: {stdout}");
                return;
            }
            assert!(
                output.status.success() && stdout.contains("SANDBOX_PROBES_OK"),
                "sandbox {profile} child failed: status={} stdout={stdout} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    fn unavailable(error: String) -> ! {
        println!("SANDBOX_UNAVAILABLE {error}");
        std::process::exit(3);
    }

    fn probe_worker() {
        // An fd opened before the sandbox stays usable.
        let mut sink = std::fs::File::options()
            .write(true)
            .open("/dev/null")
            .unwrap();
        match apply_worker_sandbox() {
            Ok(report) => {
                assert_eq!(report.profile, "worker");
                assert_eq!(report.landlock, "fully_enforced");
            }
            Err(error) => unavailable(error),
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
    }

    fn probe_sftp() {
        // Nested home: Landlock must allow beneath it without
        // any ancestor rule, and deny everything outside it.
        let base = std::env::temp_dir().join(format!("ox-sftp-sandbox-{}", std::process::id()));
        let home = base.join("nested/home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("seed.txt"), b"seed").unwrap();
        let outside = base.join("outside.txt");
        std::fs::write(&outside, b"outside").unwrap();
        let home = home.canonicalize().unwrap();
        match apply_sftp_sandbox(&home) {
            Ok(report) => {
                assert_eq!(report.profile, "sftp");
                assert_eq!(report.landlock, "fully_enforced");
            }
            Err(error) => unavailable(error),
        }
        // Inside the home: the full SFTP surface works.
        assert_eq!(
            std::fs::read_to_string(home.join("seed.txt")).unwrap(),
            "seed"
        );
        std::fs::write(home.join("upload.txt"), b"data").unwrap();
        std::fs::create_dir(home.join("sub")).unwrap();
        std::fs::rename(home.join("upload.txt"), home.join("sub/moved.txt")).unwrap();
        let names: Vec<String> = std::fs::read_dir(&home)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().any(|name| name == "seed.txt"));
        assert!(names.iter().any(|name| name == "sub"));
        {
            use std::os::unix::fs::PermissionsExt;
            let file = std::fs::File::options()
                .write(true)
                .open(home.join("sub/moved.txt"))
                .unwrap();
            file.set_len(2).unwrap();
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        std::fs::remove_file(home.join("sub/moved.txt")).unwrap();
        std::fs::remove_dir(home.join("sub")).unwrap();
        // Outside the home: read, write and traversal all denied,
        // even though the uid could normally reach them.
        assert!(
            std::fs::read_to_string(&outside).is_err(),
            "read outside home must be denied"
        );
        assert!(
            std::fs::write(base.join("escape.txt"), b"x").is_err(),
            "write outside home must be denied"
        );
        assert!(
            std::fs::File::open("/etc/hostname").is_err(),
            "system file read must be denied"
        );
        // No exec (seccomp + no Landlock Execute), no socket,
        // no symlink creation.
        assert!(
            std::process::Command::new("/bin/true").status().is_err(),
            "exec must be denied"
        );
        assert!(
            std::net::TcpListener::bind("127.0.0.1:0").is_err(),
            "socket/bind must be denied"
        );
        assert!(
            std::os::unix::fs::symlink("/etc", home.join("escape-link")).is_err(),
            "symlink creation must be denied"
        );
    }

    fn probe_helper() {
        // Spawn the "shell" first, exactly like the helper: it
        // must keep full system access after the helper
        // sandboxes itself.
        let marker = std::env::temp_dir().join(format!("ox-helper-sandbox-{}", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        let mut child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &format!(
                    "cat /etc/hostname >/dev/null && echo shell-unconfined > {} && sleep 30",
                    marker.display()
                ),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        // Wait for the shell to prove it ran unconfined *before*
        // the sandbox; it re-proves after via the marker check
        // ordering in the itest. Here the point is the helper
        // side: deny-all for us, kill only to the child.
        for _ in 0..100 {
            if marker.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(marker.exists(), "shell child did not run");
        match apply_helper_proxy_sandbox(child_pid) {
            Ok(report) => {
                assert_eq!(report.profile, "helper-proxy");
                assert_eq!(report.landlock, "fully_enforced");
            }
            Err(error) => unavailable(error),
        }
        // Helper side is deny-all now.
        assert!(
            std::fs::File::open("/etc/hostname").is_err(),
            "helper open must be denied"
        );
        assert!(
            std::process::Command::new("/bin/true").status().is_err(),
            "helper exec must be denied"
        );
        assert!(
            std::net::TcpListener::bind("127.0.0.1:0").is_err(),
            "helper socket/bind must be denied"
        );
        // kill is filtered to the session child: signalling our
        // own pid (signal 0 probe) is EPERM, the child works,
        // and wait4 reaps it.
        let own =
            rustix::process::Pid::from_raw(i32::try_from(std::process::id()).unwrap()).unwrap();
        assert!(
            rustix::process::kill_process(own, rustix::process::Signal::TERM).is_err(),
            "kill to a non-child pid must be denied"
        );
        let child_rustix =
            rustix::process::Pid::from_raw(i32::try_from(child_pid).unwrap()).unwrap();
        rustix::process::kill_process(child_rustix, rustix::process::Signal::TERM)
            .expect("kill to the session child must work");
        let status = child.wait().unwrap();
        assert!(!status.success(), "child should die by SIGTERM");
        // Proxy threads spawned after the sandbox inherit it.
        let handle = std::thread::spawn(|| std::fs::File::open("/etc/hostname").is_err());
        assert!(handle.join().unwrap(), "proxy thread must inherit sandbox");
    }
}
