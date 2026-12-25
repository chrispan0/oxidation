//! Container/supervisor prototypes for oxidation-init. Systemd remains PID 1
//! in the shipped image until parity gates pass. Safe crates only, no
//! `unsafe` anywhere in this crate (workspace deny, no exceptions):
//! `signals` catches supervisor signals (signal-hook) and sends via
//! rustix, `orphans` adopts/reaps orphaned descendants (rustix
//! subreaper + targeted waitpid), `socket_activation` places
//! activation descriptors at fd 3 (command-fds + exec launcher +
//! listenfd), `activation` transfers descriptors to a running
//! process over a Unix socket (rustix SCM_RIGHTS), and `control` is
//! the supervisor control socket that wires that transfer into a
//! running supervisor (REGISTER/PASSFD/REQUESTFD, peer-credential
//! checked), and `cgroup` places services in cgroup v2 and SIGKILLs
//! the whole service cgroup on stop/watchdog escalation
//! (`cgroup.kill`, `cgroup.procs` fallback), reaching descendants
//! that escaped the process group. Remaining gaps are documented per
//! module (cgroup delegation/real-kernel enforcement). Pure
//! SELinux policy load/transitions live in `selinux`.

pub mod activation;
pub mod cgroup;
pub mod condition;
pub mod console_auth;
pub mod control;
pub mod devmgr;
pub mod environment;
pub mod journal;
pub mod notify;
pub mod order;
pub mod orphans;
pub mod pure;
pub mod selinux;
pub mod signals;
pub mod socket_activation;
pub mod spec;
pub mod supervisor;
pub mod timer;
pub mod unit;

#[cfg(test)]
mod test_support {
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "ox-init-test-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
