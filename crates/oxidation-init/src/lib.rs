//! Container/supervisor prototypes for oxidation-init. Systemd remains PID 1
//! in the shipped image. `signals` covers forwarding to direct children and
//! graceful stop, `orphans` detects adopted zombies, and `activation` parses
//! the LISTEN_PID/LISTEN_FDNAMES contract; catching signals delivered to the
//! supervisor itself, reaping adopted orphans, and fd>=3 placement still
//! need a libc/unsafe decision (std has no signal API).

pub mod activation;
pub mod cgroup;
pub mod journal;
pub mod notify;
pub mod order;
pub mod orphans;
pub mod signals;
pub mod socket_activation;
pub mod spec;
pub mod supervisor;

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
