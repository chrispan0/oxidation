//! Orphaned-descendant adoption and reaping, safe crates only.
//!
//! No `unsafe` in this crate: becoming an adopter uses rustix
//! `set_child_subreaper` (`prctl(PR_SET_CHILD_SUBREAPER)`; unnecessary but
//! harmless as PID 1, which adopts by default) and reaping uses rustix
//! `waitpid`. Systemd remains PID 1 in the shipped image until parity
//! gates pass.
//!
//! Reaping is deliberately targeted, never `waitpid(-1)`: adopted zombies
//! are found via `/proc` (state `Z`, `ppid` == supervisor), tracked direct
//! children are excluded, and each remaining PID is reaped individually.
//! A blanket any-child wait could steal a tracked child's exit status
//! from `Child::try_wait` and break restart accounting. Direct children
//! stay owned by the supervisor's `Child` handles.

use std::{
    collections::{BTreeMap, HashSet},
    fs, io,
    path::Path,
};

/// The fields of `/proc/<pid>/stat` this module needs. `comm` may contain
/// spaces and parentheses, so parsing anchors on the last `)` in the line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcStat {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub ppid: u32,
    pub pgrp: u32,
}

pub fn parse_stat(contents: &str) -> Option<ProcStat> {
    let (prefix, mut fields) = split_stat(contents)?;
    let (pid, comm) = prefix.split_once('(')?;
    let pid: u32 = pid.trim().parse().ok()?;
    let comm = comm.to_owned();
    let state = fields.next()?.chars().next()?;
    let ppid: u32 = fields.next()?.parse().ok()?;
    let pgrp: u32 = fields.next()?.parse().ok()?;
    Some(ProcStat {
        pid,
        comm,
        state,
        ppid,
        pgrp,
    })
}

/// Split off the fields after comm, which may itself contain parentheses.
pub(crate) fn split_stat(contents: &str) -> Option<(&str, std::str::SplitWhitespace<'_>)> {
    let (prefix, fields) = contents.rsplit_once(')')?;
    Some((prefix, fields.split_whitespace()))
}

impl ProcStat {
    pub fn is_zombie(&self) -> bool {
        self.state == 'Z'
    }

    /// Adopted by `adopter_pid` (the supervisor, or 1 when it is PID 1).
    pub fn is_adopted_by(&self, adopter_pid: u32) -> bool {
        self.ppid == adopter_pid
    }
}

/// Scans `proc_root` (normally `/proc`) for zombies adopted by
/// `adopter_pid`. Unreadable or vanished entries are skipped: processes exit
/// during scans as a matter of course. Sorted by PID for stable reporting.
fn scan_proc_stats(proc_root: &Path) -> io::Result<Vec<ProcStat>> {
    let mut stats = Vec::new();
    for entry in fs::read_dir(proc_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(contents) = fs::read(entry.path().join("stat")) else {
            continue;
        };
        // comm may hold any bytes; the numeric fields are ASCII, so a lossy
        // decode only alters comm and the zombie is still reaped.
        if let Some(stat) = parse_stat(&String::from_utf8_lossy(&contents)) {
            stats.push(stat);
        }
    }
    stats.sort_by_key(|stat| stat.pid);
    Ok(stats)
}

pub fn scan_adopted_zombies(proc_root: &Path, adopter_pid: u32) -> io::Result<Vec<ProcStat>> {
    Ok(scan_proc_stats(proc_root)?
        .into_iter()
        .filter(|stat| stat.is_zombie() && stat.is_adopted_by(adopter_pid))
        .collect())
}

/// PIDs currently in process group `pgid`. Used at shutdown to name
/// exactly the leftover descendants about to be SIGKILLed, so the
/// following reap can be targeted at those PIDs only.
pub fn scan_process_group_members(proc_root: &Path, pgid: u32) -> Vec<u32> {
    scan_proc_stats(proc_root)
        .map(|stats| {
            stats
                .into_iter()
                .filter(|stat| stat.pgrp == pgid)
                .map(|stat| stat.pid)
                .collect()
        })
        .unwrap_or_default()
}

/// Become the child subreaper for this process tree so orphaned
/// descendants are adopted here instead of by PID 1. Call before spawning
/// services. Any non-zero prctl argument enables it; rustix models that
/// as `Some(pid)`.
/// Whether orphaned descendants are adopted by this process at all:
/// PID 1 adopts by default, others only as child subreaper. When
/// false, a zombie scan for `ppid == us` can only find our own direct
/// children, and reaping those would steal their exit status from
/// their `Child` handles, so callers must skip orphan reaping.
pub fn is_orphan_adopter() -> bool {
    std::process::id() == 1
        || rustix::process::child_subreaper()
            .map(|subreaper| subreaper.is_some())
            .unwrap_or(false)
}

pub fn become_child_subreaper() -> io::Result<()> {
    rustix::process::set_child_subreaper(Some(rustix::process::getpid())).map_err(io::Error::from)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReapedOrphan {
    pub pid: u32,
    pub comm: String,
    pub exit_status: Option<i32>,
    pub terminating_signal: Option<i32>,
}

/// Reap adopted zombies (see module docs for why this is targeted).
/// `tracked` holds direct-child PIDs owned by `Child` handles; they are
/// never reaped here. Vanished/already-reaped PIDs are skipped, not errors.
pub fn reap_adopted_zombies(
    proc_root: &Path,
    adopter_pid: u32,
    tracked: &HashSet<u32>,
) -> io::Result<Vec<ReapedOrphan>> {
    let mut reaped = Vec::new();
    for zombie in scan_adopted_zombies(proc_root, adopter_pid)? {
        if zombie.pid <= 1 || zombie.pid == adopter_pid || tracked.contains(&zombie.pid) {
            continue;
        }
        if let Some(orphan) = try_reap(zombie.pid, &zombie.comm) {
            reaped.push(orphan);
        }
    }
    Ok(reaped)
}

fn try_reap(pid: u32, comm: &str) -> Option<ReapedOrphan> {
    let pid_raw = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)?;
    // Still running (should not happen for a zombie) or raced with
    // another reaper: leave it for the next scan.
    let (_, status) =
        rustix::process::waitpid(Some(pid_raw), rustix::process::WaitOptions::NOHANG).ok()??;
    Some(ReapedOrphan {
        pid,
        comm: comm.to_owned(),
        exit_status: status.exit_status(),
        terminating_signal: status.terminating_signal(),
    })
}

/// Reap only the named PIDs, and only while they are zombies adopted
/// by `adopter_pid`. Shutdown uses this for the leftover descendants
/// it just SIGKILLed: a general adopted-zombie scan at that point
/// could also reap unrelated direct children of the embedding
/// process (in tests, other tests' children) and steal their exit
/// status from their `Child` handles.
pub fn reap_specific_zombies(
    proc_root: &Path,
    adopter_pid: u32,
    pids: &HashSet<u32>,
) -> io::Result<Vec<ReapedOrphan>> {
    let mut reaped = Vec::new();
    for zombie in scan_adopted_zombies(proc_root, adopter_pid)? {
        if zombie.pid <= 1 || zombie.pid == adopter_pid || !pids.contains(&zombie.pid) {
            continue;
        }
        if let Some(orphan) = try_reap(zombie.pid, &zombie.comm) {
            reaped.push(orphan);
        }
    }
    Ok(reaped)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrphanEvent {
    /// First sighting of an adopted zombie; journal this so adoption is
    /// visible even before the targeted reap lands.
    AdoptedZombieSeen { pid: u32, comm: String },
    /// A previously seen zombie disappeared (reaped by the real init, or
    /// the future waitpid integration landed).
    AdoptedZombieGone { pid: u32 },
}

/// Accounting across scans so each zombie is reported once, not every tick.
#[derive(Debug, Default)]
pub struct OrphanRegistry {
    seen: BTreeMap<u32, String>,
}

impl OrphanRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, zombies: &[ProcStat]) -> Vec<OrphanEvent> {
        let mut events = Vec::new();
        let current: BTreeMap<u32, &str> = zombies
            .iter()
            .map(|stat| (stat.pid, stat.comm.as_str()))
            .collect();
        for (pid, comm) in &current {
            if !self.seen.contains_key(pid) {
                events.push(OrphanEvent::AdoptedZombieSeen {
                    pid: *pid,
                    comm: (*comm).to_owned(),
                });
            }
        }
        let gone: Vec<u32> = self
            .seen
            .keys()
            .filter(|pid| !current.contains_key(pid))
            .copied()
            .collect();
        for pid in gone {
            self.seen.remove(&pid);
            events.push(OrphanEvent::AdoptedZombieGone { pid });
        }
        for (pid, comm) in current {
            self.seen.insert(pid, comm.to_owned());
        }
        events
    }

    /// Zombies currently known stuck under this supervisor.
    pub fn stuck(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "ox-orphans-test-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn add(&self, pid: u32, stat: &str) {
            let dir = self.0.join(pid.to_string());
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("stat"), stat).unwrap();
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parses_stat_with_spaces_and_parens_in_comm() {
        let stat = parse_stat("4242 (my (weird) proc) Z 1 4242 4242 0 -1 0").unwrap();
        assert_eq!(stat.pid, 4242);
        assert_eq!(stat.comm, "my (weird) proc");
        assert_eq!(stat.state, 'Z');
        assert_eq!(stat.ppid, 1);
        assert_eq!(stat.pgrp, 4242);
        assert!(stat.is_zombie());
        assert!(stat.is_adopted_by(1));
    }

    #[test]
    fn rejects_malformed_stat() {
        assert_eq!(parse_stat(""), None);
        assert_eq!(parse_stat("not a stat line"), None);
        assert_eq!(parse_stat("12 (x)"), None);
        assert_eq!(parse_stat("12 (x) Z notanumber"), None);
    }

    #[test]
    fn scan_finds_only_adopted_zombies() {
        let proc_root = TempDir::new();
        proc_root.add(101, "101 (adopted) Z 500 101 101 0 -1 0");
        proc_root.add(102, "102 (running) S 500 102 102 0 -1 0");
        proc_root.add(103, "103 (other-parent) Z 999 103 103 0 -1 0");
        fs::create_dir(proc_root.0.join("self")).unwrap();
        fs::write(proc_root.0.join("uptime"), "1.0 2.0").unwrap();

        let zombies = scan_adopted_zombies(&proc_root.0, 500).unwrap();
        assert_eq!(zombies.len(), 1);
        assert_eq!(zombies[0].pid, 101);
        assert_eq!(zombies[0].comm, "adopted");
    }

    #[test]
    fn scan_keeps_zombies_with_non_utf8_comm() {
        let proc_root = TempDir::new();
        let dir = proc_root.0.join("104");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("stat"), b"104 (bad\xff) Z 500 104 104 0 -1 0").unwrap();
        let zombies = scan_adopted_zombies(&proc_root.0, 500).unwrap();
        assert_eq!(zombies.len(), 1);
        assert_eq!(zombies[0].pid, 104);
        assert_eq!(zombies[0].comm, "bad\u{fffd}");
    }

    #[test]
    fn registry_reports_each_zombie_once_until_gone() {
        let zombie = |pid: u32| ProcStat {
            pid,
            comm: "orphan".to_owned(),
            state: 'Z',
            ppid: 1,
            pgrp: pid,
        };
        let mut registry = OrphanRegistry::new();
        assert_eq!(
            registry.observe(&[zombie(10), zombie(11)]),
            vec![
                OrphanEvent::AdoptedZombieSeen {
                    pid: 10,
                    comm: "orphan".to_owned()
                },
                OrphanEvent::AdoptedZombieSeen {
                    pid: 11,
                    comm: "orphan".to_owned()
                },
            ]
        );
        assert_eq!(registry.stuck(), 2);
        // Same set again: no repeat noise.
        assert!(registry.observe(&[zombie(10), zombie(11)]).is_empty());
        // One disappears, one new appears.
        assert_eq!(
            registry.observe(&[zombie(11), zombie(12)]),
            vec![
                OrphanEvent::AdoptedZombieSeen {
                    pid: 12,
                    comm: "orphan".to_owned()
                },
                OrphanEvent::AdoptedZombieGone { pid: 10 },
            ]
        );
        assert_eq!(registry.stuck(), 2);
    }

    #[test]
    fn real_proc_scan_runs_and_excludes_self() {
        // Smoke test against the live /proc: must not error, and this test
        // process is nobody's zombie.
        let zombies = scan_adopted_zombies(Path::new("/proc"), std::process::id()).unwrap();
        assert!(zombies.iter().all(|stat| stat.pid != std::process::id()));
    }
}
