//! Durable, fail-closed state for deployment transactions.
//!
//! Three small files live in one root-only directory:
//!   * `oxpkg-txn`: in-progress marker. Written before `bootc upgrade` /
//!     `rollback` mutates anything, cleared only once the outcome is
//!     verified. A marker found at startup means a previous run died (or
//!     could not verify its own compensation), so the next run refuses.
//!   * `oxpkg-failed-digests`: digests that failed post-stage health and
//!     were rolled back, so the same bad deployment is not re-applied
//!     every run (rollback ping-pong).
//!   * `reboot-ledger`: unix timestamps of issued reboots, written before
//!     the reboot is requested; caps unattended reboot loops.
//!
//! Every write is temp file + fsync + rename + directory fsync. Every
//! parse is strict: unknown or malformed content is an error, and callers
//! treat an error as "refuse", never as "empty".

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const DEFAULT_STATE_DIR: &str = "/var/lib/oxidation";
const TXN_FILE: &str = "oxpkg-txn";
const FAILED_FILE: &str = "oxpkg-failed-digests";
const LEDGER_FILE: &str = "reboot-ledger";
const MAX_FAILED_DIGESTS: usize = 64;
const MAX_LEDGER_ENTRIES: usize = 16;
/// Unattended reboot cap: at most this many reboots per rolling day.
pub const MAX_REBOOTS_PER_DAY: usize = 3;
const DAY_SECS: i64 = 86_400;

/// Create the state dir (0700) or verify an existing one: a real
/// directory (no symlink) that is not group/world writable.
pub fn ensure_dir(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if !meta.is_dir() => Err(format!(
            "state path {} is not a real directory (symlinks are refused)",
            dir.display()
        )),
        Ok(meta) if meta.mode() & 0o022 != 0 => Err(format!(
            "state directory {} is group/world writable (mode {:o})",
            dir.display(),
            meta.mode() & 0o7777
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|err| format!("cannot create state directory {}: {err}", dir.display())),
        Err(err) => Err(format!(
            "cannot stat state directory {}: {err}",
            dir.display()
        )),
    }
}

fn sync_dir(dir: &Path) -> Result<(), String> {
    File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|err| format!("cannot fsync {}: {err}", dir.display()))
}

/// Crash-safe replace: readers see the old or the new content, never a
/// torn file, and the new content survives power loss once this returns.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(format!("bad state path {}", path.display()));
    };
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        name.to_string_lossy(),
        std::process::id()
    ));
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("cannot clear stale {}: {err}", tmp.display())),
    }
    // create_new = O_EXCL: never follows a planted symlink.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|err| format!("cannot create {}: {err}", tmp.display()))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {err}", tmp.display()));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("cannot replace {}: {err}", path.display()));
    }
    sync_dir(dir)
}

fn read_optional(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("cannot read {}: {err}", path.display())),
    }
}

/// Current unix seconds; an unreadable clock is an error (callers
/// withhold the reboot rather than guess).
pub fn now_unix() -> Result<i64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| format!("system clock is before the unix epoch: {err}"))
        .and_then(|elapsed| {
            i64::try_from(elapsed.as_secs()).map_err(|_| "system clock out of range".to_owned())
        })
}

/// `sha256:` + 64 lowercase hex. Anything else is never written to a
/// state file (no newline/field injection) and never trusted.
pub fn valid_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

// ---------------------------------------------------------------- txn

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Txn {
    pub action: String,
    pub phase: String,
    pub started: i64,
}

impl Txn {
    pub const ACTIONS: [&'static str; 2] = ["update", "rollback"];
    pub const PHASES: [&'static str; 3] = ["staging", "verifying", "compensating"];

    pub fn path(dir: &Path) -> PathBuf {
        dir.join(TXN_FILE)
    }

    pub fn describe(&self) -> String {
        format!(
            "interrupted {} (phase {}, started unix {})",
            self.action, self.phase, self.started
        )
    }

    fn render(&self) -> String {
        format!(
            "action={}\nphase={}\nstarted={}\n",
            self.action, self.phase, self.started
        )
    }

    fn parse(text: &str) -> Result<Self, String> {
        let (mut action, mut phase, mut started) = (None, None, None);
        for line in text.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("bad line {line:?}"))?;
            let duplicate = match key {
                "action" if Self::ACTIONS.contains(&value) => {
                    action.replace(value.to_owned()).is_some()
                }
                "phase" if Self::PHASES.contains(&value) => {
                    phase.replace(value.to_owned()).is_some()
                }
                "started" => value
                    .parse::<i64>()
                    .map(|parsed| started.replace(parsed).is_some())
                    .map_err(|_| format!("bad started {value:?}"))?,
                _ => return Err(format!("bad entry {line:?}")),
            };
            if duplicate {
                return Err(format!("duplicate {key}"));
            }
        }
        match (action, phase, started) {
            (Some(action), Some(phase), Some(started)) => Ok(Self {
                action,
                phase,
                started,
            }),
            _ => Err("missing action/phase/started".into()),
        }
    }

    /// `Ok(None)` = no marker. A corrupt marker is an error: it still
    /// means "something was in flight", so callers refuse.
    pub fn load(dir: &Path) -> Result<Option<Self>, String> {
        let path = Self::path(dir);
        read_optional(&path)?
            .map(|text| {
                Self::parse(&text).map_err(|err| format!("{} is corrupt: {err}", path.display()))
            })
            .transpose()
    }

    pub fn store(&self, dir: &Path) -> Result<(), String> {
        write_atomic(&Self::path(dir), self.render().as_bytes())
    }

    pub fn clear(dir: &Path) -> Result<(), String> {
        let path = Self::path(dir);
        match fs::remove_file(&path) {
            Ok(()) => sync_dir(dir),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("cannot remove {}: {err}", path.display())),
        }
    }
}

// --------------------------------------------------------- quarantine

/// Digests that failed health and were rolled back.
pub fn failed_digests(dir: &Path) -> Result<Vec<String>, String> {
    let path = dir.join(FAILED_FILE);
    let Some(text) = read_optional(&path)? else {
        return Ok(Vec::new());
    };
    text.lines()
        .map(|line| {
            if valid_digest(line) {
                Ok(line.to_owned())
            } else {
                Err(format!(
                    "{} is corrupt: bad digest {line:?}",
                    path.display()
                ))
            }
        })
        .collect()
}

pub fn quarantine_digest(dir: &Path, digest: &str) -> Result<(), String> {
    if !valid_digest(digest) {
        return Err(format!("not recording unverifiable digest {digest:?}"));
    }
    // A corrupt list is rebuilt: the new entry is still worth keeping,
    // and readers already refuse on corruption.
    let mut all = failed_digests(dir).unwrap_or_default();
    all.retain(|known| known != digest);
    all.push(digest.to_owned());
    let skip = all.len().saturating_sub(MAX_FAILED_DIGESTS);
    let body: String = all[skip..].iter().map(|d| format!("{d}\n")).collect();
    write_atomic(&dir.join(FAILED_FILE), body.as_bytes())
}

// ------------------------------------------------------------- ledger

pub struct RebootLedger {
    path: PathBuf,
}

impl RebootLedger {
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(LEDGER_FILE),
        }
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load(&self) -> Result<Vec<i64>, String> {
        let Some(text) = read_optional(&self.path)? else {
            return Ok(Vec::new());
        };
        text.lines()
            .map(|line| {
                line.parse::<i64>()
                    .map_err(|_| format!("{} is corrupt: bad entry {line:?}", self.path.display()))
            })
            .collect()
    }

    /// Unattended-reboot guard. Entries from the future (clock skew) count
    /// as recent, and a corrupt ledger refuses: both fail closed.
    pub fn guard(&self, now: i64) -> Result<(), String> {
        let recent = self
            .load()?
            .into_iter()
            .filter(|at| now.saturating_sub(*at) < DAY_SECS)
            .count();
        if recent >= MAX_REBOOTS_PER_DAY {
            return Err(format!(
                "reboot loop guard: {recent} reboots already requested in the last 24h \
                 (max {MAX_REBOOTS_PER_DAY}); investigate, then remove {} to re-arm",
                self.path.display()
            ));
        }
        Ok(())
    }

    /// Durably record a reboot request. Must succeed before the reboot is
    /// issued. A corrupt ledger is replaced and reported via the returned
    /// warning (the explicit/manual path must not be blocked by it; the
    /// unattended path already refused in [`Self::guard`]).
    pub fn record(&self, now: i64) -> Result<Option<String>, String> {
        let (mut entries, warning) = match self.load() {
            Ok(entries) => (entries, None),
            Err(err) => (Vec::new(), Some(format!("{err}; ledger reset"))),
        };
        entries.push(now);
        let skip = entries.len().saturating_sub(MAX_LEDGER_ENTRIES);
        let body: String = entries[skip..].iter().map(|at| format!("{at}\n")).collect();
        write_atomic(&self.path, body.as_bytes())?;
        Ok(warning)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) fn temp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "oxpkg-state-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    const D1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const D2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn atomic_write_replaces_without_leaving_temp_files() {
        let dir = temp_dir("atomic");
        let path = dir.join("f");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "two");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn atomic_write_does_not_follow_a_planted_temp_symlink() {
        let dir = temp_dir("symlink");
        let victim = dir.join("victim");
        fs::write(&victim, "keep").unwrap();
        let tmp = dir.join(format!(".f.{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        write_atomic(&dir.join("f"), b"new").unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(fs::read_to_string(dir.join("f")).unwrap(), "new");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ensure_dir_creates_0700_and_refuses_symlink_and_open_modes() {
        let base = temp_dir("ensure");
        let dir = base.join("state");
        ensure_dir(&dir).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        ensure_dir(&dir).unwrap();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(ensure_dir(&dir).unwrap_err().contains("writable"));

        let link = base.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(ensure_dir(&link)
            .unwrap_err()
            .contains("not a real directory"));
        let file = base.join("file");
        fs::write(&file, "").unwrap();
        assert!(ensure_dir(&file).is_err());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn txn_round_trips_and_rejects_every_corruption() {
        let dir = temp_dir("txn");
        assert_eq!(Txn::load(&dir).unwrap(), None);
        let txn = Txn {
            action: "update".into(),
            phase: "staging".into(),
            started: 1_700_000_000,
        };
        txn.store(&dir).unwrap();
        assert_eq!(Txn::load(&dir).unwrap(), Some(txn.clone()));
        assert!(txn.describe().contains("interrupted update"));
        for bad in [
            "",
            "garbage",
            "action=update\nphase=staging\n",
            "action=reboot\nphase=staging\nstarted=1\n",
            "action=update\nphase=nope\nstarted=1\n",
            "action=update\nphase=staging\nstarted=x\n",
            "action=update\naction=update\nphase=staging\nstarted=1\n",
            "action=update\nphase=staging\nstarted=1\nstarted=2\n",
            "action=update\nphase=staging\nstarted=1\nextra=1\n",
        ] {
            fs::write(Txn::path(&dir), bad).unwrap();
            assert!(Txn::load(&dir).unwrap_err().contains("corrupt"), "{bad:?}");
        }
        Txn::clear(&dir).unwrap();
        Txn::clear(&dir).unwrap();
        assert_eq!(Txn::load(&dir).unwrap(), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn digest_validation_blocks_injection() {
        assert!(valid_digest(D1));
        for bad in [
            "",
            "sha256:",
            "sha256:abc",
            "sha256:new",
            &format!("{D1}\nsha256:evil"),
            &D1.to_uppercase(),
            &format!("{D1} (amd64)"),
            &format!("-{D1}"),
        ] {
            assert!(!valid_digest(bad), "{bad:?}");
        }
        let dir = temp_dir("digest");
        assert!(quarantine_digest(&dir, "sha256:new").is_err());
        assert!(!dir.join(FAILED_FILE).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn quarantine_dedupes_caps_and_fails_closed_on_corruption() {
        let dir = temp_dir("quarantine");
        assert!(failed_digests(&dir).unwrap().is_empty());
        quarantine_digest(&dir, D1).unwrap();
        quarantine_digest(&dir, D2).unwrap();
        quarantine_digest(&dir, D1).unwrap();
        assert_eq!(failed_digests(&dir).unwrap(), [D2, D1]);
        for n in 0..(MAX_FAILED_DIGESTS + 5) {
            quarantine_digest(&dir, &format!("sha256:{n:064x}")).unwrap();
        }
        assert_eq!(failed_digests(&dir).unwrap().len(), MAX_FAILED_DIGESTS);
        fs::write(dir.join(FAILED_FILE), format!("{D1}\nnot-a-digest\n")).unwrap();
        assert!(failed_digests(&dir).unwrap_err().contains("corrupt"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ledger_guard_counts_a_rolling_day_and_fails_closed() {
        let dir = temp_dir("ledger");
        let ledger = RebootLedger::new(&dir);
        let now = 1_700_000_000;
        ledger.guard(now).unwrap();
        for offset in [300, 200, 100] {
            assert_eq!(ledger.record(now - offset).unwrap(), None);
        }
        assert!(ledger.guard(now).unwrap_err().contains("reboot loop guard"));
        // Old entries age out.
        ledger.guard(now + DAY_SECS + 1000).unwrap();
        // A future-dated entry (clock skew) still counts.
        assert!(ledger.guard(now - 1000).is_err());

        fs::write(ledger.path(), "garbage\n").unwrap();
        assert!(ledger.guard(now).unwrap_err().contains("corrupt"));
        let warning = ledger.record(now).unwrap().unwrap();
        assert!(warning.contains("ledger reset"), "{warning}");
        assert_eq!(
            fs::read_to_string(ledger.path()).unwrap(),
            format!("{now}\n")
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
