//! `newuidmap` / `newgidmap` helpers (shadow-utils contract), in
//! safe Rust: `#![forbid(unsafe_code)]` holds for the whole crate,
//! setuid binaries included.
//!
//! Rootless range mapping needs privilege: an unprivileged process
//! may map only its own single id, so mapping the subordinate range
//! from `/etc/subuid` (`oxidation:100000:65536`) into a container
//! user namespace goes through a setuid-root helper. That makes
//! these two small binaries security-critical, so the rules are
//! narrow and fail closed:
//!
//! - Fixed paths only (`/etc/subuid`, `/etc/subgid`, `/etc/passwd`,
//!   `/proc/<pid>/uid_map|gid_map`). No environment, no config, no
//!   NSS: Pure has exactly one account database, the files above.
//! - The caller is the *real* uid/gid from `/proc/self/status`
//!   (the effective uid is 0 because the binary is setuid; trusting
//!   it would let any caller claim root's ranges). Root is not
//!   exempt from the subuid check, matching shadow.
//! - The target process must be owned by the caller's real uid.
//!   The map file is opened first and ownership is checked on the
//!   opened file, so a pid reused between check and write cannot
//!   redirect the mapping into someone else's namespace: the write
//!   goes to the file description already validated.
//! - Every requested outside range must be covered by the caller's
//!   subordinate ranges plus the single self id (container root =
//!   the caller, `0 <uid> 1`). Anything else is refused before the
//!   kernel is asked; the kernel's own checks still apply on write.
//! - Extents must be non-empty, non-overlapping on both sides, and
//!   ascending inside, so the request is unambiguous.
//!
//! `fd:N` as the first argument (shadow's TOCTOU-free form, an open
//! descriptor for `/proc/<pid>`) is accepted via `/proc/self/fd/N`;
//! the same open-then-validate order applies.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

/// Which id space a helper invocation maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdKind {
    Uid,
    Gid,
}

impl IdKind {
    pub fn program(self) -> &'static str {
        match self {
            IdKind::Uid => "newuidmap",
            IdKind::Gid => "newgidmap",
        }
    }
    fn map_file(self) -> &'static str {
        match self {
            IdKind::Uid => "uid_map",
            IdKind::Gid => "gid_map",
        }
    }
    fn sub_file(self) -> &'static str {
        match self {
            IdKind::Uid => "/etc/subuid",
            IdKind::Gid => "/etc/subgid",
        }
    }
}

/// One mapping extent: `count` ids starting at `inside` in the new
/// namespace map to `count` ids starting at `outside` in the parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub inside: u32,
    pub outside: u32,
    pub count: u32,
}

/// Parse `pid|fd:N inside outside count [inside outside count...]`.
pub fn parse_args(args: &[String]) -> Result<(Target, Vec<Extent>), String> {
    let (target_arg, rest) = args
        .split_first()
        .ok_or("usage: newuidmap pid uid loweruid count [uid loweruid count...]")?;
    let target = if let Some(fd) = target_arg.strip_prefix("fd:") {
        let fd: u32 = fd
            .parse()
            .map_err(|_| format!("invalid fd argument {target_arg:?}"))?;
        Target::Fd(fd)
    } else {
        let pid: u32 = target_arg
            .parse()
            .map_err(|_| format!("invalid pid argument {target_arg:?}"))?;
        if pid <= 1 {
            return Err(format!("refusing to map ids for pid {pid}"));
        }
        Target::Pid(pid)
    };
    if rest.is_empty() || rest.len() % 3 != 0 {
        return Err("usage: newuidmap pid uid loweruid count [uid loweruid count...]".to_string());
    }
    let mut extents = Vec::new();
    for triple in rest.as_chunks::<3>().0 {
        let parse = |value: &String| -> Result<u32, String> {
            value
                .parse::<u32>()
                .map_err(|_| format!("invalid id argument {value:?}"))
        };
        extents.push(Extent {
            inside: parse(&triple[0])?,
            outside: parse(&triple[1])?,
            count: parse(&triple[2])?,
        });
    }
    validate_extents(&extents)?;
    Ok((target, extents))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Pid(u32),
    Fd(u32),
}

impl Target {
    fn proc_dir(self) -> PathBuf {
        match self {
            Target::Pid(pid) => PathBuf::from(format!("/proc/{pid}")),
            Target::Fd(fd) => PathBuf::from(format!("/proc/self/fd/{fd}")),
        }
    }
}

/// Structural validity, independent of who is asking: positive
/// counts, no 32-bit overflow on either side, ascending and
/// non-overlapping inside ranges, non-overlapping outside ranges.
pub fn validate_extents(extents: &[Extent]) -> Result<(), String> {
    if extents.is_empty() {
        return Err("no mapping extents given".to_string());
    }
    // The kernel caps extents per write; refuse absurd requests
    // here so the error names the real problem.
    if extents.len() > 64 {
        return Err(format!("too many mapping extents ({})", extents.len()));
    }
    let mut inside_end = 0u64;
    for extent in extents {
        if extent.count == 0 {
            return Err("mapping extent with count 0".to_string());
        }
        let start = u64::from(extent.inside);
        let end = start + u64::from(extent.count);
        if end > u64::from(u32::MAX) {
            return Err("inside id range overflows".to_string());
        }
        if start < inside_end {
            return Err("inside id ranges overlap or are not ascending".to_string());
        }
        inside_end = end;
        if u64::from(extent.outside) + u64::from(extent.count) > u64::from(u32::MAX) {
            return Err("outside id range overflows".to_string());
        }
    }
    let mut outside: Vec<(u64, u64)> = extents
        .iter()
        .map(|e| {
            (
                u64::from(e.outside),
                u64::from(e.outside) + u64::from(e.count),
            )
        })
        .collect();
    outside.sort_unstable();
    for pair in outside.windows(2) {
        if pair[1].0 < pair[0].1 {
            return Err("outside id ranges overlap".to_string());
        }
    }
    Ok(())
}

/// Subordinate ranges granted to `user` (name or numeric uid) in
/// subuid/subgid file contents. Malformed lines grant nothing.
pub fn sub_ranges(contents: &str, user: &str, uid: u32) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(':');
        let (Some(name), Some(start), Some(count), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if name != user && name != uid.to_string() {
            continue;
        }
        if let (Ok(start), Ok(count)) = (start.parse::<u32>(), count.parse::<u32>()) {
            if count > 0 && u64::from(start) + u64::from(count) <= u64::from(u32::MAX) {
                ranges.push((start, count));
            }
        }
    }
    ranges
}

/// Whether every outside id in `extents` is allowed: covered by the
/// subordinate `ranges` or the caller's own single id (`self_id`).
pub fn extents_allowed(extents: &[Extent], ranges: &[(u32, u32)], self_id: u32) -> bool {
    // Merge allowed intervals (subordinate ranges + the self point),
    // then require each extent to fit inside one merged interval.
    let mut allowed: Vec<(u64, u64)> = ranges
        .iter()
        .map(|&(start, count)| (u64::from(start), u64::from(start) + u64::from(count)))
        .collect();
    allowed.push((u64::from(self_id), u64::from(self_id) + 1));
    allowed.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for interval in allowed {
        match merged.last_mut() {
            Some(last) if interval.0 <= last.1 => last.1 = last.1.max(interval.1),
            _ => merged.push(interval),
        }
    }
    extents.iter().all(|extent| {
        let start = u64::from(extent.outside);
        let end = start + u64::from(extent.count);
        merged.iter().any(|&(lo, hi)| lo <= start && end <= hi)
    })
}

/// Real uid/gid of this process from `/proc/self/status`. In a
/// setuid helper the real ids are the caller's; the effective ids
/// are root's and must never be used for authorization.
pub fn real_ids() -> io::Result<(u32, u32)> {
    let status = fs::read_to_string("/proc/self/status")?;
    let field = |name: &str| -> io::Result<u32> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "status missing id field"))
    };
    Ok((field("Uid:")?, field("Gid:")?))
}

/// Account name for a uid from `/etc/passwd` contents, if present.
pub fn user_name(passwd: &str, uid: u32) -> Option<String> {
    passwd.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _passwd = parts.next()?;
        let entry_uid: u32 = parts.next()?.parse().ok()?;
        (entry_uid == uid).then(|| name.to_string())
    })
}

/// Run one helper invocation. Returns the process exit code; all
/// diagnostics go to stderr prefixed with the program name, like
/// shadow's helpers, because runtimes surface that text verbatim.
pub fn run(kind: IdKind, args: &[String]) -> i32 {
    match run_inner(kind, args) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("{}: {message}", kind.program());
            1
        }
    }
}

fn run_inner(kind: IdKind, args: &[String]) -> Result<(), String> {
    let (target, extents) = parse_args(args)?;
    let (real_uid, real_gid) = real_ids().map_err(|e| format!("cannot read own ids: {e}"))?;
    let self_id = match kind {
        IdKind::Uid => real_uid,
        IdKind::Gid => real_gid,
    };

    // Authorize against the subordinate file for the caller's
    // account. A missing file grants only the self id.
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let user = user_name(&passwd, real_uid).unwrap_or_default();
    let sub_contents = fs::read_to_string(kind.sub_file()).unwrap_or_default();
    let ranges = sub_ranges(&sub_contents, &user, real_uid);
    if !extents_allowed(&extents, &ranges, self_id) {
        return Err(format!(
            "requested mapping is outside the subordinate range for uid {real_uid} \
             ({}); refusing",
            kind.sub_file()
        ));
    }

    // Open first, validate ownership on the opened file, then write
    // to that same description: pid reuse cannot swap the target
    // between the check and the write.
    let map_path = target.proc_dir().join(kind.map_file());
    let mut map = File::options()
        .write(true)
        .open(&map_path)
        .map_err(|e| format!("cannot open {}: {e}", map_path.display()))?;
    let owner = map
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", map_path.display()))?
        .uid();
    if owner != real_uid {
        return Err(format!(
            "target process is owned by uid {owner}, not the caller uid {real_uid}; refusing"
        ));
    }
    let mut text = String::new();
    for extent in &extents {
        text.push_str(&format!(
            "{} {} {}\n",
            extent.inside, extent.outside, extent.count
        ));
    }
    map.write_all(text.as_bytes())
        .map_err(|e| format!("write to {} failed: {e}", kind.map_file()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn parses_the_compose_mapping() {
        // Exactly what youki asks for with subuid 100000:65536.
        let (target, extents) =
            parse_args(&args(&["4242", "0", "1000", "1", "1", "100000", "65536"])).unwrap();
        assert_eq!(target, Target::Pid(4242));
        assert_eq!(
            extents,
            [
                Extent {
                    inside: 0,
                    outside: 1000,
                    count: 1
                },
                Extent {
                    inside: 1,
                    outside: 100000,
                    count: 65536
                },
            ]
        );
        let (target, _) = parse_args(&args(&["fd:7", "0", "1000", "1"])).unwrap();
        assert_eq!(target, Target::Fd(7));
    }

    #[test]
    fn rejects_malformed_requests() {
        for bad in [
            vec![],
            vec!["4242"],
            vec!["4242", "0", "1000"],
            vec!["1", "0", "1000", "1"],
            vec!["0", "0", "1000", "1"],
            vec!["-1", "0", "1000", "1"],
            vec!["pid", "0", "1000", "1"],
            vec!["4242", "0", "1000", "0"],
            vec!["4242", "0", "4294967295", "2"],
            // Overlapping inside ranges.
            vec!["4242", "0", "1000", "10", "5", "2000", "10"],
            // Overlapping outside ranges.
            vec!["4242", "0", "1000", "10", "10", "1005", "10"],
            // Not ascending inside.
            vec!["4242", "10", "1000", "1", "0", "2000", "1"],
        ] {
            assert!(parse_args(&args(&bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn subordinate_ranges_and_authorization() {
        let contents = "# comment\noxidation:100000:65536\nother:200000:65536\n1000:300000:10\nbroken line\nbad:x:y\n";
        assert_eq!(
            sub_ranges(contents, "oxidation", 1000),
            [(100000, 65536), (300000, 10)]
        );
        assert_eq!(sub_ranges(contents, "nobody", 65534), []);
        let ranges = [(100000, 65536)];
        let compose = [
            Extent {
                inside: 0,
                outside: 1000,
                count: 1,
            },
            Extent {
                inside: 1,
                outside: 100000,
                count: 65536,
            },
        ];
        assert!(extents_allowed(&compose, &ranges, 1000));
        // Root's id is not the caller's to map.
        assert!(!extents_allowed(
            &[Extent {
                inside: 0,
                outside: 0,
                count: 1
            }],
            &ranges,
            1000
        ));
        // Past the end of the subordinate range.
        assert!(!extents_allowed(
            &[Extent {
                inside: 1,
                outside: 100000,
                count: 65537
            }],
            &ranges,
            1000
        ));
        // Another user's range.
        assert!(!extents_allowed(
            &[Extent {
                inside: 0,
                outside: 200000,
                count: 1
            }],
            &ranges,
            1000
        ));
        // Self id alone needs no subordinate entry (single-ID map).
        assert!(extents_allowed(
            &[Extent {
                inside: 0,
                outside: 1000,
                count: 1
            }],
            &[],
            1000
        ));
        // A range spanning the self id into a contiguous subordinate
        // range is covered by the merged union.
        assert!(extents_allowed(
            &[Extent {
                inside: 0,
                outside: 1000,
                count: 11
            }],
            &[(1001, 10)],
            1000
        ));
    }

    #[test]
    fn passwd_lookup() {
        let passwd =
            "root:x:0:0:root:/root:/bin/sh\noxidation:x:1000:1000::/var/home/oxidation:/bin/sh\n";
        assert_eq!(user_name(passwd, 1000).as_deref(), Some("oxidation"));
        assert_eq!(user_name(passwd, 4242), None);
    }
}
