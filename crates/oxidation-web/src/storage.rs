use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq)]
pub struct Mount {
    pub source: String,
    pub mountpoint: String,
    pub filesystem: String,
    pub usage: Option<MountUsage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountUsage {
    pub size: String,
    pub used: String,
    pub avail: String,
    pub use_percent: String,
}

fn unescape_mount_field(field: &str) -> String {
    let mut parts = field.split('\\');
    let mut decoded = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let escaped = match part.get(..3) {
            Some("040") => ' ',
            Some("011") => '\t',
            Some("012") => '\n',
            Some("134") => '\\',
            _ => {
                decoded.push('\\');
                decoded.push_str(part);
                continue;
            }
        };
        decoded.push(escaped);
        decoded.push_str(&part[3..]);
    }
    decoded
}

pub(crate) fn parse_mounts(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let source = fields.next()?;
            let mountpoint = fields.next()?;
            let filesystem = fields.next()?;
            if !mountpoint.starts_with('/')
                || matches!(
                    filesystem,
                    "proc"
                        | "sysfs"
                        | "cgroup"
                        | "cgroup2"
                        | "tmpfs"
                        | "devtmpfs"
                        | "devpts"
                        | "mqueue"
                        | "hugetlbfs"
                        | "debugfs"
                        | "tracefs"
                        | "configfs"
                        | "fusectl"
                        | "securityfs"
                        | "pstore"
                        | "bpf"
                        | "autofs"
                        | "ramfs"
                )
            {
                return None;
            }
            Some(Mount {
                source: unescape_mount_field(source),
                mountpoint: unescape_mount_field(mountpoint),
                filesystem: filesystem.into(),
                usage: None,
            })
        })
        .collect()
}

pub(crate) fn parse_df(text: &str) -> BTreeMap<String, MountUsage> {
    text.lines()
        .filter_map(|line| {
            // In POSIX format the four usage columns are between a source
            // and an absolute mountpoint, both of which may contain spaces.
            line.match_indices('%').find_map(|(index, _)| {
                let (fields, mountpoint) = line.split_at(index + 1);
                let mountpoint = mountpoint.strip_prefix([' ', '\t'])?.trim_start();
                if !mountpoint.starts_with('/') {
                    return None;
                }
                let mut fields = fields.split_ascii_whitespace().rev();
                let use_percent = fields.next()?;
                use_percent.strip_suffix('%')?.parse::<u64>().ok()?;
                let avail = fields.next()?;
                let used = fields.next()?;
                let size = fields.next()?;
                fields.next()?;
                Some((
                    mountpoint.into(),
                    MountUsage {
                        size: size.into(),
                        used: used.into(),
                        avail: avail.into(),
                        use_percent: use_percent.into(),
                    },
                ))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_table_keeps_real_filesystems_and_decodes_fields() {
        let mounts = parse_mounts(
            r#"/dev/vda1 / ext4 rw 0 0
/dev/with\040space /mnt/with\040space btrfs rw 0 0
/dev/sdb1 /mnt/tab\011newline\012slash\134040 xfs ro 0 0
overlay /overlay overlay rw 0 0
proc /proc proc rw 0 0
sysfs /sys sysfs rw 0 0
cgroup /sys/fs/cgroup/legacy cgroup rw 0 0
cgroup2 /sys/fs/cgroup cgroup2 rw 0 0
tmpfs /run tmpfs rw 0 0
devtmpfs /dev devtmpfs rw 0 0
devpts /dev/pts devpts rw 0 0
mqueue /dev/mqueue mqueue rw 0 0
hugetlbfs /dev/hugepages hugetlbfs rw 0 0
debugfs /sys/kernel/debug debugfs rw 0 0
tracefs /sys/kernel/tracing tracefs rw 0 0
configfs /sys/kernel/config configfs rw 0 0
fusectl /sys/fs/fuse/connections fusectl rw 0 0
securityfs /sys/kernel/security securityfs rw 0 0
pstore /sys/fs/pstore pstore rw 0 0
bpf /sys/fs/bpf bpf rw 0 0
autofs /mnt/auto autofs rw 0 0
ramfs /mnt/ram ramfs rw 0 0
malformed /missing-type
"#,
        );
        assert_eq!(mounts.len(), 4);
        assert_eq!(mounts[0].mountpoint, "/");
        assert_eq!(mounts[1].source, "/dev/with space");
        assert_eq!(mounts[1].mountpoint, "/mnt/with space");
        assert_eq!(mounts[1].filesystem, "btrfs");
        assert_eq!(mounts[2].mountpoint, "/mnt/tab\tnewline\nslash\\040");
        assert_eq!(mounts[3].filesystem, "overlay");
        assert!(mounts.iter().all(|mount| mount.usage.is_none()));
    }

    #[test]
    fn df_rows_match_decoded_mountpoints_and_preserve_usage() {
        let mounts = parse_mounts(r#"/dev/vdb1 /mnt/with\040space\040% rwfs rw 0 0"#);
        let usage = parse_df(concat!(
            "Filesystem Size Used Avail Use% Mounted on\n",
            "/dev/vda1  20G  4G  16G  20% /\n",
            "/dev/with space  1.1T  50G  1.0T  5%  /mnt/with space %\n",
            "/dev/other 1G 1G 0 103% /mnt/trailing \n",
            "/dev/missing 1G 0 1G 0% \n",
            "garbled 5% /bad\n",
        ));
        assert_eq!(usage.len(), 3);
        assert_eq!(usage["/"].use_percent, "20%");
        assert_eq!(
            usage[&mounts[0].mountpoint],
            MountUsage {
                size: "1.1T".into(),
                used: "50G".into(),
                avail: "1.0T".into(),
                use_percent: "5%".into(),
            }
        );
        assert_eq!(usage["/mnt/trailing "].use_percent, "103%");
    }
}
