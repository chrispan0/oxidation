//! `lsblk`: block device tree from `/sys/block`, util-linux
//! shaped. Disks, partitions and device-mapper devices (named
//! from `dm/name`, typed `lvm`/`crypt`/`mpath` from the dm
//! UUID prefix) are nested by partition and holder topology,
//! mountpoints come from `/proc/self/mountinfo` matched by
//! major:minor (bind mounts of subdirectories are not listed,
//! matching util-linux), and swap devices are marked `[SWAP]`
//! from `/proc/swaps`. Default columns are util-linux's
//! `NAME MAJ:MIN RM SIZE RO TYPE MOUNTPOINTS`; `-o` selects
//! from that set, `-d` lists whole disks only, `-l` flattens
//! the tree, `-n` drops headings, `-b` prints sizes in bytes,
//! `-p` prints device paths, `-i` draws the tree in ASCII,
//! operands are device paths (`/dev/sda`, as util-linux takes
//! them; a bare name is "not a block device") and
//! `-a` includes empty loop/ram devices (hidden by default,
//! as util-linux hides them).
//!
//! `-f` (filesystem type/UUID/label) is refused by name: it
//! needs a blkid probe of every device, and no reusable probe
//! exists in-tree (the installer's label readers are not a
//! library this crate can take without dragging in PID 1).
//! JSON/pairs/raw output, topology columns and major-number
//! filters are likewise refused by name rather than half-done.
//! A device-mapper device held by several underlying devices
//! is shown under the first holder only.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

const USAGE: &str = "Usage: lsblk [-d] [-l] [-n] [-b] [-p] [-i] [-a] [-o columns] [device...]\n\nList block devices from /sys/block as a tree.\n-d whole disks only, -l flat list, -n no headings, -b sizes\nin bytes, -p device paths, -i ASCII tree, -a include empty\nloop/ram devices, -o comma-separated columns from NAME,\nMAJ:MIN,RM,SIZE,RO,TYPE,MOUNTPOINTS.\n";

const COLUMNS: [&str; 7] = ["NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"];

#[derive(Debug, Clone)]
pub struct Device {
    /// sysfs name, e.g. `sda`, `sda1`, `dm-0`.
    pub name: String,
    /// Name shown to the operator: `dm/name` for device-mapper
    /// devices, otherwise the sysfs name.
    pub display_name: String,
    pub maj_min: String,
    pub removable: bool,
    pub size_bytes: u64,
    pub readonly: bool,
    pub kind: String,
    pub mountpoints: Vec<String>,
    pub parent: Option<usize>,
    pub partition_number: Option<u64>,
}

fn read_trim(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_string())
}

fn read_u64(path: &Path) -> u64 {
    read_trim(path)
        .and_then(|text| text.parse::<u64>().ok())
        .unwrap_or(0)
}

/// util-linux one-letter human size: binary units, one decimal
/// unless the value is whole (`10.9T`, `600M`, `1G`, `45G`,
/// `512B`, `0B`), measured against BITSoc `lsblk` 2026-12-29.
pub fn human_size(bytes: u64) -> String {
    if bytes == 0 {
        return "0B".to_string();
    }
    const UNITS: [&str; 7] = ["B", "K", "M", "G", "T", "P", "E"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes}B");
    }
    let mut rounded = (value * 10.0).round() / 10.0;
    if rounded >= 1024.0 && unit < UNITS.len() - 1 {
        rounded /= 1024.0;
        unit += 1;
    }
    if rounded.fract() == 0.0 {
        format!("{rounded:.0}{}", UNITS[unit])
    } else {
        format!("{rounded:.1}{}", UNITS[unit])
    }
}

/// Natural sort key so `loop2` precedes `loop10`, the order
/// util-linux lists devices in.
fn natural_key(name: &str) -> Vec<(u8, u64, String)> {
    let mut key = Vec::new();
    let mut chars = name.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() {
            let mut number = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() {
                    number.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            key.push((1, number.parse::<u64>().unwrap_or(0), String::new()));
        } else {
            let mut text = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() {
                    break;
                }
                text.push(d);
                chars.next();
            }
            key.push((0, 0, text));
        }
    }
    key
}

fn device_kind(name: &str, sysfs: &Path, is_partition: bool) -> String {
    if is_partition {
        return "part".to_string();
    }
    if let Some(uuid) = read_trim(&sysfs.join("dm/uuid")) {
        if uuid.starts_with("LVM-") {
            return "lvm".to_string();
        }
        if uuid.starts_with("CRYPT-") {
            return "crypt".to_string();
        }
        if uuid.starts_with("MPATH-") {
            return "mpath".to_string();
        }
        return "dm".to_string();
    }
    if let Some(level) = read_trim(&sysfs.join("md/level")) {
        if !level.is_empty() {
            return level;
        }
    }
    if name.starts_with("loop") {
        return "loop".to_string();
    }
    if name.starts_with("sr") {
        return "rom".to_string();
    }
    "disk".to_string()
}

fn load_device(name: &str, sysfs: &Path, parent: Option<usize>, removable: bool) -> Device {
    let partition_number =
        read_trim(&sysfs.join("partition")).and_then(|text| text.parse::<u64>().ok());
    let display_name = read_trim(&sysfs.join("dm/name")).unwrap_or_else(|| name.to_string());
    Device {
        name: name.to_string(),
        display_name,
        maj_min: read_trim(&sysfs.join("dev")).unwrap_or_default(),
        removable,
        // sysfs "size" is always in 512-byte sectors.
        size_bytes: read_u64(&sysfs.join("size")) * 512,
        readonly: read_u64(&sysfs.join("ro")) != 0,
        kind: device_kind(name, sysfs, partition_number.is_some()),
        mountpoints: Vec::new(),
        parent,
        partition_number,
    }
}

/// Mountpoints by major:minor from /proc/self/mountinfo. Only
/// mounts whose root is `/` count: a bind mount of a
/// subdirectory shares the device number but is not where the
/// device is mounted, and util-linux does not list those.
pub fn parse_mountinfo(text: &str) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // id parent maj:min root mountpoint options [optional] - fstype source superopts
        if fields.len() < 6 || fields[3] != "/" {
            continue;
        }
        let mountpoint = unescape_mount(fields[4]);
        let entry = map.entry(fields[2].to_string()).or_default();
        if !entry.contains(&mountpoint) {
            entry.push(mountpoint);
        }
    }
    map
}

/// /proc mount fields escape space, tab, newline and backslash
/// as octal `\040` etc.
fn unescape_mount(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            if let Ok(value) = u8::from_str_radix(&text[i + 1..i + 4], 8) {
                out.push(value);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Swap device names from /proc/swaps (`/dev/zram0` -> `zram0`,
/// `/dev/mapper/fedora-swap` -> the dm display name).
pub fn parse_swaps(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines().skip(1) {
        if let Some(source) = line.split_whitespace().next() {
            if let Some(name) = source.strip_prefix("/dev/") {
                names.push(name.strip_prefix("mapper/").unwrap_or(name).to_string());
            }
        }
    }
    names
}

pub fn load_devices() -> Vec<Device> {
    let mut devices: Vec<Device> = Vec::new();
    let mut top: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/block") {
        for entry in entries.flatten() {
            top.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    top.sort_by_key(|a| natural_key(a));
    for name in &top {
        let sysfs = Path::new("/sys/block").join(name);
        let removable = read_u64(&sysfs.join("removable")) != 0;
        let index = devices.len();
        devices.push(load_device(name, &sysfs, None, removable));
        // Partitions are subdirectories carrying a "partition"
        // file; other subdirectories (queue, holders, slaves,
        // power, ...) are not devices.
        let mut partitions: Vec<String> = Vec::new();
        if let Ok(entries) = fs::read_dir(&sysfs) {
            for entry in entries.flatten() {
                if entry.path().join("partition").exists() {
                    partitions.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        partitions.sort_by_key(|a| natural_key(a));
        for partition in &partitions {
            let path = sysfs.join(partition);
            // Partitions have no removable file of their own;
            // they inherit the disk's, as util-linux shows for
            // removable media.
            devices.push(load_device(partition, &path, Some(index), removable));
        }
    }
    // Holder topology: /sys/block/<dev>/holders/<dm> (and the
    // partition equivalent) nests device-mapper devices under
    // the device they are built on.
    let index_by_name: HashMap<String, usize> = devices
        .iter()
        .enumerate()
        .map(|(index, device)| (device.name.clone(), index))
        .collect();
    let mut parents: Vec<(usize, usize)> = Vec::new();
    for (index, device) in devices.iter().enumerate() {
        let sysfs = if device.partition_number.is_some() {
            match device.parent {
                Some(parent) => Path::new("/sys/block")
                    .join(&devices[parent].name)
                    .join(&device.name),
                None => continue,
            }
        } else {
            Path::new("/sys/block").join(&device.name)
        };
        if let Ok(entries) = fs::read_dir(sysfs.join("holders")) {
            let mut holders: Vec<String> = entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            holders.sort_by_key(|a| natural_key(a));
            for holder in holders {
                if let Some(&held) = index_by_name.get(&holder) {
                    parents.push((held, index));
                }
            }
        }
    }
    for (held, holder) in parents {
        if devices[held].parent.is_none() {
            devices[held].parent = Some(holder);
        }
    }
    // Mountpoints and swap marks.
    let mounts = fs::read_to_string("/proc/self/mountinfo")
        .map(|text| parse_mountinfo(&text))
        .unwrap_or_default();
    let swaps = fs::read_to_string("/proc/swaps")
        .map(|text| parse_swaps(&text))
        .unwrap_or_default();
    for device in &mut devices {
        if let Some(points) = mounts.get(&device.maj_min) {
            device.mountpoints = points.clone();
        }
        if swaps.contains(&device.name) || swaps.contains(&device.display_name) {
            device.mountpoints.push("[SWAP]".to_string());
        }
    }
    devices
}

#[derive(Default)]
pub struct Options {
    disks_only: bool,
    list: bool,
    no_headings: bool,
    bytes: bool,
    paths: bool,
    ascii: bool,
    all: bool,
    columns: Vec<String>,
    operands: Vec<String>,
}

fn cell(device: &Device, column: &str, options: &Options, tree_name: &str) -> String {
    match column {
        "NAME" => tree_name.to_string(),
        // util-linux formats the cell as %3d:%-3d so colons
        // align; the column is then left-aligned like NAME.
        "MAJ:MIN" => match device.maj_min.split_once(':') {
            Some((major, minor)) => format!("{major:>3}:{minor:<3}"),
            None => device.maj_min.clone(),
        },
        "RM" => {
            if device.removable {
                "1".to_string()
            } else {
                "0".to_string()
            }
        }
        "SIZE" => {
            if options.bytes {
                device.size_bytes.to_string()
            } else {
                human_size(device.size_bytes)
            }
        }
        "RO" => {
            if device.readonly {
                "1".to_string()
            } else {
                "0".to_string()
            }
        }
        "TYPE" => device.kind.clone(),
        "MOUNTPOINTS" => device.mountpoints.first().cloned().unwrap_or_default(),
        _ => String::new(),
    }
}

fn display_path(device: &Device) -> String {
    if device.name.starts_with("dm-") {
        format!("/dev/mapper/{}", device.display_name)
    } else {
        format!("/dev/{}", device.name)
    }
}

/// Rows in display order: (device index, tree prefix). Roots
/// are parentless devices; children follow their parent
/// depth-first, partitions by number then holders by name.
fn ordered_rows(devices: &[Device], options: &Options, list_order: bool) -> Vec<(usize, String)> {
    let visible = |device: &Device| {
        options.all
            || device.size_bytes > 0
            || !(device.name.starts_with("loop") || device.name.starts_with("ram"))
    };
    let mut children: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut roots: Vec<usize> = Vec::new();
    for (index, device) in devices.iter().enumerate() {
        match device.parent {
            Some(parent) => children.entry(parent).or_default().push(index),
            None => roots.push(index),
        }
    }
    for list in children.values_mut() {
        list.sort_by(|&a, &b| {
            let (da, db) = (&devices[a], &devices[b]);
            match (da.partition_number, db.partition_number) {
                (Some(x), Some(y)) => x.cmp(&y),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => natural_key(&da.name).cmp(&natural_key(&db.name)),
            }
        });
    }
    // Operands select subtrees by sysfs name, display name or
    // /dev path.
    if !options.operands.is_empty() {
        roots = devices
            .iter()
            .enumerate()
            .filter(|(_, device)| {
                options
                    .operands
                    .iter()
                    .any(|operand| operand_matches(device, operand))
            })
            .map(|(index, _)| index)
            .collect();
    }
    let glyphs = if options.ascii {
        ("|-", "`-", "| ", "  ")
    } else {
        ("├─", "└─", "│ ", "  ")
    };
    let mut rows = Vec::new();
    if list_order && !options.disks_only {
        // Phase one: roots and their partition descendants.
        // Phase two: holder (device-mapper) subtrees, in the
        // order their holders were listed, each once.
        let mut emitted: Vec<usize> = Vec::new();
        for root in &roots {
            walk_partitions(*root, devices, &children, &visible, &mut rows, &mut emitted);
        }
        let phase_one = emitted.clone();
        for index in phase_one {
            if let Some(list) = children.get(&index) {
                for child in list {
                    if devices[*child].partition_number.is_none() && !emitted.contains(child) {
                        walk_list_subtree(
                            *child,
                            devices,
                            &children,
                            &visible,
                            &mut rows,
                            &mut emitted,
                        );
                    }
                }
            }
        }
        return rows;
    }
    for root in roots {
        walk(
            root, "", "", devices, &children, options, &visible, glyphs, &mut rows,
        );
    }
    rows
}

fn walk_partitions(
    index: usize,
    devices: &[Device],
    children: &HashMap<usize, Vec<usize>>,
    visible: &dyn Fn(&Device) -> bool,
    rows: &mut Vec<(usize, String)>,
    emitted: &mut Vec<usize>,
) {
    if !visible(&devices[index]) || emitted.contains(&index) {
        return;
    }
    emitted.push(index);
    rows.push((index, String::new()));
    if let Some(list) = children.get(&index) {
        for child in list {
            if devices[*child].partition_number.is_some() {
                walk_partitions(*child, devices, children, visible, rows, emitted);
            }
        }
    }
}

fn walk_list_subtree(
    index: usize,
    devices: &[Device],
    children: &HashMap<usize, Vec<usize>>,
    visible: &dyn Fn(&Device) -> bool,
    rows: &mut Vec<(usize, String)>,
    emitted: &mut Vec<usize>,
) {
    if !visible(&devices[index]) || emitted.contains(&index) {
        return;
    }
    emitted.push(index);
    rows.push((index, String::new()));
    if let Some(list) = children.get(&index) {
        for child in list {
            walk_list_subtree(*child, devices, children, visible, rows, emitted);
        }
    }
}

/// Depth-first tree walk. `name_prefix` is drawn before this
/// device's name; `continuation` is the prefix its children
/// build on (the branch glyphs of ancestors replaced by
/// bar/blank, two columns per level).
#[allow(clippy::too_many_arguments)]
fn walk(
    index: usize,
    name_prefix: &str,
    continuation: &str,
    devices: &[Device],
    children: &HashMap<usize, Vec<usize>>,
    options: &Options,
    visible: &dyn Fn(&Device) -> bool,
    glyphs: (&str, &str, &str, &str),
    rows: &mut Vec<(usize, String)>,
) {
    if !visible(&devices[index]) {
        return;
    }
    rows.push((index, name_prefix.to_string()));
    if options.disks_only {
        return;
    }
    let Some(list) = children.get(&index) else {
        return;
    };
    let shown: Vec<usize> = list
        .iter()
        .copied()
        .filter(|&child| visible(&devices[child]))
        .collect();
    let (branch, last_branch, bar, blank) = glyphs;
    for (position, child) in shown.iter().enumerate() {
        let last = position + 1 == shown.len();
        let (child_name_prefix, child_continuation) = if options.list {
            (String::new(), String::new())
        } else {
            (
                format!("{continuation}{}", if last { last_branch } else { branch }),
                format!("{continuation}{}", if last { blank } else { bar }),
            )
        };
        walk(
            *child,
            &child_name_prefix,
            &child_continuation,
            devices,
            children,
            options,
            visible,
            glyphs,
            rows,
        );
    }
}

pub fn render(devices: &[Device], options: &Options) -> String {
    let columns: Vec<String> = if options.columns.is_empty() {
        COLUMNS.iter().map(|c| c.to_string()).collect()
    } else {
        options.columns.clone()
    };
    // Without a NAME column there is no tree to draw, and
    // util-linux falls back to insertion (list) order.
    let list_order = options.list || !columns.iter().any(|c| c == "NAME");
    let rows = ordered_rows(devices, options, list_order);
    let mut table: Vec<Vec<String>> = Vec::new();
    if !options.no_headings {
        table.push(columns.clone());
    }
    let mountpoint_column = columns.iter().position(|c| c == "MOUNTPOINTS");
    for (index, prefix) in &rows {
        let device = &devices[*index];
        let name = if options.paths {
            display_path(device)
        } else {
            device.display_name.clone()
        };
        let tree_name = format!("{prefix}{name}");
        table.push(
            columns
                .iter()
                .map(|column| cell(device, column, options, &tree_name))
                .collect(),
        );
        // Extra mountpoints get their own line, other columns
        // blank, as util-linux stacks them.
        if let Some(mountpoint_column) = mountpoint_column {
            for extra in device.mountpoints.iter().skip(1) {
                let mut row = vec![String::new(); columns.len()];
                row[mountpoint_column] = extra.clone();
                table.push(row);
            }
        }
    }
    // Column widths from the widest cell (headings included
    // unless -n); NAME/TYPE/MOUNTPOINTS left, the rest right.
    let mut widths = vec![0usize; columns.len()];
    for row in &table {
        for (i, value) in row.iter().enumerate() {
            widths[i] = widths[i].max(value.chars().count());
        }
    }
    let mut out = String::new();
    for row in &table {
        for (i, value) in row.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            let pad = widths[i].saturating_sub(value.chars().count());
            if matches!(
                columns[i].as_str(),
                "NAME" | "MAJ:MIN" | "TYPE" | "MOUNTPOINTS"
            ) {
                out.push_str(value);
                // The last column is not padded to width (but
                // its separator stays, so an empty MOUNTPOINTS
                // leaves a trailing space, as util-linux does);
                // padding inside a cell, like MAJ:MIN's, is
                // kept. Right-aligned columns keep their
                // leading pad even in last place.
                if i + 1 != row.len() {
                    out.push_str(&" ".repeat(pad));
                }
            } else {
                out.push_str(&" ".repeat(pad));
                out.push_str(value);
            }
        }
        out.push('\n');
    }
    out
}

fn refuse(message: &str) -> i32 {
    eprintln!("{message}");
    2
}

fn parse_args(args: &[String]) -> Result<Options, i32> {
    let mut options = Options::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let (name, attached): (&str, Option<String>) = if let Some((n, v)) = arg.split_once('=') {
            (n, Some(v.to_string()))
        } else if arg.len() > 2 && arg.starts_with("-o") && !arg.starts_with("--") {
            ("-o", Some(arg[2..].to_string()))
        } else {
            (arg.as_str(), None)
        };
        match name {
            "-d" | "--nodeps" => options.disks_only = true,
            "-l" | "--list" => options.list = true,
            "-n" | "--noheadings" => options.no_headings = true,
            "-b" | "--bytes" => options.bytes = true,
            "-p" | "--paths" => options.paths = true,
            "-i" | "--ascii" => options.ascii = true,
            "-a" | "--all" => options.all = true,
            "-o" | "--output" => {
                let value = match attached {
                    Some(value) => value,
                    None => {
                        i += 1;
                        match args.get(i) {
                            Some(value) => value.clone(),
                            None => {
                                eprintln!("lsblk: -o needs a column list");
                                return Err(2);
                            }
                        }
                    }
                };
                for column in value.split(',') {
                    let column = column.trim().to_uppercase();
                    let column = if column == "MOUNTPOINT" {
                        "MOUNTPOINTS".to_string()
                    } else {
                        column
                    };
                    if !COLUMNS.contains(&column.as_str()) {
                        return Err(refuse(&format!(
                            "lsblk: column '{column}' is not supported; supported \
                             columns are {}",
                            COLUMNS.join(",")
                        )));
                    }
                    options.columns.push(column);
                }
            }
            "--help" => {
                print!("{USAGE}");
                return Err(0);
            }
            "-f" | "--fs" => {
                return Err(refuse(
                    "lsblk: -f (filesystem type, UUID and label) is not \
                     supported: it needs a blkid probe of every device, \
                     which this tool does not do. Plain lsblk shows \
                     MOUNTPOINTS; the installer reads labels where it \
                     needs them.",
                ));
            }
            "-J" | "--json" | "-P" | "--pairs" | "-r" | "--raw" | "-S" | "--scsi" => {
                return Err(refuse(&format!(
                    "lsblk: {name} output is not supported; use -l -n -o \
                     NAME,SIZE,TYPE,MOUNTPOINTS for scriptable output"
                )));
            }
            "-t" | "--topology" | "-m" | "--perms" | "-z" | "--zoned" | "-s" | "--inverse"
            | "--output-all" => {
                return Err(refuse(&format!(
                    "lsblk: {name} is not supported; supported columns are {}",
                    COLUMNS.join(",")
                )));
            }
            "-e" | "--exclude" | "-I" | "--include" | "-x" | "--sort" => {
                return Err(refuse(&format!(
                    "lsblk: {name} (device filtering/sorting) is not supported; \
                     name the devices you want as operands instead"
                )));
            }
            other if other.starts_with('-') && other.len() > 2 && !other.starts_with("--") => {
                for flag in other[1..].chars() {
                    match flag {
                        'd' => options.disks_only = true,
                        'l' => options.list = true,
                        'n' => options.no_headings = true,
                        'b' => options.bytes = true,
                        'p' => options.paths = true,
                        'i' => options.ascii = true,
                        'a' => options.all = true,
                        'f' => {
                            return Err(refuse(
                                "lsblk: -f (filesystem type, UUID and label) is not \
                                 supported: it needs a blkid probe of every device, \
                                 which this tool does not do. Plain lsblk shows \
                                 MOUNTPOINTS.",
                            ));
                        }
                        _ => {
                            eprintln!("lsblk: unsupported option '-{flag}'");
                            eprint!("{USAGE}");
                            return Err(2);
                        }
                    }
                }
            }
            other if other.starts_with('-') && other != "-" => {
                eprintln!("lsblk: unsupported option '{other}'");
                eprint!("{USAGE}");
                return Err(2);
            }
            operand => options.operands.push(operand.to_string()),
        }
        i += 1;
    }
    Ok(options)
}

/// Operands are device paths, as util-linux takes them: it
/// stats the operand, so a bare name like `sda` is "not a
/// block device" and only `/dev/sda` (or
/// `/dev/mapper/<dm-name>`) selects a subtree.
fn operand_matches(device: &Device, operand: &str) -> bool {
    operand == display_path(device) || operand == format!("/dev/{}", device.name)
}

pub fn run(args: &[String]) -> i32 {
    let options = match parse_args(args) {
        Ok(options) => options,
        Err(code) => return code,
    };
    let devices = load_devices();
    let mut missing = 0usize;
    for operand in &options.operands {
        if !devices
            .iter()
            .any(|device| operand_matches(device, operand))
        {
            eprintln!("lsblk: {operand}: not a block device");
            missing += 1;
        }
    }
    if missing > 0 && missing == options.operands.len() {
        return 32;
    }
    print!("{}", render(&devices, &options));
    if missing > 0 {
        64
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(name: &str, kind: &str, parent: Option<usize>) -> Device {
        Device {
            name: name.to_string(),
            display_name: name.to_string(),
            maj_min: "8:0".to_string(),
            removable: false,
            size_bytes: 0,
            readonly: false,
            kind: kind.to_string(),
            mountpoints: Vec::new(),
            parent,
            partition_number: None,
        }
    }

    #[test]
    fn human_sizes_match_util_linux() {
        // Measured on BITSoc 2026-12-29: sda 23438819328
        // sectors -> 10.9T, sda1 1228800 -> 600M, sda2
        // 2097152 -> 1G, dm-0 94371840 -> 45G, zram0
        // 16777216 -> 8G.
        assert_eq!(human_size(23_438_819_328 * 512), "10.9T");
        assert_eq!(human_size(1_228_800 * 512), "600M");
        assert_eq!(human_size(2_097_152 * 512), "1G");
        assert_eq!(human_size(94_371_840 * 512), "45G");
        assert_eq!(human_size(16_777_216 * 512), "8G");
        assert_eq!(human_size(0), "0B");
        assert_eq!(human_size(512), "512B");
        assert_eq!(human_size(1536), "1.5K");
        assert_eq!(human_size(1024), "1K");
    }

    #[test]
    fn mountinfo_keeps_root_mounts_only() {
        let text = "\
36 25 252:0 / / rw,relatime shared:1 - xfs /dev/mapper/fedora-root rw
37 36 252:0 /etc/resolv.conf /etc/resolv.conf rw - xfs /dev/mapper/fedora-root rw
38 36 8:2 / /boot rw - xfs /dev/sda2 rw
39 36 8:1 / /boot/efi rw - vfat /dev/sda1 rw
40 36 0:32 / /run/user/1000 rw - tmpfs tmpfs rw
";
        let map = parse_mountinfo(text);
        assert_eq!(map["252:0"], vec!["/".to_string()]);
        assert_eq!(map["8:2"], vec!["/boot".to_string()]);
        assert_eq!(map["8:1"], vec!["/boot/efi".to_string()]);
    }

    #[test]
    fn swaps_names() {
        let text = "Filename\t\t\tType\tSize\tUsed\tPriority\n\
                    /dev/zram0\t\t\tpartition\t8388604\t6523232\t100\n\
                    /dev/mapper/fedora-swap\tpartition\t4194300\t0\t-2\n";
        assert_eq!(parse_swaps(text), vec!["zram0", "fedora-swap"]);
    }

    #[test]
    fn tree_rendering_matches_reference_shape() {
        // The BITSoc topology, with the measured sizes.
        let mut sda = device("sda", "disk", None);
        sda.size_bytes = 23_438_819_328 * 512;
        let mut sda1 = device("sda1", "part", Some(0));
        sda1.maj_min = "8:1".to_string();
        sda1.size_bytes = 1_228_800 * 512;
        sda1.partition_number = Some(1);
        sda1.mountpoints = vec!["/boot/efi".to_string()];
        let mut sda2 = device("sda2", "part", Some(0));
        sda2.maj_min = "8:2".to_string();
        sda2.size_bytes = 2_097_152 * 512;
        sda2.partition_number = Some(2);
        sda2.mountpoints = vec!["/boot".to_string()];
        let mut sda3 = device("sda3", "part", Some(0));
        sda3.maj_min = "8:3".to_string();
        sda3.size_bytes = 23_435_489_280 * 512;
        sda3.partition_number = Some(3);
        let mut root = device("dm-0", "lvm", Some(3));
        root.display_name = "fedora-root".to_string();
        root.maj_min = "252:0".to_string();
        root.size_bytes = 94_371_840 * 512;
        root.mountpoints = vec!["/".to_string()];
        let mut data = device("dm-1", "lvm", Some(3));
        data.display_name = "fedora-data".to_string();
        data.maj_min = "252:1".to_string();
        data.size_bytes = 23_321_673_728 * 512;
        data.mountpoints = vec!["/data".to_string()];
        let mut zram = device("zram0", "disk", None);
        zram.maj_min = "251:0".to_string();
        zram.size_bytes = 16_777_216 * 512;
        zram.mountpoints = vec!["[SWAP]".to_string()];
        let devices = vec![sda, sda1, sda2, sda3, root, data, zram];
        let out = render(&devices, &Options::default());
        let expected = "\
NAME            MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS
sda               8:0    0 10.9T  0 disk 
├─sda1            8:1    0  600M  0 part /boot/efi
├─sda2            8:2    0    1G  0 part /boot
└─sda3            8:3    0 10.9T  0 part 
  ├─fedora-root 252:0    0   45G  0 lvm  /
  └─fedora-data 252:1    0 10.9T  0 lvm  /data
zram0           251:0    0    8G  0 disk [SWAP]
";
        assert_eq!(out, expected);
    }

    #[test]
    fn disks_only_and_column_selection() {
        let mut sda = device("sda", "disk", None);
        sda.size_bytes = 23_438_819_328 * 512;
        let mut zram = device("zram0", "disk", None);
        zram.maj_min = "251:0".to_string();
        zram.size_bytes = 16_777_216 * 512;
        let devices = vec![sda, zram];
        let options = Options {
            disks_only: true,
            no_headings: true,
            columns: vec!["NAME".to_string(), "SIZE".to_string(), "TYPE".to_string()],
            ..Options::default()
        };
        assert_eq!(
            render(&devices, &options),
            "sda   10.9T disk\nzram0    8G disk\n"
        );
    }
}
