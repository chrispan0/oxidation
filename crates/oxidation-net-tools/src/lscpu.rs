//! `lscpu`: CPU summary from `/proc/cpuinfo` and sysfs,
//! util-linux shaped. Architecture, op-modes, address sizes,
//! byte order, CPU counts and on-line list, vendor/model/
//! family/stepping, thread/core/socket topology from
//! `/sys/devices/system/cpu/cpu*/topology`, cpufreq scaling
//! and min/max MHz, BogoMIPS, flags, virtualization (VT-x /
//! AMD-V from flags; a hypervisor flag adds "Virtualization
//! type: full"), cache totals with instance counts from
//! sysfs cache topology, NUMA nodes and the vulnerability
//! list from `/sys/devices/system/cpu/vulnerabilities`.
//! `-J` prints the same fields as util-linux-shaped JSON,
//! hand-rolled (no new dependency).
//!
//! Named gaps: DMI/BIOS fields are not read (they need root
//! on most systems and util-linux omits them unprivileged
//! too), the hypervisor vendor is not named (it needs a
//! CPUID leaf, which has no safe wrapper here), and the
//! per-CPU extended table (`-e`/`-p`) is refused by name.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

const USAGE: &str = "Usage: lscpu [-J]\n\nShow CPU architecture and topology from /proc/cpuinfo and\nsysfs. -J prints the same fields as JSON.\n";

fn read_trim(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_string())
}

/// First processor block of /proc/cpuinfo as key/value pairs,
/// plus the processor count.
pub fn parse_cpuinfo(text: &str) -> (Vec<(String, String)>, usize) {
    let mut first: Vec<(String, String)> = Vec::new();
    let mut count = 0usize;
    let mut in_first = true;
    for line in text.lines() {
        if line.trim().is_empty() {
            if count > 0 {
                in_first = false;
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim().to_string();
            let value = value.trim().to_string();
            if key == "processor" {
                count += 1;
                if count > 1 {
                    in_first = false;
                }
            }
            if in_first {
                first.push((key, value));
            }
        }
    }
    (first, count)
}

fn get<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// Parse a sysfs CPU list (`0-23`, `0,12`, `0-3,8`) into ids.
pub fn parse_cpu_list(text: &str) -> Vec<u32> {
    let mut cpus = Vec::new();
    for part in text.trim().split(',') {
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (start.parse::<u32>(), end.parse::<u32>()) {
                cpus.extend(start..=end);
            }
        } else if let Ok(cpu) = part.parse::<u32>() {
            cpus.push(cpu);
        }
    }
    cpus
}

/// Cache size as util-linux prints it: `384 KiB`, `3 MiB`,
/// `30 MiB` — binary units with a space, whole values only
/// where the size divides exactly.
pub fn human_cache(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value.fract() == 0.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// sysfs cache `size` is like `32K` or `30720K` (KiB).
fn parse_cache_size(text: &str) -> u64 {
    let text = text.trim();
    if let Some(kib) = text.strip_suffix('K') {
        kib.parse::<u64>().unwrap_or(0) * 1024
    } else if let Some(mib) = text.strip_suffix('M') {
        mib.parse::<u64>().unwrap_or(0) * 1024 * 1024
    } else {
        text.parse::<u64>().unwrap_or(0)
    }
}

fn topology(online: &[u32]) -> Option<(usize, usize, usize)> {
    // (threads per core, cores per socket, sockets)
    let mut packages: HashSet<String> = HashSet::new();
    let mut cores: HashSet<(String, String)> = HashSet::new();
    for cpu in online {
        let base = Path::new("/sys/devices/system/cpu")
            .join(format!("cpu{cpu}"))
            .join("topology");
        let package = read_trim(&base.join("physical_package_id"))?;
        let core = read_trim(&base.join("core_id"))?;
        packages.insert(package.clone());
        cores.insert((package, core));
    }
    if packages.is_empty() || cores.is_empty() {
        return None;
    }
    let sockets = packages.len();
    let cores_per_socket = cores.len() / sockets;
    let threads_per_core = online.len() / cores.len();
    if cores_per_socket == 0 || threads_per_core == 0 {
        return None;
    }
    Some((threads_per_core, cores_per_socket, sockets))
}

fn caches(online: &[u32]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let first = match online.first() {
        Some(cpu) => *cpu,
        None => return out,
    };
    let cache_dir = Path::new("/sys/devices/system/cpu")
        .join(format!("cpu{first}"))
        .join("cache");
    let mut indexes: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(&cache_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("index") {
                indexes.push(name);
            }
        }
    }
    indexes.sort();
    for index in indexes {
        let dir = cache_dir.join(&index);
        let (Some(level), Some(kind), Some(size)) = (
            read_trim(&dir.join("level")),
            read_trim(&dir.join("type")),
            read_trim(&dir.join("size")),
        ) else {
            continue;
        };
        // Instances = distinct shared_cpu_list values for this
        // cache index across on-line CPUs (12 cores share the
        // L3 on BITSoc once; each core has its own L1/L2).
        let mut shared_sets: HashSet<String> = HashSet::new();
        for cpu in online {
            let path = Path::new("/sys/devices/system/cpu")
                .join(format!("cpu{cpu}"))
                .join("cache")
                .join(&index)
                .join("shared_cpu_list");
            if let Some(shared) = read_trim(&path) {
                shared_sets.insert(shared);
            }
        }
        let instances = shared_sets.len().max(1);
        let total = parse_cache_size(&size) * instances as u64;
        let suffix = match kind.as_str() {
            "Data" => "d",
            "Instruction" => "i",
            _ => "",
        };
        out.push((
            format!("L{level}{suffix} cache"),
            format!(
                "{} ({} instance{})",
                human_cache(total),
                instances,
                if instances == 1 { "" } else { "s" }
            ),
        ));
    }
    out
}

fn vulnerabilities() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let dir = Path::new("/sys/devices/system/cpu/vulnerabilities");
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    for name in names {
        if let Some(value) = read_trim(&dir.join(&name)) {
            let value = if let Some(rest) = value.strip_prefix("Mitigation:") {
                format!("Mitigation;{}", rest.replace(": ", " "))
            } else {
                value
            };
            // gather_data_sampling -> "Gather data sampling",
            // matching util-linux's capitalisation.
            let mut label = name.replace('_', " ");
            if let Some(first) = label.get_mut(0..1) {
                first.make_ascii_uppercase();
            }
            out.push((format!("Vulnerability {label}"), value));
        }
    }
    out
}

pub fn collect() -> Vec<(String, String)> {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let (fields, processor_count) = parse_cpuinfo(&cpuinfo);
    let flags = get(&fields, "flags")
        .or_else(|| get(&fields, "Features"))
        .unwrap_or("");
    let has_flag = |flag: &str| flags.split_whitespace().any(|f| f == flag);
    let online_text =
        read_trim(Path::new("/sys/devices/system/cpu/online")).unwrap_or_else(|| "0".to_string());
    let online = parse_cpu_list(&online_text);
    let cpu_count = if processor_count > 0 {
        processor_count
    } else {
        online.len()
    };

    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |label: &str, value: String| out.push((label.to_string(), value));

    push("Architecture", std::env::consts::ARCH.to_string());
    match std::env::consts::ARCH {
        "x86_64" => push(
            "CPU op-mode(s)",
            if has_flag("lm") {
                "32-bit, 64-bit".to_string()
            } else {
                "64-bit".to_string()
            },
        ),
        "aarch64" => push("CPU op-mode(s)", "32-bit, 64-bit".to_string()),
        _ => {}
    }
    if let Some(value) = get(&fields, "address sizes") {
        push("Address sizes", value.to_string());
    }
    push(
        "Byte Order",
        if cfg!(target_endian = "little") {
            "Little Endian".to_string()
        } else {
            "Big Endian".to_string()
        },
    );
    push("CPU(s)", cpu_count.to_string());
    push("On-line CPU(s) list", online_text.clone());
    if let Some(offline) = read_trim(Path::new("/sys/devices/system/cpu/offline")) {
        if !offline.is_empty() {
            push("Off-line CPU(s) list", offline);
        }
    }
    if let Some(vendor) = get(&fields, "vendor_id") {
        push("Vendor ID", vendor.to_string());
    } else if get(&fields, "CPU implementer") == Some("0x41") {
        push("Vendor ID", "ARM".to_string());
    }
    if let Some(model) = get(&fields, "model name") {
        push("Model name", model.to_string());
    }
    if let Some(family) = get(&fields, "cpu family") {
        push("CPU family", family.to_string());
    }
    if let Some(model) = get(&fields, "model") {
        push("Model", model.to_string());
    }
    if let Some((threads, cores, sockets)) = topology(&online) {
        push("Thread(s) per core", threads.to_string());
        push("Core(s) per socket", cores.to_string());
        push("Socket(s)", sockets.to_string());
    }
    if let Some(stepping) = get(&fields, "stepping") {
        push("Stepping", stepping.to_string());
    }
    // cpufreq limits from the first on-line CPU; the scaling
    // percentage is the average current frequency across
    // on-line CPUs over the maximum, as util-linux computes
    // it (measured against BITSoc lscpu 2026-12-29: the
    // reference tracks the average, not cpu0).
    let cpufreq = online.first().map(|cpu| {
        Path::new("/sys/devices/system/cpu")
            .join(format!("cpu{cpu}"))
            .join("cpufreq")
    });
    let mut have_cpufreq = false;
    if let Some(dir) = &cpufreq {
        let max_khz =
            read_trim(&dir.join("cpuinfo_max_freq")).and_then(|text| text.parse::<f64>().ok());
        let min_khz =
            read_trim(&dir.join("cpuinfo_min_freq")).and_then(|text| text.parse::<f64>().ok());
        let mut cur_total = 0.0f64;
        let mut cur_count = 0usize;
        for cpu in &online {
            let path = Path::new("/sys/devices/system/cpu")
                .join(format!("cpu{cpu}"))
                .join("cpufreq/scaling_cur_freq");
            if let Some(cur) = read_trim(&path).and_then(|text| text.parse::<f64>().ok()) {
                cur_total += cur;
                cur_count += 1;
            }
        }
        if let Some(max) = max_khz {
            if max > 0.0 && cur_count > 0 {
                let average = cur_total / cur_count as f64;
                push(
                    "CPU(s) scaling MHz",
                    format!("{:.0}%", (average * 100.0 / max).round()),
                );
            }
        }
        if let Some(max) = max_khz {
            have_cpufreq = true;
            push("CPU max MHz", format!("{:.4}", max / 1000.0));
        }
        if let Some(min) = min_khz {
            push("CPU min MHz", format!("{:.4}", min / 1000.0));
        }
    }
    if !have_cpufreq {
        if let Some(mhz) = get(&fields, "cpu MHz") {
            push("CPU MHz", mhz.to_string());
        }
    }
    if let Some(bogomips) = get(&fields, "bogomips") {
        push("BogoMIPS", bogomips.to_string());
    }
    if !flags.is_empty() {
        push("Flags", flags.to_string());
    }
    if has_flag("vmx") {
        push("Virtualization", "VT-x".to_string());
    } else if has_flag("svm") {
        push("Virtualization", "AMD-V".to_string());
    }
    if has_flag("hypervisor") {
        // The vendor name needs a CPUID leaf; naming it is a
        // named gap, the type is not.
        push("Virtualization type", "full".to_string());
    }
    for (label, value) in caches(&online) {
        push(&label, value);
    }
    // NUMA nodes with CPUs.
    let node_dir = Path::new("/sys/devices/system/node");
    let mut nodes: Vec<(u32, String)> = Vec::new();
    if let Ok(entries) = fs::read_dir(node_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(number) = name
                .strip_prefix("node")
                .and_then(|rest| rest.parse::<u32>().ok())
            {
                if let Some(cpulist) = read_trim(&entry.path().join("cpulist")) {
                    if !cpulist.is_empty() {
                        nodes.push((number, cpulist));
                    }
                }
            }
        }
    }
    nodes.sort();
    if !nodes.is_empty() {
        push("NUMA node(s)", nodes.len().to_string());
        for (number, cpulist) in nodes {
            push(&format!("NUMA node{number} CPU(s)"), cpulist);
        }
    }
    for (label, value) in vulnerabilities() {
        push(&label, value);
    }
    out
}

pub fn render_text(fields: &[(String, String)]) -> String {
    // util-linux aligns values one space past the longest
    // "Label:" (measured on BITSoc: longest label 40 chars,
    // values at column 41).
    let width = fields
        .iter()
        .map(|(label, _)| label.len() + 1)
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (label, value) in fields {
        out.push_str(&format!(
            "{label}:{:pad$} {value}\n",
            "",
            pad = width - label.len() - 1
        ));
    }
    out
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn render_json(fields: &[(String, String)]) -> String {
    let mut out = String::from("{\n   \"lscpu\": [\n");
    for (index, (label, value)) in fields.iter().enumerate() {
        if index == 0 {
            out.push_str("      {\n");
        }
        out.push_str(&format!(
            "         \"field\": \"{}:\",\n",
            json_escape(label)
        ));
        out.push_str(&format!("         \"data\": \"{}\"\n", json_escape(value)));
        if index + 1 == fields.len() {
            out.push_str("      }\n");
        } else {
            out.push_str("      },{\n");
        }
    }
    out.push_str("   ]\n}\n");
    out
}

pub fn run(args: &[String]) -> i32 {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "-J" | "--json" => json = true,
            "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "-e" | "--extended" | "-p" | "--parse" | "-a" | "--all" | "-b" | "--online" | "-c"
            | "--offline" | "-x" | "--hex" | "-y" | "--physical" | "-s" | "--sysroot" => {
                eprintln!(
                    "lscpu: {arg} (per-CPU table / sysroot) is not supported; \
                     plain lscpu and lscpu -J show the summary"
                );
                return 2;
            }
            other => {
                eprintln!("lscpu: unsupported option '{other}'");
                eprint!("{USAGE}");
                return 2;
            }
        }
    }
    let fields = collect();
    if json {
        print!("{}", render_json(&fields));
    } else {
        print!("{}", render_text(&fields));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const CPUINFO: &str = "\
processor\t: 0
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 63
model name\t: Intel(R) Xeon(R) CPU E5-2690 v3 @ 2.60GHz
stepping\t: 2
cpu MHz\t\t: 2298.844
flags\t\t: fpu vme lm vmx hypervisor
bogomips\t: 5197.39
address sizes\t: 46 bits physical, 48 bits virtual

processor\t: 1
vendor_id\t: GenuineIntel
model name\t: Intel(R) Xeon(R) CPU E5-2690 v3 @ 2.60GHz
";

    #[test]
    fn parses_first_block_and_count() {
        let (fields, count) = parse_cpuinfo(CPUINFO);
        assert_eq!(count, 2);
        assert_eq!(get(&fields, "vendor_id"), Some("GenuineIntel"));
        assert_eq!(get(&fields, "model"), Some("63"));
        assert_eq!(
            get(&fields, "address sizes"),
            Some("46 bits physical, 48 bits virtual")
        );
    }

    #[test]
    fn cpu_lists_and_cache_sizes() {
        assert_eq!(parse_cpu_list("0-3,8,10-11"), vec![0, 1, 2, 3, 8, 10, 11]);
        assert_eq!(parse_cpu_list("0,12"), vec![0, 12]);
        assert_eq!(human_cache(384 * 1024), "384 KiB");
        assert_eq!(human_cache(3 * 1024 * 1024), "3 MiB");
        assert_eq!(human_cache(30 * 1024 * 1024), "30 MiB");
        assert_eq!(parse_cache_size("30720K"), 30720 * 1024);
    }

    #[test]
    fn text_alignment_matches_util_linux() {
        let fields = vec![
            ("Architecture".to_string(), "x86_64".to_string()),
            (
                "Vulnerability Indirect target selection".to_string(),
                "Not affected".to_string(),
            ),
        ];
        let out = render_text(&fields);
        // Longest "Label:" is 40 chars; values start column 41.
        assert!(out.starts_with("Architecture:                            x86_64\n"));
        assert!(out.contains("Vulnerability Indirect target selection: Not affected\n"));
    }

    #[test]
    fn json_shape_matches_util_linux() {
        let fields = vec![
            ("Architecture".to_string(), "x86_64".to_string()),
            (
                "Model name".to_string(),
                "CPU \"quoted\" \\ test".to_string(),
            ),
        ];
        let out = render_json(&fields);
        assert_eq!(
            out,
            "{\n   \"lscpu\": [\n      {\n         \"field\": \"Architecture:\",\n         \"data\": \"x86_64\"\n      },{\n         \"field\": \"Model name:\",\n         \"data\": \"CPU \\\"quoted\\\" \\\\ test\"\n      }\n   ]\n}\n"
        );
    }
}
