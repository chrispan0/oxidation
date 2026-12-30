//! `free`: memory summary from `/proc/meminfo`, procps-shaped.
//! The arithmetic is current procps's, measured against the
//! BITSoc host `free` 2026-12-29: used = total - available
//! (falling back to total - free - buff/cache when the kernel
//! reports no MemAvailable), buff/cache = buffers + cached +
//! SReclaimable, shared = Shmem. Default unit is KiB like
//! procps; `-h` human, `-b/-k/-m/-g` bytes/KiB/MiB/GiB,
//! `-t` adds a Total line. `-w` (wide) and `-s/-c` (repeat) are
//! refused by name rather than half-done.

use std::collections::HashMap;
use std::fs;

const USAGE: &str = "Usage: free [-h] [-b|-k|-m|-g] [-t]\n\nShow memory usage from /proc/meminfo. Default unit KiB;\n-h human-readable, -b bytes, -k KiB, -m MiB, -g GiB,\n-t add a Total (memory + swap) line.\n";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct MemInfo {
    pub total_kib: u64,
    pub free_kib: u64,
    pub available_kib: u64,
    pub buffers_kib: u64,
    pub cached_kib: u64,
    pub sreclaimable_kib: u64,
    pub shmem_kib: u64,
    pub swap_total_kib: u64,
    pub swap_free_kib: u64,
}

pub fn parse_meminfo(text: &str) -> MemInfo {
    let mut fields: HashMap<&str, u64> = HashMap::new();
    for line in text.lines() {
        if let Some((key, rest)) = line.split_once(':') {
            if let Some(value) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
            {
                fields.insert(key.trim(), value);
            }
        }
    }
    let get = |key: &str| fields.get(key).copied().unwrap_or(0);
    MemInfo {
        total_kib: get("MemTotal"),
        free_kib: get("MemFree"),
        available_kib: get("MemAvailable"),
        buffers_kib: get("Buffers"),
        cached_kib: get("Cached"),
        sreclaimable_kib: get("SReclaimable"),
        shmem_kib: get("Shmem"),
        swap_total_kib: get("SwapTotal"),
        swap_free_kib: get("SwapFree"),
    }
}

impl MemInfo {
    pub fn buff_cache_kib(&self) -> u64 {
        self.buffers_kib + self.cached_kib + self.sreclaimable_kib
    }
    pub fn used_kib(&self) -> u64 {
        if self.available_kib > 0 {
            self.total_kib.saturating_sub(self.available_kib)
        } else {
            self.total_kib
                .saturating_sub(self.free_kib + self.buff_cache_kib())
        }
    }
    pub fn swap_used_kib(&self) -> u64 {
        self.swap_total_kib.saturating_sub(self.swap_free_kib)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    Bytes,
    Kib,
    Mib,
    Gib,
    Human,
}

fn scale(kib: u64, unit: Unit) -> String {
    match unit {
        Unit::Bytes => (kib * 1024).to_string(),
        Unit::Kib => kib.to_string(),
        Unit::Mib => (kib / 1024).to_string(),
        Unit::Gib => (kib / (1024 * 1024)).to_string(),
        Unit::Human => human(kib),
    }
}

/// procps `-h` shape: binary units, one decimal below 10 of a
/// unit, none at or above, `0B` for zero.
fn human(kib: u64) -> String {
    if kib == 0 {
        return "0B".to_string();
    }
    let units = ["Ki", "Mi", "Gi", "Ti", "Pi"];
    let mut value = kib as f64;
    let mut index = 0;
    while value >= 1024.0 && index < units.len() - 1 {
        value /= 1024.0;
        index += 1;
    }
    if value < 10.0 && value.fract() > 0.0 {
        format!("{value:.1}{}", units[index])
    } else {
        format!("{:.0}{}", value, units[index])
    }
}

fn render(info: &MemInfo, unit: Unit, total_line: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:>20}{:>12}{:>12}{:>12}{:>12}{:>12}\n",
        "total", "used", "free", "shared", "buff/cache", "available"
    ));
    out.push_str(&format!(
        "Mem:{:>16}{:>12}{:>12}{:>12}{:>12}{:>12}\n",
        scale(info.total_kib, unit),
        scale(info.used_kib(), unit),
        scale(info.free_kib, unit),
        scale(info.shmem_kib, unit),
        scale(info.buff_cache_kib(), unit),
        scale(info.available_kib, unit)
    ));
    out.push_str(&format!(
        "Swap:{:>15}{:>12}{:>12}\n",
        scale(info.swap_total_kib, unit),
        scale(info.swap_used_kib(), unit),
        scale(info.swap_free_kib, unit)
    ));
    if total_line {
        out.push_str(&format!(
            "Total:{:>14}{:>12}{:>12}\n",
            scale(info.total_kib + info.swap_total_kib, unit),
            scale(info.used_kib() + info.swap_used_kib(), unit),
            scale(info.free_kib + info.swap_free_kib, unit)
        ));
    }
    out
}

pub fn run(args: &[String]) -> i32 {
    let mut unit = Unit::Kib;
    let mut total_line = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--human" => unit = Unit::Human,
            "-b" | "--bytes" => unit = Unit::Bytes,
            "-k" | "--kibi" => unit = Unit::Kib,
            "-m" | "--mebi" => unit = Unit::Mib,
            "-g" | "--gibi" => unit = Unit::Gib,
            "-t" | "--total" => total_line = true,
            "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "-w" | "--wide" => {
                eprintln!(
                    "free: -w (wide output) is not supported; plain free shows the same numbers"
                );
                return 2;
            }
            other if other.starts_with('-') && other.len() > 2 && !other.starts_with("--") => {
                // Combined short flags, e.g. -ht.
                for flag in other[1..].chars() {
                    match flag {
                        'h' => unit = Unit::Human,
                        'b' => unit = Unit::Bytes,
                        'k' => unit = Unit::Kib,
                        'm' => unit = Unit::Mib,
                        'g' => unit = Unit::Gib,
                        't' => total_line = true,
                        _ => {
                            eprintln!("free: unsupported option '-{flag}'");
                            eprint!("{USAGE}");
                            return 2;
                        }
                    }
                }
            }
            other => {
                eprintln!("free: unsupported option '{other}'");
                eprint!("{USAGE}");
                return 2;
            }
        }
    }
    let text = match fs::read_to_string("/proc/meminfo") {
        Ok(text) => text,
        Err(error) => {
            eprintln!("free: cannot read /proc/meminfo: {error}");
            return 1;
        }
    };
    print!("{}", render(&parse_meminfo(&text), unit, total_line));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMINFO: &str = "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    8192000 kB\nBuffers:          512000 kB\nCached:          4096000 kB\nSwapCached:            0 kB\nShmem:            256000 kB\nSReclaimable:     512000 kB\nSwapTotal:       4194304 kB\nSwapFree:        3145728 kB\n";

    #[test]
    fn procps_arithmetic() {
        let info = parse_meminfo(MEMINFO);
        assert_eq!(info.buff_cache_kib(), 5_120_000);
        assert_eq!(info.used_kib(), 8_192_000);
        assert_eq!(info.swap_used_kib(), 1_048_576);
    }

    #[test]
    fn renders_kib_and_total() {
        let info = parse_meminfo(MEMINFO);
        let out = render(&info, Unit::Kib, true);
        assert!(out.contains("16384000"));
        assert!(out.contains("8192000"));
        assert!(out.contains("Total:"));
        assert!(out.contains("20578304"));
    }

    #[test]
    fn human_units() {
        assert_eq!(human(0), "0B");
        assert_eq!(human(512), "512Ki");
        assert_eq!(human(1536), "1.5Mi");
        assert_eq!(human(16 * 1024 * 1024), "16Gi");
    }
}
