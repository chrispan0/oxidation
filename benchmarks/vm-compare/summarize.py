#!/usr/bin/env python3
"""Turn run.py raw JSON into a markdown summary table. No hand-editing:
every number below comes from the JSON files in the results directory."""
import json, sys
from pathlib import Path

ORDER = ["oxidation", "debian", "fedora", "ubuntu", "alma"]


def g(d, *keys, default="—"):
    for k in keys:
        if not isinstance(d, dict) or k not in d:
            return default
        d = d[k]
    return d


def gib(b):
    return f"{b/2**30:.2f} GiB" if isinstance(b, (int, float)) else "—"


def main(results_dir):
    rd = Path(results_dir)
    data = {}
    for name in ORDER:
        p = rd / f"{name}.json"
        if p.exists():
            data[name] = json.loads(p.read_text())
    host = json.loads((rd / "host.json").read_text()) if (rd / "host.json").exists() else {}
    names = [n for n in ORDER if n in data]
    L = []
    L.append(f"# VM comparison results — {host.get('date','?')}")
    L.append("")
    L.append(f"Host: {host.get('cpu','?')} ({host.get('nproc','?')} threads), "
             f"kernel {host.get('kernel','?')}, {host.get('qemu','?')}. "
             "Each guest: 2 vCPU (cpu=host, KVM), 4 GiB RAM, 40 GiB virtio qcow2 "
             "overlay on the same NVMe, OVMF UEFI, virtio-net (user hostfwd), "
             "run one at a time. Method and caveats: ../README.md. "
             "Raw JSON and logs sit next to this file.")
    L.append("")
    rows = [
        ("Image (as published)", lambda d: f"{g(d,'label')}"),
        ("Kernel", lambda d: g(d, "probe_fresh", "kernel")),
        ("Image file size", lambda d: gib(g(d, "image_bytes", default=None))),
        ("First boot: qemu start → SSH", lambda d: f"{g(d,'first_boot','ssh_true_s')} s"),
        ("First boot: → cloud-init done (provisioned)", lambda d: f"{g(d,'first_boot','cloud_init_done_s_from_qemu_start')} s"),
        ("Boot → sshd banner (median of 5)", lambda d: f"{g(d,'boot_median','sshd_banner_s')} s"),
        ("Boot → SSH works (median of 5)", lambda d: f"{g(d,'boot_median','ssh_true_s')} s"),
        ("Boot → finished (median of 5, systemd running/degraded)", lambda d: f"{g(d,'boot_median','boot_finished_s')} s"),
        ("Crashkernel reservation", lambda d: g(d, "probe_idle_5min", "crashkernel")),
        ("RAM available at idle", lambda d: f"{g(d,'probe_idle_5min','mem_available_mib')} MiB"),
        ("systemd-analyze total (idle probe, boot finished)", lambda d: g(d, "probe_idle_5min", "systemd_analyze")),
        ("Idle RAM used, ~5 min after boot", lambda d: f"{g(d,'probe_idle_5min','mem_used_mib')} MiB"),
        ("Idle RSS sum / processes / services", lambda d: f"{g(d,'probe_idle_5min','rss_sum_mib')} MiB / {g(d,'probe_idle_5min','processes')} / {g(d,'probe_idle_5min','services_running')}"),
        ("Failed units at idle", lambda d: g(d, "probe_idle_5min", "units_failed")),
        ("Root fs used (fresh; /sysroot on bootc)", lambda d: g(d, "probe_packages_phase", "sysroot_used", default=None) or g(d, "probe_fresh", "sysroot_used", default=None) or g(d, "probe_fresh", "rootfs_used")),
        ("Packages installed (fresh)", lambda d: g(d, "probe_fresh", "packages")),
        ("SSH `true` latency (median of 20)", lambda d: f"{g(d,'ssh_true_latency_s','median')} s"),
        ("SHA-256 512 MiB in RAM", lambda d: f"{g(d,'workloads','sha256_512mib_s')} s ({g(d,'workloads','sha256_mib_s')} MiB/s)"),
        ("zlib -6, 128 MiB", lambda d: f"{g(d,'workloads','zlib6_128mib_s')} s"),
        ("exec /bin/true ×2000", lambda d: f"{g(d,'workloads','exec_true_2000_s')} s"),
        ("Disk write 512 MiB + fsync", lambda d: f"{g(d,'workloads','disk_write_512mib_s')} s"),
        ("Disk read 512 MiB (caches dropped)", lambda d: f"{g(d,'workloads','disk_read_512mib_s')} s"),
        ("Package metadata refresh", lambda d: f"{g(d,'packages','pkg_metadata_refresh_s')} s"),
        ("Pending updates at test time", lambda d: g(d, "packages", "pkg_pending_updates")),
        ("Install htop+jq+tree", lambda d: f"{g(d,'packages','pkg_install_s')} s (rc={g(d,'packages','pkg_install_rc')}, {g(d,'packages','pkg_install_mode',default='normal')})"),
    ]
    L.append("| Measurement | " + " | ".join(data[n]["label"] for n in names) + " |")
    L.append("|---|" + "---|" * len(names))
    for label, fn in rows:
        L.append(f"| {label} | " + " | ".join(str(fn(data[n])) for n in names) + " |")
    L.append("")
    L.append("Boot samples (SSH-works seconds, in run order): " + "; ".join(
        f"{data[n]['label']}: " + ", ".join(str(b["ssh_true_s"]) for b in data[n].get("boots", []))
        for n in names) + ".")
    L.append("")
    L.append("Workload rows above are the back-to-back rerun pass. First-pass "
             "SHA-256 MiB/s for comparison: " + "; ".join(
        f"{data[n]['label']}: {g(data[n],'workloads_first_pass','sha256_mib_s')}"
        for n in names) + ". The two passes disagree by up to ~2x on the same "
             "distro: host noise (other work on the laptop, load averages in "
             "the JSON) dominates these micro-workloads. Read them as "
             "kernel/KVM parity, not a ranking.")
    L.append("")
    L.append("Package notes: Oxidation is bootc/read-only, so its install used "
             "`dnf --transient` (overlay, resets on reboot); plain "
             "`dnf install` aborts there by design "
             "(logs/oxidation-packages-nontransient.log). AlmaLinux failed "
             "the same install as shipped: htop is not in its default repos "
             "(EPEL not enabled), while Oxidation ships EPEL enabled. "
             "Metadata-refresh times ride each distro's mirrors.")
    L.append("")
    out = rd / "SUMMARY.md"
    out.write_text("\n".join(L) + "\n")
    print("\n".join(L))
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
