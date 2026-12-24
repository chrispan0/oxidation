#!/usr/bin/env python3
"""Oxidation vs Debian/Fedora/Ubuntu: same-VM reproducible benchmark.

Boots each distro's published cloud/qcow2 image in an identical QEMU/KVM
VM (same vCPU, RAM, disk size, firmware, network), one at a time, and
measures: first-boot provisioning (install-from-image), boot-to-SSH,
systemd-analyze, idle RAM, disk footprint, SSH latency, CPU/disk/exec
workloads, and package-manager update/install. Raw JSON + logs are
written per distro; summarize.py turns them into a table.

Nothing here is tuned per distro: same qemu command line, same NoCloud
seed shape (only hostname/user differ, each distro's default user),
fresh overlay from the pristine image, fresh OVMF vars, sequential runs.

Usage:
  ./run.py --workdir ~/bench-track-b/work --out results/2026-12-24 \
      oxidation=/path/oxidation.qcow2 debian=/path/debian.qcow2 \
      fedora=/path/fedora.qcow2 ubuntu=/path/ubuntu.img
  ./run.py ... --only debian        # single distro
  ./run.py ... --boots 5 --skip-packages

Requires: qemu-system-x86_64, qemu-img, xorriso, ssh, ssh-keygen, KVM.
"""
import argparse, hashlib, json, os, shutil, socket, statistics, subprocess, sys, time
from pathlib import Path

DISTROS = {
    "oxidation": {"label": os.environ.get("OX_BENCH_OXIDATION_LABEL", "Oxidation OS 1.1.0 Azure"), "user": "oxidation", "pkg": "dnf"},
    "debian":    {"label": "Debian 13 (trixie) genericcloud", "user": "debian", "pkg": "apt"},
    "fedora":    {"label": "Fedora Cloud Base 45", "user": "fedora", "pkg": "dnf"},
    "ubuntu":    {"label": "Ubuntu Server 26.04 LTS cloudimg", "user": "ubuntu", "pkg": "apt"},
    "alma":      {"label": "AlmaLinux 10 GenericCloud (base control)", "user": "almalinux", "pkg": "dnf"},
}
PORT = int(os.environ.get("OX_BENCH_PORT", "22241"))  # override when another bench VM holds 22241
VCPUS, RAM_MIB, DISK = 2, 4096, "40G"


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def median(xs):
    return round(statistics.median(xs), 3) if xs else None


class VM:
    def __init__(self, name, image, workdir, outdir, meta=None):
        self.name, self.image = name, Path(image).resolve()
        # meta override lets ab.py run two images of the same distro
        # (baseline/candidate) through the identical code path.
        self.meta = meta or DISTROS[name]
        self.work = Path(workdir) / name
        self.out = Path(outdir)
        self.logs = self.out / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.qemu = None
        self.key = self.work / "id"
        self.result = {"distro": name, "label": self.meta["label"],
                       "image": str(self.image), "vm": {"vcpus": VCPUS, "ram_mib": RAM_MIB,
                       "disk": DISK, "firmware": "OVMF UEFI", "machine": "q35 KVM cpu=host",
                       "net": "virtio-net user hostfwd", "disk_bus": "virtio-blk qcow2 overlay"}}

    # ---------- setup ----------
    def prepare(self):
        if self.work.exists():
            shutil.rmtree(self.work)
        self.work.mkdir(parents=True)
        key_file = self.meta.get("key_file")
        if key_file:
            # Pre-authorized key (e.g. ISO-installed Oxidation, where
            # cloud-init is off by design and the NoCloud seed is
            # ignored; the installer-embedded throwaway key is the
            # login path). Seed ISO is still attached, unchanged.
            shutil.copyfile(key_file, self.key)
            self.key.chmod(0o600)
            pub = sh(["ssh-keygen", "-y", "-f", str(self.key)],
                     check=True).stdout.strip()
            Path(str(self.key) + ".pub").write_text(pub + "\n")
            self.result["key_source"] = "pre-authorized key file"
        else:
            sh(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True)
            pub = Path(str(self.key) + ".pub").read_text().strip()
            self.result["key_source"] = "harness-generated, cloud-init seed" 
        seed = self.work / "seed"; seed.mkdir()
        (seed / "meta-data").write_text(f"instance-id: bench-{self.name}-1\nlocal-hostname: bench-{self.name}\n")
        (seed / "user-data").write_text("#cloud-config\nssh_authorized_keys:\n  - " + pub + "\n")
        sh(["xorriso", "-as", "mkisofs", "-output", str(self.work / "seed.iso"),
            "-volid", "cidata", "-joliet", "-rock", str(seed)], check=True)
        overlay = self.work / "overlay.qcow2"
        sh(["qemu-img", "create", "-f", "qcow2", "-b", str(self.image),
            "-F", "qcow2", str(overlay)], check=True)
        sh(["qemu-img", "resize", str(overlay), DISK], check=True)
        info = sh(["qemu-img", "info", "--output=json", str(self.image)])
        self.result["image_bytes"] = self.image.stat().st_size
        h = hashlib.sha256()
        with open(self.image, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        self.result["image_sha256"] = h.hexdigest()
        self.result["image_qemu_info"] = json.loads(info.stdout) if info.returncode == 0 else info.stdout
        self.overlay = overlay

    def ssh_cmd(self):
        return ["ssh", "-i", str(self.key), "-p", str(PORT),
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=5", "-o", "BatchMode=yes",
                "-o", "LogLevel=ERROR", f"{self.meta['user']}@127.0.0.1"]

    def ssh(self, remote, timeout=300, stdin=None):
        return subprocess.run(self.ssh_cmd() + [remote], capture_output=True,
                              text=True, timeout=timeout, input=stdin)

    def cloud_init_status(self, timeout=900):
        """`cloud-init status --wait`, with a sudo retry.

        On ISO installs cloud-init is disabled by design, so its
        stages never run; but the systemd generator still runs
        ds-identify as root, which writes /run/cloud-init/cloud.cfg
        under a 0700 root-owned /run/cloud-init (upstream tmpfiles).
        A non-root `cloud-init status` then dies with PermissionError
        reading that file (recorded verbatim in the 2026-12-24
        integrated A/B candidate JSON). That is a harness wart, not a
        guest failure: retry with passwordless sudo, which every
        bench user here has, and record that the retry happened.
        Do not loosen /run/cloud-init permissions in the image to
        fix this; the runtime config can carry user-data.
        """
        r = self.ssh("cloud-init status --wait", timeout=timeout)
        out = (r.stdout + r.stderr).strip()
        if "PermissionError" in out and "/run/cloud-init/" in out:
            r = self.ssh("sudo -n cloud-init status --wait", timeout=timeout)
            out = (r.stdout + r.stderr).strip()
            out += " [via sudo: non-root status hit /run/cloud-init perms]"
        return out

    # ---------- boot ----------
    def boot(self, tag):
        """Start qemu; return seconds to sshd banner and to ssh-true success."""
        vars_copy = self.work / f"OVMF_VARS-{tag}.fd"
        if tag == "first" or not (self.work / "OVMF_VARS.fd").exists():
            shutil.copyfile("/usr/share/OVMF/OVMF_VARS.fd", self.work / "OVMF_VARS.fd")
        serial = self.logs / f"{self.name}-{tag}-serial.log"
        cmd = ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host",
               "-m", str(RAM_MIB), "-smp", str(VCPUS),
               "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE.fd",
               "-drive", f"if=pflash,format=raw,file={self.work / 'OVMF_VARS.fd'}",
               "-drive", f"file={self.overlay},format=qcow2,if=virtio",
               "-drive", f"file={self.work / 'seed.iso'},format=raw,media=cdrom,readonly=on",
               "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{PORT}-:22",
               "-device", "virtio-net-pci,netdev=net0",
               "-display", "none", "-serial", f"file:{serial}"]
        load = Path("/proc/loadavg").read_text().split()[:3]
        t0 = time.monotonic()
        self._boot_t0 = t0
        self.qemu = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        banner_t = ssh_t = None
        deadline = t0 + 900
        while time.monotonic() < deadline:
            if self.qemu.poll() is not None:
                raise RuntimeError(f"qemu exited early rc={self.qemu.returncode} ({tag})")
            if banner_t is None:
                try:
                    with socket.create_connection(("127.0.0.1", PORT), timeout=1) as s:
                        data = s.recv(64)
                        if data.startswith(b"SSH-"):
                            banner_t = time.monotonic() - t0
                except OSError:
                    pass
            if banner_t is not None:
                r = self.ssh("true", timeout=15)
                if r.returncode == 0:
                    ssh_t = time.monotonic() - t0
                    break
                # Space failed attempts: each failed auth adds to
                # sshd PerSourcePenalties for the one QEMU-NAT source
                # address (authfail 5s, refusal once over the 15s
                # minimum), so retrying every 0.1s while the session
                # layer is still coming up can penalize the harness
                # itself. Leading suspect for the 2026-12-24
                # candidate latency burst 0/20 (unproven: that run
                # discarded the failure stderr).
                time.sleep(1.0)
                continue
            time.sleep(0.1)
        if ssh_t is None:
            raise RuntimeError(f"SSH never came up ({tag})")
        return {"tag": tag, "host_loadavg_before": load,
                "sshd_banner_s": round(banner_t, 3), "ssh_true_s": round(ssh_t, 3)}

    def wait_boot_finished(self, t0, timeout=300):
        """Seconds from qemu start (t0, monotonic) until systemd says
        boot finished (running or degraded). SSH answers long before
        this on Oxidation (kdump), so the two numbers are reported
        separately and never merged into one "boot time"."""
        deadline = time.monotonic() + timeout
        state = ""
        while time.monotonic() < deadline:
            r = self.ssh("systemctl is-system-running", timeout=30)
            state = (r.stdout + r.stderr).strip()
            if state in ("running", "degraded"):
                return round(time.monotonic() - t0, 3), state
            time.sleep(2)
        return None, state or "timeout"

    def boot_detail(self, tag):
        """Full blame + critical-chain for one boot, kept as a raw log.
        Truncated blame hid slow units before; this does not truncate."""
        r = self.ssh("systemd-analyze time; echo; systemd-analyze blame; "
                     "echo; systemd-analyze critical-chain; echo; "
                     "systemctl --failed --no-legend", timeout=120)
        (self.logs / f"{self.name}-{tag}-analyze.log").write_text(r.stdout + r.stderr)
        return next((l for l in (r.stdout + r.stderr).splitlines()
                     if "Startup finished" in l), "")

    def poweroff(self):
        try:
            self.ssh("sudo -n systemctl poweroff", timeout=30)
        except Exception:
            pass
        try:
            self.qemu.wait(timeout=120)
        except subprocess.TimeoutExpired:
            self.qemu.terminate()
            try:
                self.qemu.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.qemu.kill()
        self.qemu = None
        time.sleep(3)

    # ---------- guest probes ----------
    def guest(self, tag, script, timeout=600):
        r = self.ssh("bash -s", timeout=timeout, stdin=script)
        (self.logs / f"{self.name}-{tag}.log").write_text(
            r.stdout + f"\n[exit {r.returncode}]\nSTDERR:\n" + r.stderr)
        return r

    def probe_fresh(self):
        r = self.guest("probe-fresh", PROBE)
        self.result["probe_fresh"] = parse_kv(r.stdout)

    def probe_idle(self):
        time.sleep(240)  # ~5 min idle incl. ssh-latency probes before
        r = self.guest("probe-idle", PROBE)
        self.result["probe_idle_5min"] = parse_kv(r.stdout)

    def workloads(self):
        self.result["workloads_host_loadavg_before"] = Path("/proc/loadavg").read_text().split()[:3]
        r = self.guest("workloads", WORKLOADS, timeout=900)
        self.result["workloads"] = parse_kv(r.stdout)

    def ssh_latency(self, n=20):
        # Record every failure (rc, elapsed, stderr). The 2026-12-24
        # integrated compare recorded 0/20 for the Oxidation candidate
        # with no reason kept, which made the burst unrootcausable
        # after the fact; never discard the evidence again.
        times, failures = [], []
        for attempt in range(n):
            t0 = time.monotonic()
            try:
                r = self.ssh("true", timeout=30)
                elapsed = round(time.monotonic() - t0, 3)
                if r.returncode == 0:
                    times.append(elapsed)
                else:
                    failures.append({"attempt": attempt, "rc": r.returncode,
                                     "elapsed_s": elapsed,
                                     "stderr": (r.stderr or r.stdout).strip()[:300]})
            except subprocess.TimeoutExpired:
                failures.append({"attempt": attempt, "rc": "timeout",
                                 "elapsed_s": round(time.monotonic() - t0, 3),
                                 "stderr": "ssh true exceeded 30s"})
        self.result["ssh_true_latency_s"] = {"n": len(times), "samples": times,
                                             "median": median(times),
                                             "failures": failures}

    def packages(self):
        script = PKG_APT if self.meta["pkg"] == "apt" else PKG_DNF
        r = self.guest("packages", script, timeout=1800)
        self.result["packages"] = parse_kv(r.stdout)

    def packages_only(self):
        """Boot the existing overlay from a --skip-packages run and do
        only the package phase, merging into the existing JSON. Lets
        package timings run back-to-back for all distros in one quiet
        network window instead of whenever each distro happened to run."""
        self.work.mkdir(parents=True, exist_ok=True)
        self.key = self.work / "id"
        self.overlay = self.work / "overlay.qcow2"
        existing = self.out / f"{self.name}.json"
        if existing.exists():
            self.result = json.loads(existing.read_text())
        print(f"[{self.name}] packages-only boot...", flush=True)
        self.boot("packages")
        r = self.guest("probe-packages-phase", PROBE)
        self.result["probe_packages_phase"] = parse_kv(r.stdout)
        self.packages()
        print(f"[{self.name}] packages {self.result['packages']}", flush=True)
        self.poweroff()
        existing.write_text(json.dumps(self.result, indent=2) + "\n")
        print(f"[{self.name}] updated {existing}", flush=True)

    def workloads_only(self):
        """Rerun only workloads on the existing overlay, back-to-back
        across distros in a quiet window. First-pass values are kept
        under workloads_first_pass so nothing is hidden."""
        self.key = self.work / "id"
        self.overlay = self.work / "overlay.qcow2"
        existing = self.out / f"{self.name}.json"
        if existing.exists():
            self.result = json.loads(existing.read_text())
        if "workloads" in self.result and "workloads_first_pass" not in self.result:
            self.result["workloads_first_pass"] = self.result["workloads"]
        print(f"[{self.name}] workloads-only boot...", flush=True)
        self.boot("workloads")
        self.workloads()
        print(f"[{self.name}] workloads {self.result['workloads']}", flush=True)
        self.poweroff()
        existing.write_text(json.dumps(self.result, indent=2) + "\n")

    # ---------- whole run ----------
    def run(self, boots, skip_packages, skip_workloads=False):
        self.prepare()
        print(f"[{self.name}] first boot (provisioning)...", flush=True)
        first = self.boot("first")
        t0 = time.monotonic()
        first["cloud_init_status"] = self.cloud_init_status(timeout=900)
        first["cloud_init_done_s_from_qemu_start"] = round(
            first["ssh_true_s"] + (time.monotonic() - t0), 3)
        self.result["first_boot"] = first
        print(f"[{self.name}] first ssh {first['ssh_true_s']}s cloud-init done "
              f"{first['cloud_init_done_s_from_qemu_start']}s", flush=True)
        self.probe_fresh()
        self.poweroff()

        boot_runs = []
        for i in range(1, boots + 1):
            b = self.boot(f"boot{i}")
            finished_s, state = self.wait_boot_finished(self._boot_t0)
            b["boot_finished_s"] = finished_s
            b["system_state_at_finish"] = state
            b["systemd_analyze"] = self.boot_detail(f"boot{i}")
            boot_runs.append(b)
            print(f"[{self.name}] boot{i} banner {b['sshd_banner_s']}s ssh {b['ssh_true_s']}s "
                  f"finished {finished_s}s ({state}) | {b['systemd_analyze']}", flush=True)
            if i < boots:
                self.poweroff()
        self.result["boots"] = boot_runs
        self.result["boot_median"] = {
            "sshd_banner_s": median([b["sshd_banner_s"] for b in boot_runs]),
            "ssh_true_s": median([b["ssh_true_s"] for b in boot_runs]),
            "boot_finished_s": median([b["boot_finished_s"] for b in boot_runs
                                       if b.get("boot_finished_s") is not None])}

        self.ssh_latency()
        print(f"[{self.name}] ssh latency median {self.result['ssh_true_latency_s']['median']}s", flush=True)
        self.probe_idle()
        if skip_workloads:
            self.result["workloads"] = {"skipped": "yes"}
        else:
            self.workloads()
            print(f"[{self.name}] workloads {self.result['workloads']}", flush=True)
        if not skip_packages:
            self.packages()
            print(f"[{self.name}] packages {self.result['packages']}", flush=True)
        self.poweroff()
        out = self.out / f"{self.name}.json"
        out.write_text(json.dumps(self.result, indent=2) + "\n")
        print(f"[{self.name}] wrote {out}", flush=True)
        return self.result


def parse_kv(text):
    d = {}
    for line in text.splitlines():
        if line.startswith("KV "):
            k, _, v = line[3:].partition("=")
            d[k.strip()] = v.strip()
    return d


# The probe lives in probe.sh next to this file so anyone can run the
# exact same script by hand inside a guest. Do not inline a copy here:
# two copies drift, and then the published numbers stop matching the
# published method.
PROBE = (Path(__file__).parent / "probe.sh").read_text()

WORKLOADS = r"""
set +e
python3 - <<'PY'
import hashlib, os, subprocess, time, zlib
def med(xs): xs=sorted(xs); return xs[len(xs)//2]
# CPU single-thread: sha256 of 512 MiB in RAM
data = os.urandom(512*1024*1024)
ts=[]
for _ in range(3):
    t=time.perf_counter(); hashlib.sha256(data).hexdigest(); ts.append(time.perf_counter()-t)
print(f"KV sha256_512mib_s={med(ts):.3f}")
print(f"KV sha256_mib_s={512/med(ts):.1f}")
del data
# CPU: zlib level 6 on 128 MiB compressible deterministic data
chunk = (b"oxidation benchmark 0123456789 " * 4096)
data = chunk * (128*1024*1024 // len(chunk))
ts=[]
for _ in range(3):
    t=time.perf_counter(); zlib.compress(data, 6); ts.append(time.perf_counter()-t)
print(f"KV zlib6_128mib_s={med(ts):.3f}")
del data
# exec: 2000x /bin/true
ts=[]
for _ in range(3):
    t=time.perf_counter()
    for _ in range(2000): subprocess.run(["/bin/true"])
    ts.append(time.perf_counter()-t)
print(f"KV exec_true_2000_s={med(ts):.3f}")
PY
# Disk: 512 MiB write with fsync, then cold-ish read after drop_caches
sync
t0=$(date +%s.%N); dd if=/dev/zero of=/var/tmp/benchfile bs=1M count=512 conv=fsync status=none; t1=$(date +%s.%N)
echo "KV disk_write_512mib_s=$(echo "$t1 $t0" | awk '{printf "%.3f", $1-$2}')"
sudo -n sh -c 'sync; echo 3 > /proc/sys/vm/drop_caches' 2>/dev/null
t0=$(date +%s.%N); dd if=/var/tmp/benchfile of=/dev/null bs=1M status=none; t1=$(date +%s.%N)
echo "KV disk_read_512mib_s=$(echo "$t1 $t0" | awk '{printf "%.3f", $1-$2}')"
rm -f /var/tmp/benchfile
"""

PKG_COMMON_TAIL = r"""
echo "KV pkg_install_s=$INSTALL_S"
echo "KV pkg_install_rc=$INSTALL_RC"
for p in htop jq tree; do command -v $p >/dev/null && echo "KV have_$p=yes" || echo "KV have_$p=no"; done
"""

PKG_APT = r"""
set +e
export DEBIAN_FRONTEND=noninteractive
t0=$(date +%s.%N); sudo -n apt-get update; rc=$?; t1=$(date +%s.%N)
echo "KV pkg_metadata_refresh_s=$(echo "$t1 $t0" | awk '{printf "%.3f", $1-$2}')"
echo "KV pkg_metadata_rc=$rc"
echo "KV pkg_pending_updates=$(apt list --upgradable 2>/dev/null | grep -c upgradable)"
t0=$(date +%s.%N); sudo -n apt-get install -y htop jq tree; INSTALL_RC=$?; t1=$(date +%s.%N)
INSTALL_S=$(echo "$t1 $t0" | awk '{printf "%.3f", $1-$2}')
""" + PKG_COMMON_TAIL

PKG_DNF = r"""
set +e
t0=$(date +%s.%N); sudo -n dnf -y makecache --refresh; rc=$?; t1=$(date +%s.%N)
echo "KV pkg_metadata_refresh_s=$(echo "$t1 $t0" | awk '{printf "%.3f", $1-$2}')"
echo "KV pkg_metadata_rc=$rc"
echo "KV pkg_pending_updates=$(dnf -q check-update 2>/dev/null | grep -cE '^[a-zA-Z0-9]')"
# bootc systems are read-only: dnf needs --transient (overlay, reset on
# reboot). That is the as-shipped package path on Oxidation; record it.
if [ -e /run/ostree-booted ]; then DNFI="dnf -y --transient install"; echo "KV pkg_install_mode=transient-bootc"; else DNFI="dnf -y install"; echo "KV pkg_install_mode=normal"; fi
t0=$(date +%s.%N); sudo -n $DNFI htop jq tree; INSTALL_RC=$?; t1=$(date +%s.%N)
INSTALL_S=$(echo "$t1 $t0" | awk '{printf "%.3f", $1-$2}')
""" + PKG_COMMON_TAIL


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("images", nargs="+", help="name=/path/to/image")
    ap.add_argument("--workdir", default=str(Path.home() / "bench-track-b/work"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--boots", type=int, default=5)
    ap.add_argument("--only", default="")
    ap.add_argument("--skip-packages", action="store_true")
    ap.add_argument("--skip-workloads", action="store_true")
    ap.add_argument("--packages-only", action="store_true")
    ap.add_argument("--workloads-only", action="store_true")
    args = ap.parse_args()
    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
    host = {"date": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "hostname": socket.gethostname(),
            "kernel": os.uname().release,
            "cpu": next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                         if l.startswith("model name")), "?"),
            "nproc": os.cpu_count(),
            "loadavg_start": Path("/proc/loadavg").read_text().split()[:3],
            "qemu": sh(["qemu-system-x86_64", "--version"]).stdout.splitlines()[0]}
    (out / "host.json").write_text(json.dumps(host, indent=2) + "\n")
    print("host:", json.dumps(host), flush=True)
    for spec in args.images:
        name, _, path = spec.partition("=")
        if name not in DISTROS:
            sys.exit(f"unknown distro {name} (known: {', '.join(DISTROS)})")
        if args.only and name != args.only:
            continue
        meta = None
        if name == "oxidation" and os.environ.get("OX_BENCH_OXIDATION_KEY_FILE"):
            meta = dict(DISTROS[name],
                        key_file=os.environ["OX_BENCH_OXIDATION_KEY_FILE"])
        vm = VM(name, path, args.workdir, out, meta=meta)
        if args.packages_only:
            vm.packages_only()
        elif args.workloads_only:
            vm.workloads_only()
        else:
            vm.run(args.boots, args.skip_packages, args.skip_workloads)


if __name__ == "__main__":
    main()
