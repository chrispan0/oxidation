#!/usr/bin/env python3
"""Interleaved A/B: baseline perf-slim disk vs same disk + cloud-init.service
override (no Before=sshd) injected at /etc/systemd/system/, plus
nfs-client.target/gssproxy disabled. 2vCPU/4GiB q35 OVMF, NoCloud seed."""
import socket, subprocess, time, shutil, json, statistics
from pathlib import Path
DISK="/home/chris/Oxidation-perf-slim/output/perf-slim-qcow2/disk.qcow2"
KEY="/home/chris/Oxidation-perf-slim/output/perf-slim-qcow2/throwaway-key"
SEED="/tmp/oxprof-seed.iso"; PORT=22243
UNIT=Path("/home/chris/Oxidation-speed4/rootfs/usr/lib/systemd/system/cloud-init.service").read_text()
ROOT=Path("/tmp/ox-ab"); 
def ssh(remote,timeout=60,stdin=None):
    return subprocess.run(["ssh","-i",KEY,"-p",str(PORT),"-o","StrictHostKeyChecking=no","-o","UserKnownHostsFile=/dev/null","-o","ConnectTimeout=5","-o","BatchMode=yes","-o","LogLevel=ERROR","oxidation@127.0.0.1",remote],capture_output=True,text=True,timeout=timeout,input=stdin)
class Arm:
    def __init__(self,name):
        self.name=name; self.work=ROOT/name; self.work.mkdir(parents=True,exist_ok=True)
        self.overlay=self.work/"overlay.qcow2"
        if self.overlay.exists(): self.overlay.unlink()
        subprocess.run(["qemu-img","create","-f","qcow2","-b",DISK,"-F","qcow2",str(self.overlay)],check=True,capture_output=True)
        subprocess.run(["qemu-img","resize",str(self.overlay),"40G"],check=True,capture_output=True)
        shutil.copyfile("/usr/share/OVMF/OVMF_VARS.fd",self.work/"OVMF_VARS.fd")
        self.q=None
    def boot(self,tag):
        cmd=["qemu-system-x86_64","-machine","q35,accel=kvm","-cpu","host","-m","4096","-smp","2",
         "-drive","if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE.fd",
         "-drive",f"if=pflash,format=raw,file={self.work/'OVMF_VARS.fd'}",
         "-drive",f"file={self.overlay},format=qcow2,if=virtio",
         "-drive",f"file={SEED},format=raw,media=cdrom,readonly=on",
         "-netdev",f"user,id=net0,hostfwd=tcp:127.0.0.1:{PORT}-:22",
         "-device","virtio-net-pci,netdev=net0","-display","none","-serial",f"file:{self.work/f'serial-{tag}.log'}"]
        load=Path("/proc/loadavg").read_text().split()[:3]
        t0=time.monotonic(); self.q=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        banner=ssh_t=None
        while time.monotonic()-t0<300:
            if banner is None:
                try:
                    with socket.create_connection(("127.0.0.1",PORT),timeout=1) as s:
                        if s.recv(64).startswith(b"SSH-"): banner=time.monotonic()-t0
                except OSError: pass
            if banner is not None:
                try:
                    if ssh("true",timeout=15).returncode==0: ssh_t=time.monotonic()-t0; break
                except Exception: pass
            time.sleep(0.1)
        print(f"{self.name} {tag} load={load} banner={banner and round(banner,3)} ssh={ssh_t and round(ssh_t,3)}",flush=True)
        return {"tag":tag,"load":load,"banner_s":round(banner,3) if banner else None,"ssh_s":round(ssh_t,3) if ssh_t else None}
    def wait_running(self):
        for _ in range(90):
            r=ssh("systemctl is-system-running; systemd-analyze time",timeout=20)
            if "Startup finished" in r.stdout: return r.stdout.strip()
            time.sleep(2)
        return "timeout"
    def poweroff(self):
        try: ssh("sudo -n systemctl poweroff",timeout=20)
        except Exception: pass
        try: self.q.wait(timeout=90)
        except Exception: self.q.terminate(); self.q.wait(timeout=30)
        time.sleep(2)
PROBE=r'''
echo "analyze=$(systemd-analyze time | head -1)"
echo "multi=$(systemd-analyze time | tail -1)"
echo "sshd_active_mono=$(systemctl show sshd.service -p ActiveEnterTimestampMonotonic --value)"
echo "ci_before=$(systemctl show cloud-init.service -p Before --value)"
echo "mem=$(free -m | awk '/^Mem:/{print $2, $3, $7}')"
echo "svc_running=$(systemctl list-units --type=service --state=running --no-legend | wc -l)"
echo "failed=$(systemctl --failed --no-legend | wc -l)"
echo "gssproxy=$(systemctl is-active gssproxy.service)"
for u in $(systemctl list-units --type=service --state=running --no-legend | awk '{print $1}'); do echo "memcur $u $(systemctl show $u -p MemoryCurrent --value)"; done
ps -eo rss,comm --sort=-rss | head -n 16 | sed 's/^/ps /'
'''
arms={n:Arm(n) for n in ("base","new")}
results={n:[] for n in arms}
# provision boot each arm (first boot: ca-trust regen + cloud-init), inject into new
for name,arm in arms.items():
    r=arm.boot("provision"); print(name,arm.wait_running(),flush=True)
    if name=="new":
        inj=ssh("sudo -n tee /etc/systemd/system/cloud-init.service >/dev/null && sudo -n systemctl disable nfs-client.target gssproxy.service 2>&1; sudo -n systemctl daemon-reload; systemctl show cloud-init.service -p Before --value",stdin=UNIT)
        print("inject:",inj.stdout,inj.stderr,flush=True)
    results[name].append(r); arm.poweroff()
for i in range(1,6):
    for name,arm in arms.items():
        r=arm.boot(f"boot{i}"); r["analyze"]=arm.wait_running()
        p=ssh("bash -s",stdin=PROBE,timeout=120); r["probe"]=p.stdout
        print(name,p.stdout,flush=True)
        results[name].append(r); arm.poweroff()
for name in arms:
    boots=[r for r in results[name] if r["tag"].startswith("boot")]
    print(name,"median banner",statistics.median(r["banner_s"] for r in boots),"median ssh",statistics.median(r["ssh_s"] for r in boots))
(ROOT/"results.json").write_text(json.dumps(results,indent=1))
print("written",ROOT/"results.json")
