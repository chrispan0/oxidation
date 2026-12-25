#!/bin/bash
# Oxidation Pure alpha QEMU proof: minimal initramfs (busybox + youki +
# OCI bundle), host kernel, no systemd. Rootful and rootless runs inside
# the VM, seccomp deny profile vs none. Markers: OXQEMU_*.
set -eu
cd "$(dirname "$0")"
rm -rf qemu-root; mkdir -p qemu-root
cp -a bundle/rootfs/. qemu-root/
mkdir -p qemu-root/{proc,sys,dev,run,tmp,bundle,root}
cp -a bundle/rootfs qemu-root/bundle/rootfs
cp bin/youki qemu-root/youki
# Pure-recipe build (v2,seccomp; no systemd, no cgroupsv2_devices) + glibc libs
mkdir -p qemu-root/lib64
cp ox-youki-pure/youki-pure qemu-root/youki-pure
cp ox-youki-pure/lib64/* qemu-root/lib64/
# configs: rootful-deny, rootful-none, rootless-deny (single-id mapping,
# no newuidmap helper needed for mapping own uid)
python3 - <<'PY'
import json, copy
base = json.load(open("bundle/config.json"))
INNER = ("id; grep -E '^(Seccomp|NoNewPrivs):' /proc/self/status; "
         "unshare -U true; echo unshare_user_exit=$?; echo OXQEMU_CONTAINER_OK")
DENY = {"defaultAction": "SCMP_ACT_ALLOW",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{"names": ["unshare", "keyctl", "bpf", "mount", "reboot",
                                "init_module", "kexec_load", "perf_event_open"],
                      "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]}
def make(name, rootless, seccomp):
    cfg = copy.deepcopy(base)
    cfg["process"]["terminal"] = False
    cfg["process"]["args"] = ["/bin/sh", "-c", INNER]
    cfg["linux"]["namespaces"] = [{"type": t} for t in
                                  ("pid", "network", "ipc", "uts", "mount")]
    for m in cfg["mounts"]:
        if m["destination"] == "/dev/pts":
            m["options"] = [o for o in m.get("options", []) if not o.startswith("gid=")]
    cfg["mounts"] = [m for m in cfg["mounts"] if m["destination"] != "/sys/fs/cgroup"]
    cfg["linux"].pop("uidMappings", None); cfg["linux"].pop("gidMappings", None)
    cfg["linux"]["cgroupsPath"] = "/oxproof"
    if rootless:
        cfg["linux"]["cgroupsPath"] = "/oxuser/oxproof"
        cfg["linux"]["namespaces"].append({"type": "user"})
        cfg["linux"].setdefault("resources", {})["devices"] = [{"allow": True, "access": "rwm"}]
        cfg["linux"]["uidMappings"] = [{"containerID": 0, "hostID": 1000, "size": 1}]
        cfg["linux"]["gidMappings"] = [{"containerID": 0, "hostID": 1000, "size": 1}]
    if seccomp:
        cfg["linux"]["seccomp"] = DENY
    else:
        cfg["linux"].pop("seccomp", None)
    json.dump(cfg, open(f"qemu-root/bundle/config-{name}.json", "w"))
make("rootful-deny", False, True)
make("rootful-none", False, False)
make("rootless-deny", True, True)
PY
cat > qemu-root/init <<'INIT'
#!/bin/sh
mount -t proc proc /proc; mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null; mount -t tmpfs tmp /run; mount -t tmpfs tmp /tmp
mkdir -p /sys/fs/cgroup; mount -t cgroup2 cgroup /sys/fs/cgroup 2>/dev/null
echo "OXQEMU_BOOT kernel=$(uname -r) uid=$(id -u)"
adduser -D -u 1000 oxuser 2>/dev/null; chown -R 1000:1000 /bundle /run
mount --make-rprivate / 2>/dev/null
mkdir -p /mnt; mount -t tmpfs tmp /mnt; cp -a /bundle/rootfs /mnt/rootfs; chown -R 1000:1000 /mnt/rootfs
for f in /bundle/config-*.json; do sed -i 's#"path": "rootfs"#"path": "/mnt/rootfs"#' $f; done
mkdir -p /sys/fs/cgroup/oxuser; chown -R 1000:1000 /sys/fs/cgroup/oxuser
echo +cpu +memory +pids > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
echo +cpu +memory +pids > /sys/fs/cgroup/oxuser/cgroup.subtree_control 2>/dev/null
mkdir -p /sys/fs/cgroup/oxuser/session; chown -R 1000:1000 /sys/fs/cgroup/oxuser; true
for t in rootful-deny rootful-none; do
  cp /bundle/config-$t.json /bundle/config.json
  echo "OXQEMU_RUN $t"
  /youki --root /run/youki run --no-pivot --bundle /bundle ox-$t; echo "OXQEMU_EXIT $t $?"
done
cp /bundle/config-rootless-deny.json /bundle/config.json; chown 1000:1000 /bundle/config.json
echo "OXQEMU_RUN rootless-deny"
sh -c 'echo $$ > /sys/fs/cgroup/oxuser/session/cgroup.procs; exec su oxuser -c "/youki-pure --root /run/youki-user run --no-pivot --bundle /bundle ox-rootless"'; echo "OXQEMU_EXIT rootless-deny $?"
echo OXQEMU_DONE
poweroff -f
INIT
chmod +x qemu-root/init qemu-root/youki qemu-root/youki-pure qemu-root/lib64/*
(cd qemu-root && find . | cpio -o -H newc 2>/dev/null | gzip > ../qemu-initramfs.gz)
ls -lh qemu-initramfs.gz
timeout 90 qemu-system-x86_64 -m 1024 -smp 2 -nographic -no-reboot \
  -kernel /boot/vmlinuz-6.19.14-108.fc42.x86_64 -initrd qemu-initramfs.gz \
  -append "console=ttyS0 panic=-1 quiet" 2>&1 | grep -E "OXQEMU|uid=|Seccomp|unshare|ERROR|error" || true
