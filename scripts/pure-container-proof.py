#!/usr/bin/env python3
"""Oxidation Pure alpha container proof harness (staging, not shipped runtime).

Runs a low-level OCI runtime (youki by default) directly against a bundle,
with/without a seccomp profile, rootless and rootful, and prints markers
that a human or CI can assert on. It never touches the host network or
storage outside the bundle directory it is pointed at.

Discriminator syscall: unshare(CLONE_NEWUSER). Creating a user namespace
needs no capability, so if it fails with EPERM inside the container while
Seccomp:2 is reported, the filter -- not capabilities -- blocked it.
"""
import argparse, copy, json, os, subprocess, sys, time

INNER = (
    "id; grep -E '^(Seccomp|Seccomp_filters|NoNewPrivs|CapEff):' /proc/self/status; "
    "echo allowed_syscall_test; cat /proc/self/comm; "
    "unshare -U true; echo unshare_user_exit=$?; "
    "unshare -n true; echo unshare_net_exit=$?; "
    "mount -t tmpfs none /tmp; echo mount_exit=$?; "
    "hostname oxidation-proof; echo sethostname_exit=$?"
)

DENY_PROFILE = {
    "defaultAction": "SCMP_ACT_ALLOW",
    "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"],
    "syscalls": [{
        "names": ["unshare", "keyctl", "bpf", "mount", "umount2", "reboot",
                  "init_module", "finit_module", "delete_module", "kexec_load",
                  "kexec_file_load", "perf_event_open", "ptrace", "swapon",
                  "swapoff", "pivot_root", "open_by_handle_at", "clock_settime",
                  "settimeofday", "adjtimex", "iopl", "ioperm", "quotactl",
                  "nfsservctl", "acct", "sethostname", "setdomainname"],
        "action": "SCMP_ACT_ERRNO",
        "errnoRet": 1,
    }],
}


def build_config(base, mode, seccomp, netns_path=None, rootfs_readonly=True):
    cfg = copy.deepcopy(base)
    cfg["process"]["terminal"] = False
    cfg["process"]["args"] = ["/bin/sh", "-c", INNER]
    cfg["process"]["noNewPrivileges"] = True
    cfg["root"]["readonly"] = rootfs_readonly
    ns = [n for n in cfg["linux"]["namespaces"] if n["type"] not in ("user", "network")]
    if netns_path:
        ns.append({"type": "network", "path": netns_path})
    else:
        ns.append({"type": "network"})
    if mode == "rootless":
        ns.append({"type": "user"})
        cfg["linux"]["uidMappings"] = [
            {"containerID": 0, "hostID": os.getuid(), "size": 1},
            {"containerID": 1, "hostID": 524288, "size": 65536},
        ]
        cfg["linux"]["gidMappings"] = [
            {"containerID": 0, "hostID": os.getgid(), "size": 1},
            {"containerID": 1, "hostID": 524288, "size": 65536},
        ]
    cfg["linux"]["namespaces"] = ns
    if seccomp == "deny":
        cfg["linux"]["seccomp"] = DENY_PROFILE
    elif seccomp == "default":
        with open("/usr/share/containers/seccomp.json") as f:
            cfg["linux"]["seccomp"] = json.load(f)
    else:
        cfg["linux"].pop("seccomp", None)
    return cfg


def run_one(runtime, bundle, mode, seccomp, sudo=False):
    name = f"oxproof-{mode}-{seccomp}-{int(time.time())}"
    cmd = (["sudo", "-n"] if sudo else []) + [runtime, "run", "--bundle", bundle, name]
    t0 = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    dt = time.time() - t0
    print(f"=== mode={mode} seccomp={seccomp} sudo={sudo} exit={p.returncode} wall={dt:.3f}s ===")
    print(p.stdout, end="")
    if p.stderr.strip():
        print("[stderr]", p.stderr.strip()[:2000])
    # best-effort cleanup of runtime state
    subprocess.run((["sudo", "-n"] if sudo else []) + [runtime, "delete", "--force", name],
                   capture_output=True, timeout=30)
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", required=True)
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--modes", default="rootless,rootful")
    ap.add_argument("--seccomp", default="none,deny,default")
    a = ap.parse_args()
    with open(os.path.join(a.bundle, "config.json")) as f:
        base = json.load(f)
    for mode in a.modes.split(","):
        for sec in a.seccomp.split(","):
            cfg = build_config(base, mode, sec)
            with open(os.path.join(a.bundle, "config.json"), "w") as f:
                json.dump(cfg, f, indent=1)
            run_one(a.runtime, a.bundle, mode, sec, sudo=(mode == "rootful"))
    with open(os.path.join(a.bundle, "config.json"), "w") as f:
        json.dump(base, f, indent=1)


if __name__ == "__main__":
    sys.exit(main())
