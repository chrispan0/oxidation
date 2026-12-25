#!/usr/bin/env python3
"""QEMU proof for the alpha web-UI LAN opt-in (docs/web-ui-auth-tls.md).

Boots a minimal Oxidation Pure guest (oxidation-init PID 1, guard,
oxidation-web; donor kernel + modules, static musl binaries) three
times under QEMU user networking with tcp/9091 forwarded in:

  default   loopback bind + guard allow_tcp=22
            -> external access must be blocked
  lan       --bind 0.0.0.0:9091 --allow-lan + token +
            guard allow_tcp=22,9091 web_sources=10.0.2.0/24
            -> /healthz 200, no token 401, wrong token 401,
               correct token 200
  wrong-lan same LAN bind, guard web_sources=192.168.99.0/24
            -> external access must be blocked by the guard

Plus host-side refusal checks: LAN bind without --allow-lan and
without a token both exit non-zero before serving.

Usage: scripts/web-lan-qemu-proof.py
Env: OX_WEB_LAN_KERNEL_DIR  donor dir holding lib/modules/<kver>/
                            (default ~/.cache/oxidation-kernel-donor/extract)
     OX_WEB_LAN_PORT        host forward port (default 19091)
     OX_WEB_LAN_SKIP_BUILD=1  reuse target musl debug binaries
Exits non-zero if any proof step fails. Serial logs land in
output/web-lan-proof/<boot>.serial.log.
"""
import gzip
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pure_serial_markers import marker_seen  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "output", "web-lan-proof")
PORT = os.environ.get("OX_WEB_LAN_PORT", "19091")
TOKEN = "web-lan-proof-token-0123456789abcdef"
MODULES = [
    "kernel/net/netfilter/nfnetlink.ko.xz",
    "kernel/net/ipv4/netfilter/nf_defrag_ipv4.ko.xz",
    "kernel/net/ipv6/netfilter/nf_defrag_ipv6.ko.xz",
    "kernel/net/netfilter/nf_conntrack.ko.xz",
    "kernel/net/netfilter/nf_tables.ko.xz",
    "kernel/net/netfilter/nft_ct.ko.xz",
    "kernel/net/netfilter/nft_limit.ko.xz",
    "kernel/net/netfilter/nf_conncount.ko.xz",
    "kernel/net/netfilter/nft_connlimit.ko.xz",
    "kernel/net/netfilter/nfnetlink_log.ko.xz",
    "kernel/net/netfilter/nf_log_syslog.ko.xz",
    "kernel/net/netfilter/nft_log.ko.xz",
    "kernel/net/ipv4/netfilter/nf_reject_ipv4.ko.xz",
    "kernel/net/ipv6/netfilter/nf_reject_ipv6.ko.xz",
    "kernel/net/netfilter/nft_reject.ko.xz",
    "kernel/net/netfilter/nft_reject_inet.ko.xz",
    "kernel/net/core/failover.ko.xz",
    "kernel/drivers/net/net_failover.ko.xz",
    "kernel/drivers/net/virtio_net.ko.xz",
]


def run(cmd, **kw):
    print("+", " ".join(cmd))
    return subprocess.run(cmd, cwd=ROOT, **kw)


def build_binaries():
    if os.environ.get("OX_WEB_LAN_SKIP_BUILD") == "1":
        return
    result = run(
        ["nice", "-n", "15", "cargo", "build", "-j", "4",
         "--target", "x86_64-unknown-linux-musl",
         "-p", "oxidation-init", "-p", "oxidation-web",
         "-p", "oxidation-guard"])
    if result.returncode != 0:
        sys.exit("musl build failed")


def kernel_dir():
    donor = os.environ.get(
        "OX_WEB_LAN_KERNEL_DIR",
        os.path.expanduser("~/.cache/oxidation-kernel-donor/extract"))
    modules = os.path.join(donor, "lib", "modules")
    versions = sorted(os.listdir(modules)) if os.path.isdir(modules) else []
    for version in versions:
        path = os.path.join(modules, version)
        if os.path.isfile(os.path.join(path, "vmlinuz")):
            return path
    sys.exit(f"no donor kernel under {modules}; run "
             "scripts/pure-fetch-kernel-donor.sh first")


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)
    os.chmod(path, mode)


def assemble(name, kdir, web_args, guard_conf):
    rootfs = os.path.join(OUT, name, "rootfs")
    shutil.rmtree(os.path.join(OUT, name), ignore_errors=True)
    for sub in ("bin", "etc/oxidation", "lib/modules", "proc", "sys",
                "dev", "run", "tmp", "var/lib/oxidation", "var/log",
                "root", "home"):
        os.makedirs(os.path.join(rootfs, sub), exist_ok=True)
    os.chmod(os.path.join(rootfs, "tmp"), 0o1777)
    bindir = os.path.join(
        ROOT, "target", "x86_64-unknown-linux-musl", "debug")
    shutil.copy(os.path.join(bindir, "oxidation-init"),
                os.path.join(rootfs, "init"))
    os.chmod(os.path.join(rootfs, "init"), 0o755)
    for binary in ("oxidation-init", "oxidation-web", "oxidation-guard"):
        dest = os.path.join(rootfs, "bin", binary)
        shutil.copy(os.path.join(bindir, binary), dest)
        os.chmod(dest, 0o755)
    os.link(os.path.join(rootfs, "init"), os.path.join(rootfs, "bin", "oxsh"))
    module_lines = []
    for module in MODULES:
        base = os.path.basename(module)[:-3]  # strip .xz
        with open(os.path.join(kdir, module), "rb") as src:
            data = __import__("lzma").decompress(src.read())
        with open(os.path.join(rootfs, "lib", "modules", base), "wb") as dst:
            dst.write(data)
        module_lines.append(f"module=/lib/modules/{base}")
    write(os.path.join(rootfs, "etc", "passwd"),
          "root:x:0:0:root:/root:/bin/oxsh\n"
          "oxidation:x:1000:1000:Oxidation admin:/var/home/oxidation:/bin/oxsh\n"
          "nobody:x:65534:65534:nobody:/nonexistent:/bin/oxsh\n")
    write(os.path.join(rootfs, "etc", "group"),
          "root:x:0:\noxidation:x:1000:\nnogroup:x:65534:\n")
    write(os.path.join(rootfs, "etc", "shadow"),
          "root:!:20000:0:99999:7:::\noxidation:!:20000:0:99999:7:::\n", 0o600)
    write(os.path.join(rootfs, "etc", "hostname"), "oxidation\n")
    write(os.path.join(rootfs, "etc", "os-release"),
          'NAME="Oxidation Pure"\nID=oxidation-pure\n'
          'PRETTY_NAME="Oxidation Pure (web-lan proof)"\n')
    write(os.path.join(rootfs, "var", "lib", "oxidation", "web-token"),
          TOKEN + "\n", 0o600)
    pure_conf = "\n".join([
        "hostname=oxidation",
        "ip_mode=static",
        "static_addr=10.0.2.15/24",
        "gateway=10.0.2.2",
        "dns=10.0.2.3",
        "shell=/bin/oxsh",
        "console=/dev/console",
        "getty=false",
        "var_device=none",
        "guard=on",
        "firstboot=off",
        "firstboot_wizard=off",
        "admin_user=oxidation",
        "admin_uid=1000",
        "admin_gid=1000",
        "devmgr=off",
        "module_dir=/lib/modules",
        "switch_root=off",
        "selinux=off",
        *module_lines,
        f"service=web:/bin/oxidation-web {web_args} "
        "--token-file /var/lib/oxidation/web-token --drop-to-user nobody",
        "",
    ])
    write(os.path.join(rootfs, "etc", "oxidation", "pure.conf"), pure_conf)
    write(os.path.join(rootfs, "etc", "oxidation", "guard.conf"), guard_conf)
    # Pack initramfs (newc, root-owned via fakeroot-free cpio: the
    # kernel only needs uid 0 entries, cpio records our uid; use
    # --owner 0:0).
    initramfs = os.path.join(OUT, name, "initramfs.cpio.zst")
    listing = subprocess.run(
        ["find", ".", "-print0"], cwd=rootfs, capture_output=True, check=True)
    cpio = subprocess.run(
        ["cpio", "--null", "--create", "--format=newc", "--reproducible",
         "--owner", "0:0", "--quiet"],
        cwd=rootfs, input=listing.stdout, capture_output=True, check=True)
    with gzip.open(initramfs, "wb") as handle:
        handle.write(cpio.stdout)
    return initramfs


def http(path, token=None, timeout=4):
    request = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode(errors="replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")
    except OSError:
        return None, ""


def boot(name, kdir, initramfs):
    serial_log = os.path.join(OUT, f"{name}.serial.log")
    accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
    cmd = [
        "qemu-system-x86_64", "-machine", f"accel={accel}",
        "-cpu", "host" if accel == "kvm" else "qemu64",
        "-m", "512", "-smp", "2", "-display", "none", "-monitor", "none",
        "-serial", f"file:{serial_log}",
        "-kernel", os.path.join(kdir, "vmlinuz"),
        "-initrd", initramfs,
        "-append", "console=ttyS0,115200 panic=-1 quiet",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{PORT}-:9091",
        "-device", "virtio-net-pci,netdev=net0", "-no-reboot",
    ]
    print(f"== boot {name} ({accel}) ==")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    deadline = time.monotonic() + 90
    ready = False
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        try:
            with open(serial_log, errors="replace") as handle:
                if marker_seen(handle.read(), "OXIDATION_GUARD_OK"):
                    ready = True
                    break
        except FileNotFoundError:
            pass
        time.sleep(0.5)
    if not ready:
        proc.kill()
        print(open(serial_log, errors="replace").read()[-4000:])
        sys.exit(f"{name}: guest never applied the guard")
    time.sleep(2)  # network + web service settle
    return proc, serial_log


def expect_blocked(name):
    for attempt in range(3):
        code, _ = http("/api/status", token=TOKEN)
        if code is not None:
            return f"{name}: external access NOT blocked (HTTP {code})"
        time.sleep(1)
    print(f"{name}: external access blocked OK")
    return None


def main():
    os.makedirs(OUT, exist_ok=True)
    build_binaries()
    kdir = kernel_dir()
    failures = []

    # Host-side refusals (same binary the guest runs).
    web = os.path.join(ROOT, "target", "x86_64-unknown-linux-musl",
                       "debug", "oxidation-web")
    token_file = os.path.join(OUT, "host-token")
    write(token_file, TOKEN + "\n", 0o600)
    for label, args, needle in [
        ("no-allow-lan", ["--bind", "0.0.0.0:19092",
                          "--token-file", token_file], "--allow-lan"),
        ("no-token", ["--bind", "0.0.0.0:19092", "--allow-lan"],
         "unauthenticated"),
    ]:
        result = subprocess.run([web, *args], capture_output=True,
                                text=True, timeout=10)
        if result.returncode == 0 or needle not in result.stderr:
            failures.append(f"host refusal {label}: rc={result.returncode} "
                            f"stderr={result.stderr.strip()}")
        else:
            print(f"host refusal {label}: OK ({needle})")

    boots = [
        ("default", "--bind 127.0.0.1:9091",
         "allow_tcp=22\nweb_sources=\nweb_rate=120\ndhcp_client=on\n"
         "icmp=on\nforward=drop\nssh_rate=10\nlog_drops=on\n"),
        ("lan", "--bind 0.0.0.0:9091 --allow-lan",
         "allow_tcp=22,9091\nweb_sources=10.0.2.0/24\nweb_rate=120\n"
         "dhcp_client=on\nicmp=on\nforward=drop\nssh_rate=10\nlog_drops=on\n"),
        ("wrong-lan", "--bind 0.0.0.0:9091 --allow-lan",
         "allow_tcp=22,9091\nweb_sources=192.168.99.0/24\nweb_rate=120\n"
         "dhcp_client=on\nicmp=on\nforward=drop\nssh_rate=10\nlog_drops=on\n"),
    ]
    for name, web_args, guard_conf in boots:
        initramfs = assemble(name, kdir, web_args, guard_conf)
        proc, serial_log = boot(name, kdir, initramfs)
        try:
            if name == "lan":
                checks = [
                    ("healthz open", http("/healthz"), 200),
                    ("no token", http("/api/status"), 401),
                    ("wrong token",
                     http("/api/status", token="wrong-token-0123456789"), 401),
                    ("correct token", http("/api/status", token=TOKEN), 200),
                    ("dashboard no token", http("/"), 401),
                ]
                for label, (code, body), want in checks:
                    status = "OK" if code == want else "FAIL"
                    print(f"lan {label}: HTTP {code} (want {want}) {status}")
                    if code != want:
                        failures.append(f"lan {label}: HTTP {code} != {want}")
                code, body = http("/api/status", token=TOKEN)
                if '"hostname"' not in body:
                    failures.append(f"lan status body missing hostname: {body}")
            else:
                failure = expect_blocked(name)
                if failure:
                    failures.append(failure)
            with open(serial_log, errors="replace") as handle:
                serial = handle.read()
            if name == "lan" and not marker_seen(
                    serial, "plain HTTP on LAN"):
                failures.append("lan: cleartext warning missing in serial log")
        finally:
            proc.kill()
            proc.wait(timeout=10)
    if failures:
        print("FAIL:")
        for failure in failures:
            print(" -", failure)
        return 1
    print("PASS: web LAN opt-in QEMU proof "
          "(default blocked, LAN token-gated, wrong-LAN guard-blocked)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
