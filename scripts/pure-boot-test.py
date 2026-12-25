#!/usr/bin/env python3
"""Boot the Oxidation Pure milestone-1 bundle in QEMU and prove:
kernel -> oxidation-init PID 1 -> services -> console login/shell,
plus external SSH (russh, key-only) and web UI reachability through
QEMU user networking, then a clean poweroff from the console shell.

Usage: scripts/pure-boot-test.py [output/pure]
Env:   OX_PURE_IP=dhcp|static   (default dhcp, static fallback in image)
       OX_PURE_MEM=512          MiB of guest RAM
       OX_PURE_SSH_PORT=12223, OX_PURE_WEB_PORT=19092
The serial log is written to <bundle>/serial.log and echoed.
Exits non-zero if any proof step fails. No KVM assumption: uses
-accel kvm when /dev/kvm is writable, else TCG emulation.
"""
import os
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pure_serial_markers import marker_seen  # noqa: E402

BUNDLE = sys.argv[1] if len(sys.argv) > 1 else "output/pure"
IP_MODE = os.environ.get("OX_PURE_IP", "dhcp")
MEM = os.environ.get("OX_PURE_MEM", "512")
SSH_PORT = os.environ.get("OX_PURE_SSH_PORT", "12223")
WEB_PORT = os.environ.get("OX_PURE_WEB_PORT", "19092")
SERIAL_SOCK = os.path.join(BUNDLE, "serial.sock")
SERIAL_LOG = os.path.join(BUNDLE, "serial.log")


def main() -> int:
    for name in ("vmlinuz", "initramfs.cpio.zst"):
        if not os.path.isfile(os.path.join(BUNDLE, name)):
            print(f"missing {BUNDLE}/{name}; run scripts/pure-build-vm.sh first")
            return 2
    try:
        os.unlink(SERIAL_SOCK)
    except FileNotFoundError:
        pass

    accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
    cmd = [
        "qemu-system-x86_64",
        "-machine", f"accel={accel}",
        "-cpu", "host" if accel == "kvm" else "qemu64",
        "-m", MEM,
        "-smp", "2",
        "-display", "none",
        "-monitor", "none",
        "-serial", f"unix:{SERIAL_SOCK},server,nowait",
        "-kernel", os.path.join(BUNDLE, "vmlinuz"),
        "-initrd", os.path.join(BUNDLE, "initramfs.cpio.zst"),
        "-append",
        f"console=ttyS0,115200 ox.ip={IP_MODE} panic=-1 quiet",
        "-netdev",
        f"user,id=net0,hostfwd=tcp::{SSH_PORT}-:22,"
        f"hostfwd=tcp::{WEB_PORT}-:9091",
        "-device", "virtio-net-pci,netdev=net0",
        "-no-reboot",
    ]
    print("qemu:", " ".join(cmd))
    start = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)

    log = open(SERIAL_LOG, "wb")
    transcript = bytearray()
    timings = {}

    def connect_serial() -> socket.socket:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.connect(SERIAL_SOCK)
                sock.settimeout(0.5)
                return sock
            except OSError:
                time.sleep(0.1)
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"qemu exited rc={proc.returncode}: {out}")
        raise TimeoutError("serial socket never appeared")

    sock = connect_serial()

    def pump_until(marker: bytes, timeout: float, label: str) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if marker_seen(transcript, marker):
                timings[label] = time.monotonic() - start
                print(f"[{timings[label]:6.2f}s] saw {marker.decode()!r}")
                return True
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                if proc.poll() is not None:
                    break
                continue
            if not chunk:
                break
            transcript.extend(chunk)
            log.write(chunk)
            log.flush()
            sys.stdout.write(chunk.decode(errors="replace"))
            sys.stdout.flush()
        print(f"TIMEOUT waiting for {marker!r} ({label})")
        return False

    def send(line: str) -> None:
        sock.sendall(line.encode() + b"\n")
        time.sleep(0.3)

    ok = True
    ok &= pump_until(b"Oxidation Pure host PID 1", 60, "kernel_to_pid1")
    ok &= pump_until(b"OXIDATION_PURE_READY", 60, "pid1_ready")
    # Guard + firstboot contract: default-deny applied before
    # networking, host key generated at first boot (never baked),
    # ephemeral var on this direct-kernel boot.
    for marker in (b"OXIDATION_GUARD_OK", b"OXIDATION_FIRSTBOOT_OK",
                   b"host_key=generated", b"console=password",
                   b"OXIDATION_PURE_DEVMGR", b"OXIDATION_PURE_SELINUX",
                   b"OXIDATION_PURE_VAR_EPHEMERAL"):
        if not marker_seen(transcript, marker):
            print(f"missing boot marker {marker!r}")
            ok = False
    ok &= pump_until(b"oxidation login:", 30, "login_prompt")
    if ok:
        # Passwordless root is dead: root and a wrong admin
        # password must both be rejected before the real login.
        send("root")
        ok &= pump_until(b"Password:", 15, "root_password_prompt")
        send("root")
        ok &= pump_until(b"Login incorrect", 30, "root_rejected")
        ok &= pump_until(b"oxidation login:", 15, "login_prompt_again")
        pw_file = os.path.join(BUNDLE, "proof-console-password")
        with open(pw_file) as handle:
            console_password = handle.read().strip()
        send("oxidation")
        ok &= pump_until(b"Password:", 15, "admin_password_prompt")
        send("wrong-password")
        ok &= pump_until(b"Login incorrect", 30, "wrong_password_rejected")
        ok &= pump_until(b"oxidation login:", 15, "login_prompt_third")
        send("oxidation")
        ok &= pump_until(b"Password:", 15, "admin_password_prompt_2")
        send(console_password)
        ok &= pump_until(b"Welcome, oxidation.", 15, "shell")
        # Login shell is brush as /bin/sh (not oxsh): $SHELL and
        # the /bin/sh symlink say so, POSIX scripts run, the
        # shipped conformance gate passes in-VM, and uutils
        # coreutils applets (cp/mv/rm/df included) work.
        for command, marker in [
            ("echo OX_SHELL:$SHELL", b"OX_SHELL:/bin/sh"),
            ("ls -l /bin/sh", b"brush"),
            ("id", b"uid=1000"),
            ("cat /etc/os-release", b"Oxidation Pure"),
            ("cat /run/oxidation/ready", b"root=initramfs"),
            ("cat /proc/meminfo", b"MemTotal:"),
            ("printf '#!/bin/sh\\necho script-ok-$((6*7))\\n' > /tmp/proof.sh; chmod +x /tmp/proof.sh; /tmp/proof.sh", b"script-ok-42"),
            ("sh /etc/oxidation/brush-sh-conformance.sh /bin/sh", b"brush sh conformance: PASS"),
            ("mkdir -p /tmp/cu; echo hello-coreutils > /tmp/cu/a; cp /tmp/cu/a /tmp/cu/b; mv /tmp/cu/b /tmp/cu/c; cat /tmp/cu/c", b"hello-coreutils"),
            ("df -P /tmp", b"Filesystem"),
            ("rm -rf /tmp/cu; test ! -e /tmp/cu && echo rm-ok", b"rm-ok"),
            # Alpha tools in-VM (docs/pure-tools.md): conformance
            # gate plus a find|grep|sed|awk|tar pipeline.
            ("sh /etc/oxidation/pure-tools-conformance.sh /bin", b"pure tools conformance: PASS"),
            ("mkdir -p /tmp/tools; echo hello-tools > /tmp/tools/a.txt; find /tmp/tools -name '*.txt' | xargs grep -l hello | sed 's|.*/||' | awk '{print \"tool-\" $1}'", b"tool-a.txt"),
            ("tar -czf /tmp/tools.tgz /tmp/tools/a.txt; tar -tzf /tmp/tools.tgz", b"a.txt"),
        ]:
            send(command)
            ok &= pump_until(marker, 15, f"cmd_{command.split()[0]}")

    if ok:
        # External checks through QEMU user networking.
        key = os.path.join(BUNDLE, "proof-key")
        if os.path.isfile(key):
            for attempt in range(10):
                result = subprocess.run(
                    ["ssh", "-i", key, "-p", SSH_PORT,
                     "-o", "StrictHostKeyChecking=no",
                     "-o", "UserKnownHostsFile=/dev/null",
                     "-o", "ConnectTimeout=5",
                     "oxidation@127.0.0.1",
                     "echo ssh-shell:$SHELL; cat /etc/os-release"],
                    capture_output=True, text=True, timeout=30)
                if result.returncode == 0 and "ssh-shell:/bin/sh" in result.stdout and "Oxidation Pure" in result.stdout:
                    timings["ssh"] = time.monotonic() - start
                    print(f"[{timings['ssh']:6.2f}s] SSH exec OK: "
                          f"{result.stdout.strip()}")
                    break
                time.sleep(1)
            else:
                print("SSH FAILED:", result.stdout, result.stderr)
                ok = False
        else:
            print("no proof-key in bundle; skipping external SSH check")

        # Web UI binds loopback and the guard is default-deny:
        # external access must fail. SSH above proves the one
        # allowed inbound path (plus DHCP, which got the lease).
        result = subprocess.run(
            ["curl", "-sS", "-m", "5", "-o", "/dev/null",
             "-w", "%{http_code}", f"http://127.0.0.1:{WEB_PORT}/"],
            capture_output=True, text=True, timeout=30)
        print(f"web UI external probe rc={result.returncode} "
              f"status={result.stdout.strip()} (must be blocked)")
        if result.returncode == 0:
            print("FAIL: web UI reachable externally despite guard")
            ok = False

    if ok:
        send("poweroff")
        try:
            proc.wait(timeout=30)
            timings["poweroff"] = time.monotonic() - start
            print(f"[{timings['poweroff']:6.2f}s] qemu exited "
                  f"rc={proc.returncode} after console poweroff")
        except subprocess.TimeoutExpired:
            print("poweroff did not stop qemu in 30s")
            ok = False
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    # Drain any final serial output.
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            log.write(chunk)
            sys.stdout.write(chunk.decode(errors="replace"))
    except OSError:
        pass
    log.close()

    print("\n== timings (seconds from qemu start) ==")
    for label, value in timings.items():
        print(f"{label}: {value:.2f}")
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
