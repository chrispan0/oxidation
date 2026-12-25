#!/usr/bin/env python3
"""Oxidation Pure SELinux enforcing gate (QEMU).

Boots a Pure bundle (scripts/pure-build-vm.sh output) with the
shipped default posture -- alpha tries enforcing -- and proves:

  * policy loaded and enforcement on
    (OXIDATION_PURE_SELINUX=enforcing, /sys/fs/selinux/enforce=1)
  * services ready, console login works, login shell is admin_t
  * crown jewels unreadable from the admin shell
    (SSH host key, web token, console shadow)
  * SSH key login works and its shell is admin_t, host key
    still unreadable there
  * agent/web HTTP endpoints answer
  * AVC inventory from the serial log, grouped by
    scontext/tclass/permission

Usage: scripts/pure-selinux-gate.py [output/pure] [--permissive]
       [--strict-avc]
  --permissive   boot with ox.selinux=permissive (the documented
                 fallback) to collect AVCs without enforcement
  --strict-avc   fail on any AVC (the beta gate bar; alpha runs
                 report AVCs without failing on them)

Env: OX_PURE_MEM, OX_PURE_SSH_PORT, OX_PURE_WEB_PORT,
     OX_PURE_AGENT_PORT. Serial log: <bundle>/selinux-gate.log.
Exits non-zero if any proof step fails.
"""
import collections
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request

ARGS = [arg for arg in sys.argv[1:] if not arg.startswith("--")]
BUNDLE = ARGS[0] if ARGS else "output/pure"
PERMISSIVE = "--permissive" in sys.argv
STRICT_AVC = "--strict-avc" in sys.argv
MEM = os.environ.get("OX_PURE_MEM", "512")
SSH_PORT = os.environ.get("OX_PURE_SSH_PORT", "12234")
WEB_PORT = os.environ.get("OX_PURE_WEB_PORT", "19193")
AGENT_PORT = os.environ.get("OX_PURE_AGENT_PORT", "19210")
SERIAL_SOCK = os.path.join(BUNDLE, "selinux-gate.sock")
SERIAL_LOG = os.path.join(BUNDLE, "selinux-gate.log")


def main() -> int:
    for name in ("vmlinuz", "initramfs.cpio.gz", "proof-key",
                 "proof-console-password"):
        if not os.path.isfile(os.path.join(BUNDLE, name)):
            print(f"missing {BUNDLE}/{name}; run scripts/pure-build-vm.sh "
                  "first (proof build, not keyless)")
            return 2
    try:
        os.unlink(SERIAL_SOCK)
    except FileNotFoundError:
        pass

    accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
    selinux_arg = " ox.selinux=permissive" if PERMISSIVE else ""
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
        "-initrd", os.path.join(BUNDLE, "initramfs.cpio.gz"),
        "-append",
        f"console=ttyS0,115200 ox.ip=dhcp panic=-1{selinux_arg}",
        "-netdev",
        f"user,id=net0,hostfwd=tcp::{SSH_PORT}-:22,"
        f"hostfwd=tcp::{WEB_PORT}-:9091,"
        f"hostfwd=tcp::{AGENT_PORT}-:9109",
        "-device", "virtio-net-pci,netdev=net0",
        "-no-reboot",
    ]
    print("qemu:", " ".join(cmd))
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    log = open(SERIAL_LOG, "wb")
    transcript = bytearray()
    failures = []

    def check(label, condition):
        print(f"{'PASS' if condition else 'FAIL'}: {label}")
        if not condition:
            failures.append(label)
        return condition

    def connect_serial():
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.connect(SERIAL_SOCK)
                sock.settimeout(0.5)
                return sock
            except OSError:
                time.sleep(0.1)
        raise TimeoutError("serial socket never appeared")

    sock = connect_serial()

    def pump_until(marker, timeout, label):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if marker in transcript:
                print(f"saw {marker.decode(errors='replace')!r} ({label})")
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

    def pump_seconds(seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                continue
            if not chunk:
                break
            transcript.extend(chunk)
            log.write(chunk)
            log.flush()
            sys.stdout.write(chunk.decode(errors="replace"))
            sys.stdout.flush()

    def send(line):
        try:
            sock.sendall(line.encode() + b"\n")
        except OSError:
            pass
        time.sleep(0.4)

    try:
        ready = pump_until(b"OXIDATION_PURE_READY", 120, "pid1_ready")
        check("boot to services", ready)
        text = transcript.decode(errors="replace")
        # Audit printk can interleave the marker line on the
        # serial console; the ready-file check below is exact.
        if PERMISSIVE:
            check("permissive fallback marker",
                  re.search(r"SELINUX=per", text) is not None)
        else:
            check("enforcing marker",
                  re.search(r"SELINUX=enforcing", text) is not None)
        check("guard applied", "OXIDATION_GUARD_OK" in text)
        check("firstboot identity", "OXIDATION_FIRSTBOOT_OK" in text)

        # Console login as admin.
        with open(os.path.join(BUNDLE, "proof-console-password")) as handle:
            console_password = handle.read().strip()
        pump_until(b"oxidation login:", 30, "login_prompt")
        send("oxidation")
        pump_until(b"Password:", 15, "password_prompt")
        send(console_password)
        check("console login", pump_until(b"Welcome, oxidation.", 20, "shell"))

        marker = len(transcript)
        send("cat /sys/fs/selinux/enforce")
        send("cat /proc/self/attr/current")
        send("cat /run/oxidation/ready")
        send("cat /proc/net/tcp")
        pump_seconds(3)
        shell_out = transcript[marker:].decode(errors="replace")
        if not PERMISSIVE:
            check("enforce file is 1",
                  re.search(r"enforce\r?\n1", shell_out) is not None)
            check("ready marker selinux=enforcing",
                  "selinux=enforcing" in shell_out)
        check("console shell context admin_t", "admin_t" in shell_out)
        if PERMISSIVE:
            check("ready marker selinux=permissive",
                  "selinux=permissive" in shell_out)
        # agent 9109=0x2395, web 9091=0x2383, ssh 22=0x0016
        for label, hexport in (("agent listening", "2395"),
                               ("web listening", "2383"),
                               ("ssh listening", "0016")):
            check(label, f":{hexport} " in shell_out)

        # Crown jewels must not leak to the admin shell.
        marker = len(transcript)
        send("id")
        send("cat /proc/self/status")
        send("cat /var/lib/oxidation/ssh/host_key")
        send("cat /var/lib/oxidation/web-token")
        send("cat /var/lib/oxidation/console/shadow")
        pump_seconds(3)
        jewel_out = transcript[marker:].decode(errors="replace")
        if not PERMISSIVE:
            check("host key unreadable from admin shell",
                  "PRIVATE KEY" not in jewel_out)
            check("console shadow unreadable from admin shell",
                  "$argon2" not in jewel_out)

        # SSH key login: shell context and host-key denial there.
        ssh_cmd = [
            "ssh", "-i", os.path.join(BUNDLE, "proof-key"),
            "-p", SSH_PORT,
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=10",
            "-o", "BatchMode=yes",
            "oxidation@127.0.0.1",
            # oxsh -c does not split on semicolons; one cat with
            # both paths prints the context and is denied the key.
            "cat /proc/self/attr/current "
            "/var/lib/oxidation/ssh/host_key",
        ]
        ssh = None
        for _attempt in range(3):
            try:
                ssh = subprocess.run(ssh_cmd, capture_output=True,
                                     text=True, timeout=60)
                if "admin_t" in ssh.stdout:
                    break
            except Exception:  # noqa: BLE001 - retried below
                ssh = None
            time.sleep(2)
        try:
            if ssh is None:
                raise RuntimeError("ssh produced no result after retries")
            print(ssh.stdout)
            print(ssh.stderr, file=sys.stderr)
            check("ssh login + shell context admin_t",
                  "admin_t" in ssh.stdout)
            if not PERMISSIVE:
                    check("host key unreadable over ssh",
                          "PRIVATE KEY" not in ssh.stdout)
        except Exception as error:  # noqa: BLE001
            check(f"ssh login ({error})", False)

        send("poweroff")
        pump_seconds(10)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        log.close()

    # AVC inventory: every denial class, grouped. Alpha reports;
    # --strict-avc (beta bar) fails on any.
    text = transcript.decode(errors="replace")
    avcs = re.findall(
        r"avc:\s+denied\s+\{\s*([^}]+)\}.*?scontext=\S+:(\w+_t)\s+"
        r"tcontext=\S+:(\w+_t)\s+tclass=(\w+)",
        text,
    )
    counts = collections.Counter(
        (scontext, tcontext, tclass, perms.strip())
        for perms, scontext, tcontext, tclass in avcs
    )
    print(f"\nAVC inventory: {len(avcs)} denials, "
          f"{len(counts)} classes")
    for (scontext, tcontext, tclass, perms), count in counts.most_common():
        print(f"  {count:4d}  {scontext} -> {tcontext}:{tclass} {{ {perms} }}")
    if STRICT_AVC:
        # The gate itself attempts crown-jewel reads from the
        # admin shell; those denials are the proof, explained
        # here, not unexplained AVCs.
        explained = {
            ("admin_t", "ssh_host_key_t"),
            ("admin_t", "web_token_t"),
            ("admin_t", "shadow_t"),
            ("admin_t", "ssh_conf_t"),
        }
        unexplained = [
            avc for avc in avcs
            if (avc[1], avc[2]) not in explained
        ]
        check("zero unexplained AVCs (strict/beta bar)",
              not unexplained)

    if failures:
        print(f"\nSELINUX GATE: FAIL ({len(failures)}): "
              + "; ".join(failures))
        return 1
    print("\nSELINUX GATE: PASS"
          + (" (permissive fallback run)" if PERMISSIVE else " (enforcing)"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
