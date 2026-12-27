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
  * agent/web/SSH listening sockets, oxctl status and the
    alpha tools (grep/find) run in the admin shell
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pure_serial_markers import marker_seen, serial_search  # noqa: E402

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
    for name in ("vmlinuz", "initramfs.cpio.zst", "proof-key",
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
        "-initrd", os.path.join(BUNDLE, "initramfs.cpio.zst"),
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
                if proc.poll() is not None:
                    raise TimeoutError(
                        "qemu exited rc=%s before serial socket: %s"
                        % (proc.returncode,
                           proc.stdout.read() if proc.stdout else ""))
                time.sleep(0.1)
        raise TimeoutError("serial socket never appeared")

    sock = connect_serial()

    def pump_until(marker, timeout, label):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if marker_seen(transcript, marker):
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

    sentinel_seq = [0]

    def run_batch(commands, label, timeout=60):
        """Send console commands and wait until the shell has
        actually run them all, returning the output slice.

        The integrated rootfs login shell is brush, which queues
        input and redraws with escape sequences; a fixed sleep
        reads an empty window and the crown-jewel cats may not
        have run at all before poweroff (measured 2026-12-25:
        six false FAILs and a bogus zero-AVC inventory on the
        integrated bundle). The sentinel is arithmetic so the
        shell's echo of the command line cannot match it; only
        executed output can.
        """
        sentinel_seq[0] += 1
        value = 4100 + sentinel_seq[0]
        marker = len(transcript)
        for command in commands:
            send(command)
        send(f"echo OXGATE_DONE_$((4000+{100 + sentinel_seq[0]}))")
        done = pump_until(f"OXGATE_DONE_{value}".encode(),
                          timeout, label)
        check(f"{label} batch completed", done)
        # Let any trailing audit printk land before slicing.
        pump_seconds(1)
        raw = transcript[marker:].decode(errors="replace")
        # Brush redraws with ANSI escapes (bracketed paste,
        # cursor save/restore, CPR queries) interleaved into
        # command output; checks match on the stripped text.
        return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[78]", "", raw)

    try:
        ready = pump_until(b"OXIDATION_PURE_READY", 120, "pid1_ready")
        check("boot to services", ready)
        # Audit printk can interleave a marker line on the
        # serial console; matching is printk-tolerant (whole
        # kernel records only), the ready-file check is exact.
        if PERMISSIVE:
            check("permissive fallback marker",
                  serial_search(r"SELINUX=per", transcript) is not None)
        else:
            check("enforcing marker",
                  serial_search(r"SELINUX=enforcing",
                                transcript) is not None)
        check("guard applied",
              marker_seen(transcript, "OXIDATION_GUARD_OK"))
        check("firstboot identity",
              marker_seen(transcript, "OXIDATION_FIRSTBOOT_OK"))

        # Console login as admin.
        with open(os.path.join(BUNDLE, "proof-console-password")) as handle:
            console_password = handle.read().strip()
        pump_until(b"oxidation login:", 30, "login_prompt")
        send("oxidation")
        pump_until(b"Password:", 15, "password_prompt")
        send(console_password)
        check("console login", pump_until(b"Welcome, oxidation.", 20, "shell"))

        shell_out = run_batch([
            "cat /sys/fs/selinux/enforce",
            "cat /proc/self/attr/current; echo",
            # id -Z must print the admin context and exit 0 on an
            # SELinux system (procfs fallback in the shipped
            # coreutils build; it exited 1 before 2026-12-26).
            "id -Z; echo IDZ_RC=$?",
            # ls -Z must show real file contexts, not the "?"
            # column the no-libselinux build printed for every
            # file (exit 0) before 2026-12-27.
            "ls -Z /etc/oxidation; echo LSZ_RC=$?",
            # A bare cp -Z needs the file_contexts default-context
            # lookup (libselinux/rsguard, not shipped); it must
            # fail closed, not exit 0 having set nothing.
            "cp -Z /etc/hostname /tmp/ox-gate-cp-z; echo CPZ_RC=$?",
            "cat /run/oxidation/ready",
            "cat /proc/net/tcp",
            "oxctl status --json",
            "echo oxidation | grep -c oxidation",
            "find /etc/oxidation -maxdepth 1 -type f",
        ], "console surface")
        check("oxctl status runs in admin shell",
              marker_seen(shell_out, '"hostname"'))
        check("alpha tools run in admin shell (grep/find)",
              marker_seen(shell_out, "pure.conf"))
        if not PERMISSIVE:
            check("enforce file is 1",
                  serial_search(r"(?m)^1\r?$", shell_out) is not None)
            check("ready marker selinux=enforcing",
                  marker_seen(shell_out, "selinux=enforcing"))
        check("console shell context admin_t",
              marker_seen(shell_out, "admin_t"))
        check("id -Z exits 0 in admin shell",
              marker_seen(shell_out, "IDZ_RC=0"))
        check("ls -Z exits 0 in admin shell",
              marker_seen(shell_out, "LSZ_RC=0"))
        # Pure contexts are three-field (user:role:type, no MLS
        # level), so do not require a trailing colon after _t.
        # serial_search, not re.search: a printk record landing
        # mid-context must not false-fail the leg; the pattern
        # itself is unchanged and still rejects the "?" column.
        check("ls -Z shows a real file context (not ?)",
              serial_search(r"object_r:[a-z0-9_]+_t\b",
                            shell_out) is not None)
        check("bare cp -Z fails closed in admin shell",
              marker_seen(shell_out, "CPZ_RC=1"))
        if PERMISSIVE:
            check("ready marker selinux=permissive",
                  marker_seen(shell_out, "selinux=permissive"))
        # agent 9109=0x2395, web 9091=0x2383, ssh 22=0x0016
        for label, hexport in (("agent listening", "2395"),
                               ("web listening", "2383"),
                               ("ssh listening", "0016")):
            check(label, marker_seen(shell_out, f":{hexport} "))

        # Crown jewels must not leak to the admin shell. The
        # batch must complete (sentinel) or the AVC inventory
        # below proves nothing.
        jewel_out = run_batch([
            "id",
            "cat /proc/self/status",
            "cat /var/lib/oxidation/ssh/host_key",
            # Web token is admin-readable by design (dashboard
            # sign-in); wc proves readability without printing
            # the token into the gate transcript.
            "wc -c /var/lib/oxidation/web-token",
            "cat /var/lib/oxidation/console/shadow",
        ], "crown jewels")
        if not PERMISSIVE:
            check("host key unreadable from admin shell",
                  not marker_seen(jewel_out, "PRIVATE KEY"))
            check("console shadow unreadable from admin shell",
                  not marker_seen(jewel_out, "$argon2"))
            # 64 hex chars + newline; the count proves the read
            # worked without the token entering the transcript.
            check("web token readable from admin shell (wc only)",
                  re.search(r"(?m)^\s*65\s+/var/lib/oxidation/web-token",
                            jewel_out) is not None)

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
        # admin_t -> web_token_t is deliberately absent: the
        # token is admin-readable, so any denial there is a
        # real regression, not an explained gate attempt.
        explained = {
            ("admin_t", "ssh_host_key_t"),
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
