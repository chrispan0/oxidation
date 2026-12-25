#!/usr/bin/env python3
"""Installed-disk proof for Oxidation Pure 2.0 beta (alpha track).

End to end, rootless, QEMU/OVMF:

  1. oxidation-pure-install writes a disk image
     (ESP + root-a + root-b + ext4 var), injecting a fresh admin
     public key into var. No host key exists on the disk yet
     (verified with debugfs before first boot).
  2. Boot 1 via the Rust UEFI bootloader: PID 1 mounts var, first
     boot generates the SSH host key on var, the guard applies
     default-deny (DHCP + SSH allowed) before networking, DHCP
     lease lands through the guard, SSH (russh, port 22) accepts
     the installer-injected key and rejects the image seed key
     and a fresh unauthorized key, external web access is
     blocked. A marker file is written to the admin home on var
     over SFTP. The serial log must show the privsep service
     lines on port 22: root monitor, sandboxed worker
     (Landlock fully enforced + seccomp), admin session helper,
     monitor-approved auth.
  3. Console reboot. Boot 2: host key is the same fingerprint
     (existing, not regenerated), hostname comes from var, the
     marker file is still there over SSH.
  4. Poweroff; debugfs confirms host key + marker + audit log
     persisted on the var partition.

Usage: scripts/pure-install-proof.py [bundle-dir] [work-dir]
  bundle-dir  output of scripts/pure-build-vm.sh (default output/pure)
  work-dir    scratch (default output/pure-install-proof)
Env: OX_PURE_SSH_PORT=12224 OX_PURE_WEB_PORT=19093 OX_PURE_MEM=1024
     OX_BOOT_EFI=path/to/oxidation-boot.efi
     OX_INSTALL_BIN=path/to/oxidation-pure-install
Prerequisites (printed if missing): cargo build --release
  -p oxidation-pure -p oxidation-guard -p oxidation-init
  -p oxidation-ssh -p oxidation-web -p oxidation-agent -p oxctl
  (cd boot/oxidation-boot && cargo build --release
   --target x86_64-unknown-uefi)
  scripts/pure-build-vm.sh
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

BUNDLE = sys.argv[1] if len(sys.argv) > 1 else "output/pure"
WORK = sys.argv[2] if len(sys.argv) > 2 else "output/pure-install-proof"
SSH_PORT = os.environ.get("OX_PURE_SSH_PORT", "12224")
WEB_PORT = os.environ.get("OX_PURE_WEB_PORT", "19093")
MEM = os.environ.get("OX_PURE_MEM", "1024")
INSTALL_BIN = os.environ.get(
    "OX_INSTALL_BIN", "target/release/oxidation-pure-install")
BOOT_EFI = os.environ.get(
    "OX_BOOT_EFI",
    "boot/oxidation-boot/target/x86_64-unknown-uefi/release/oxidation-boot.efi")
OVMF_CODE = os.environ.get("OVMF_CODE", "/usr/share/edk2/ovmf/OVMF_CODE.fd")
OVMF_VARS = os.environ.get("OVMF_VARS", "/usr/share/edk2/ovmf/OVMF_VARS.fd")
MARKER = "oxidation-pure-persistence-marker"


def fail(message):
    print(f"FAIL: {message}")
    return 1


def run(cmd, **kwargs):
    print("+", " ".join(cmd))
    try:
        return subprocess.run(cmd, capture_output=True, text=True, **kwargs)
    except subprocess.TimeoutExpired as expired:
        # A hung guest command is a proof failure, not a proof
        # crash (which would orphan QEMU and lose the serial log).
        print(f"TIMEOUT after {expired.timeout}s: {' '.join(cmd)}")
        return subprocess.CompletedProcess(
            cmd, 124,
            stdout=(expired.stdout or b"").decode(errors="replace")
            if isinstance(expired.stdout, bytes) else (expired.stdout or ""),
            stderr=(expired.stderr or b"").decode(errors="replace")
            if isinstance(expired.stderr, bytes) else (expired.stderr or ""))


def debugfs_ls(image, path):
    result = run(["debugfs", "-R", f"ls -p {path}", image])
    return result.stdout + result.stderr


def extract_partition(disk, index, out):
    """Extract GPT partition `index` (0-based) using sfdisk JSON."""
    result = run(["sfdisk", "-J", disk])
    table = json.loads(result.stdout)["partitiontable"]
    part = table["partitions"][index]
    with open(disk, "rb") as src, open(out, "wb") as dst:
        src.seek(part["start"] * 512)
        remaining = part["size"] * 512
        while remaining:
            chunk = src.read(min(1024 * 1024, remaining))
            if not chunk:
                break
            dst.write(chunk)
            remaining -= len(chunk)
    return part


_last_ssh_at = 0.0


def ssh(key, command):
    # The guard SSH meter (10/min, burst 5 per source) bites
    # automation that opens many short sessions from one address
    # (2026-12-24 bench finding): this proof is exactly that
    # automation, so pace/retry on banner timeouts instead of
    # failing. Operators exempt their monitoring host with
    # ssh_rate_exempt_sources in guard.conf (docs/pure-guard.md).
    # Auth rejections are never retried: they are the proof.
    # Pace before connecting: rapid-fire sessions exhaust the
    # burst and dropped SYNs then look like pre-auth drops to the
    # daemon penalty table. One session per meter refill (6s at
    # 10/min) keeps the proof honest automation, not a ban test.
    global _last_ssh_at
    wait = 6.5 - (time.monotonic() - _last_ssh_at)
    if _last_ssh_at and wait > 0:
        print(f"pacing {wait:.1f}s for guard SSH meter")
        time.sleep(wait)
    _last_ssh_at = time.monotonic()
    result = None
    for attempt in range(4):
        result = run(["ssh", "-i", key, "-p", SSH_PORT,
                      "-o", "StrictHostKeyChecking=no",
                      "-o", "UserKnownHostsFile=/dev/null",
                      "-o", "ConnectTimeout=5", "-o", "BatchMode=yes",
                      "oxidation@127.0.0.1", command], timeout=30)
        if result.returncode == 0 or "Permission denied" in result.stderr:
            return result
        if attempt < 3:
            print(f"ssh attempt {attempt + 1} rc={result.returncode}; "
                  "pacing for guard meter, retrying in 7s")
            time.sleep(7)
    return result


def main():
    for path, hint in [
        (os.path.join(BUNDLE, "vmlinuz"), "scripts/pure-build-vm.sh"),
        (os.path.join(BUNDLE, "initramfs.cpio.gz"), "scripts/pure-build-vm.sh"),
        (os.path.join(BUNDLE, "rootfs"), "scripts/pure-build-vm.sh"),
        (INSTALL_BIN, "cargo build --release -p oxidation-pure"),
        (BOOT_EFI, "(cd boot/oxidation-boot && cargo build --release "
                   "--target x86_64-unknown-uefi)"),
        (OVMF_CODE, "install edk2-ovmf"),
        (OVMF_VARS, "install edk2-ovmf"),
    ]:
        if not os.path.exists(path):
            print(f"missing {path}; run: {hint}")
            return 2

    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    disk = os.path.join(WORK, "disk.img")
    admin_key = os.path.join(WORK, "admin-key")
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
         "-C", "pure-install-proof-admin", "-f", admin_key])
    console_password = "pure-proof-console-password"
    console_pw_file = os.path.join(WORK, "console-password")
    with open(console_pw_file, "w") as handle:
        handle.write(console_password + "\n")
    os.chmod(console_pw_file, 0o600)

    print("== install to disk image ==")
    result = run([INSTALL_BIN, "--out", disk, "--bootloader", BOOT_EFI,
                  "--kernel", os.path.join(BUNDLE, "vmlinuz"),
                  "--initrd-a", os.path.join(BUNDLE, "initramfs.cpio.gz"),
                  "--rootfs-a", os.path.join(BUNDLE, "rootfs"),
                  "--size-mib", "4096", "--esp-mib", "512",
                  "--root-mib", "1024", "--hostname", "pure-01",
                  "--admin-user", "oxidation",
                  "--console-password-file", console_pw_file,
                  "--ssh-key-file", admin_key + ".pub"])
    print(result.stdout, result.stderr)
    if result.returncode != 0 or "OXIDATION_PURE_INSTALL_OK" not in result.stdout:
        return fail("installer failed")
    if "admin_keys=1" not in result.stdout or "host_key=firstboot" not in result.stdout \
            or "console=password" not in result.stdout:
        return fail("installer did not report admin key + firstboot host key")

    print("== pre-boot var inspection (key in, no host key yet) ==")
    var_img = os.path.join(WORK, "var.img")
    part = extract_partition(disk, 3, var_img)
    print(f"var partition: start={part['start']} sectors={part['size']} "
          f"name={part.get('name')}")
    if part.get("name") != "var":
        return fail("p4 is not named var")
    listing = debugfs_ls(var_img, "/home/oxidation/.ssh")
    print(listing)
    if "authorized_keys" not in listing:
        return fail("admin authorized_keys not injected into var")
    listing = debugfs_ls(var_img, "/lib/oxidation/ssh")
    print(listing)
    if "host_key" in listing:
        return fail("host key exists before first boot (baked identity)")

    print("== boot installed disk (OVMF + oxidation-boot) ==")
    vars_fd = os.path.join(WORK, "vars.fd")
    shutil.copy(OVMF_VARS, vars_fd)
    serial_sock = os.path.join(WORK, "serial.sock")
    accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
    cmd = ["qemu-system-x86_64", "-machine", f"accel={accel}",
           "-cpu", "host" if accel == "kvm" else "qemu64",
           "-m", MEM, "-smp", "2", "-display", "none", "-monitor", "none",
           "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
           "-drive", f"if=pflash,format=raw,file={vars_fd}",
           "-drive", f"file={disk},format=raw,if=virtio",
           "-serial", f"unix:{serial_sock},server,nowait",
           "-netdev", f"user,id=net0,hostfwd=tcp::{SSH_PORT}-:22,"
                      f"hostfwd=tcp::{WEB_PORT}-:9091",
           "-device", "virtio-net-pci,netdev=net0"]
    print("qemu:", " ".join(cmd))
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    transcript = bytearray()
    log = open(os.path.join(WORK, "serial.log"), "wb")

    def connect_serial():
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.connect(serial_sock)
                sock.settimeout(0.5)
                return sock
            except OSError:
                time.sleep(0.1)
        raise TimeoutError("serial socket never appeared")

    sock = connect_serial()

    # Drain the serial console continuously in the background.
    # Daemon stderr is the console: if nobody reads the serial
    # socket while SSH sessions run, the socket buffer fills and
    # guest processes block writing log lines, wedging sessions
    # after a few connections. (That failure mode cost a proof
    # run; the reader thread is the fix, not pacing.)
    def serial_reader():
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                if proc.poll() is not None:
                    return
                continue
            except OSError:
                return
            if not chunk:
                return
            transcript.extend(chunk)
            log.write(chunk)
            log.flush()
            sys.stdout.write(chunk.decode(errors="replace"))
            sys.stdout.flush()

    threading.Thread(target=serial_reader, daemon=True).start()

    def pump_until(marker, timeout=90):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if marker in transcript:
                print(f"saw {marker.decode()!r}")
                return True
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        print(f"TIMEOUT waiting for {marker!r}")
        return False

    def send(line):
        sock.sendall(line.encode() + b"\n")
        time.sleep(0.3)

    def drain_serial(seconds=2.0):
        # The reader thread collects continuously; just give the
        # guest a moment to log after SSH activity so privsep
        # service lines are in the transcript before asserting.
        time.sleep(seconds)

    def console_login(reject_first=False):
        # Admin password login; optionally prove root is rejected
        # first (passwordless root is dead).
        good = pump_until(b"oxidation login:")
        if reject_first:
            send("root")
            good &= pump_until(b"Password:")
            send("root")
            good &= pump_until(b"Login incorrect", timeout=30)
            good &= pump_until(b"oxidation login:")
        send("oxidation")
        good &= pump_until(b"Password:")
        send(console_password)
        good &= pump_until(b"Welcome, oxidation.")
        send("echo OX_BRUSH_LOGIN_OK:$SHELL")
        good &= pump_until(b"OX_BRUSH_LOGIN_OK:/bin/sh")
        return good

    ok = True
    ok &= pump_until(b"OXIDATION_PURE_READY")
    text = transcript.decode(errors="replace")
    for marker in ["OXIDATION_PURE_VAR_OK", "host_key=generated",
                   "OXIDATION_GUARD_OK", "DHCP lease", "console=password",
                   "OXIDATION_PURE_DEVMGR", "by-label",
                   "OXIDATION_PURE_SWITCH_ROOT_OK", "root_persistent=yes",
                   "OXIDATION_PURE_SELINUX=permissive-alpha",
                   "hostname pure-01 (from var)",
                   "root: mounted /dev/vda2 (root-a)"]:
        if marker not in text:
            print(f"missing boot-1 marker {marker!r}")
            ok = False
    match = re.search(r"host_key=generated fingerprint=(SHA256:\S+)", text)
    fingerprint1 = match.group(1) if match else None
    print(f"boot1 host fingerprint: {fingerprint1}")
    if not fingerprint1:
        ok = False

    if ok:
        print("== SSH with installer-injected key ==")
        for attempt in range(10):
            result = ssh(admin_key, "cat /etc/os-release")
            if result.returncode == 0 and "Oxidation Pure" in result.stdout:
                print(f"SSH OK: {result.stdout.strip()}")
                break
            time.sleep(1)
        else:
            print("SSH FAILED:", result.stdout, result.stderr)
            ok = False

    if ok:
        # Running root is the persistent slot, read-only; var rw.
        result = ssh(admin_key, "cat /proc/mounts")
        mounts = result.stdout
        print("mounts (root/var):",
              [line for line in mounts.splitlines()
               if " / " in line or " /var " in line])
        if not re.search(r" / ext4 ro[, ]", mounts):
            print("FAIL: / is not the persistent ext4 root mounted ro")
            ok = False
        if not re.search(r" /var ext4 rw[, ]", mounts):
            print("FAIL: /var is not persistent ext4 mounted rw")
            ok = False
        result = ssh(admin_key, "cat /run/oxidation/ready")
        print(f"ready: {result.stdout.strip()}")
        if "root=persistent" not in result.stdout:
            print("FAIL: ready marker does not say root=persistent")
            ok = False

    seed_key = os.path.join(BUNDLE, "proof-key")
    if ok and os.path.isfile(seed_key):
        print("== image seed key must be rejected (var keys win) ==")
        result = ssh(seed_key, "cat /etc/os-release")
        if result.returncode == 0:
            print("FAIL: seed key accepted despite var authorized_keys")
            ok = False
        else:
            print("seed key rejected as expected")

    if ok:
        print("== fresh unauthorized key must be rejected ==")
        other_key = os.path.join(WORK, "other-key")
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
             "-C", "pure-install-proof-unauthorized", "-f", other_key])
        result = ssh(other_key, "uname")
        if result.returncode == 0:
            print("FAIL: unauthorized key accepted")
            ok = False
        else:
            print("unauthorized key rejected as expected")

    if ok:
        print("== external web must be blocked by guard ==")
        result = run(["curl", "-sS", "-m", "5", "-o", "/dev/null",
                      "-w", "%{http_code}", f"http://127.0.0.1:{WEB_PORT}/"],
                     timeout=30)
        print(f"web probe rc={result.returncode} status={result.stdout}")
        if result.returncode == 0:
            print("FAIL: web reachable externally despite guard")
            ok = False

    if ok:
        print("== write persistence marker over SFTP ==")
        marker_file = os.path.join(WORK, "persist.txt")
        with open(marker_file, "w") as handle:
            handle.write(MARKER + "\n")
        print("pacing 7s for guard SSH meter before SFTP")
        time.sleep(7)
        result = run(["sftp", "-i", admin_key, "-P", SSH_PORT,
                      "-o", "StrictHostKeyChecking=no",
                      "-o", "UserKnownHostsFile=/dev/null",
                      "-o", "BatchMode=yes", "-b", "-",
                      "oxidation@127.0.0.1"],
                     input=f"put {marker_file} persist.txt\n", timeout=30)
        print(result.stdout, result.stderr)
        if result.returncode != 0:
            ok = False

    if ok:
        print("== privsep service lines on serial (port 22) ==")
        drain_serial(3.0)
        serial_text = transcript.decode(errors="replace")
        for marker in [
            "privsep_monitor",
            "monitor_uid=0",
            "worker=oxidation-ssh(999)",
            "privsep_worker_sandbox",
            "landlock=fully_enforced",
            "seccomp_syscalls=",
            "worker_uid=999",
            "privsep_session",
            "uid=1000",
            "via=privsep-monitor",
        ]:
            if marker not in serial_text:
                print(f"missing privsep marker {marker!r}")
                ok = False
            else:
                print(f"privsep marker OK: {marker}")

    if ok:
        print("== console reboot (admin password, root rejected) ==")
        ok &= console_login(reject_first=True)
        send("id")
        ok &= pump_until(b"uid=1000")
        # Mark where boot 2 begins so markers are checked fresh.
        boot2_offset = len(transcript)
        send("reboot")
        # Wait for the second READY explicitly (pump_until would
        # match boot-1 text already in the transcript).
        deadline = time.monotonic() + 120
        while transcript.count(b"OXIDATION_PURE_READY") < 2:
            if time.monotonic() > deadline:
                print("TIMEOUT waiting for second OXIDATION_PURE_READY")
                ok = False
                break
            time.sleep(0.2)
        text2 = transcript[boot2_offset:].decode(errors="replace")
        for marker in ["OXIDATION_PURE_VAR_OK", "host_key=existing",
                       "OXIDATION_PURE_SWITCH_ROOT_OK",
                       "OXIDATION_GUARD_OK", "DHCP lease"]:
            if marker not in text2:
                print(f"missing boot-2 marker {marker!r}")
                ok = False
        match = re.search(r"host_key=existing fingerprint=(SHA256:\S+)", text2)
        fingerprint2 = match.group(1) if match else None
        print(f"boot2 host fingerprint: {fingerprint2}")
        if fingerprint2 != fingerprint1:
            print("FAIL: host fingerprint changed across reboot")
            ok = False

    if ok:
        print("== marker survives reboot, read over SSH ==")
        for attempt in range(10):
            result = ssh(admin_key, "cat /var/home/oxidation/persist.txt")
            if result.returncode == 0 and MARKER in result.stdout:
                print(f"marker OK: {result.stdout.strip()}")
                break
            time.sleep(1)
        else:
            print("marker FAILED:", result.stdout, result.stderr)
            ok = False

    drain_serial(2.0)
    print("== console poweroff ==")
    if proc.poll() is None:
        console_login()
        send("poweroff")
        try:
            proc.wait(timeout=30)
            print(f"qemu exited rc={proc.returncode}")
        except subprocess.TimeoutExpired:
            print("poweroff did not stop qemu; killing")
            proc.kill()
            proc.wait()
            ok = False
    log.close()

    if ok:
        print("== post-boot var inspection ==")
        extract_partition(disk, 3, var_img)
        for path, needle in [("/lib/oxidation/ssh", "host_key"),
                             ("/lib/oxidation/console", "shadow"),
                             ("/home/oxidation", "persist.txt"),
                             ("/log", "oxidation-ssh-audit.log")]:
            listing = debugfs_ls(var_img, path)
            print(path, listing)
            if needle not in listing:
                print(f"FAIL: {needle} not persisted under {path}")
                ok = False

    print("RESULT:", "PASS" if ok else "FAIL")
    print(f"work dir: {WORK} (disk.img, serial.log)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
