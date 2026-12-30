#!/usr/bin/env python3
"""Live-ISO hub installer proof for Oxidation Pure, QEMU/OVMF.

End to end, rootless:

  1. GRUB Install entry (ox.install=1) reaches the hub welcome
     screen (monitor sendkey; screenshot).
  2. Live boot, wizard step 1 chooses Install; the hub walks
     welcome/language, destination (blank virtio disk; the ISO
     cdrom is excluded), network/hostname (DHCP), admin user +
     user-set console password (typed twice) + SSH key, hub,
     summary with typed disk-name confirmation, progress, done.
     A VGA screendump (PNG) is saved per screen.
  3. Install media ejected, reboot into the installed disk
     alone: Rust bootloader, switch_root, first-boot host key,
     ready marker, console login with the installer-set
     password, SSH login with the installer-set key, installer
     payload + mke2fs absent from the installed root, marker
     written on var.
  4. Reboot the installed disk: login again, marker and
     hostname persist.
  5. Live mode intact: ISO boot alone, live/trial setup,
     ready marker + login.

Usage: scripts/pure-installer-iso-proof.py ISO [work-dir]
Env: OX_PURE_SSH_PORT=25470 OX_PURE_MEM=2048
     OVMF_CODE/OVMF_VARS (default /usr/share/OVMF/OVMF_*.fd,
     falling back to /usr/share/edk2/ovmf/OVMF_*.fd)
Screenshots land in <work-dir>/screens/*.png.
"""
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib

ISO = sys.argv[1] if len(sys.argv) > 1 else "oxidation-pure.iso"
WORK = sys.argv[2] if len(sys.argv) > 2 else "output/pure-installer-iso-proof"
SSH_PORT = os.environ.get("OX_PURE_SSH_PORT", "25470")
MEM = os.environ.get("OX_PURE_MEM", "2048")
PASSWORD = "installer-proof-password"
HOSTNAME = "pure-01"
ADMIN = "chris"
MARKER = "oxidation-installer-persistence-marker"


def ovmf(name):
    env = os.environ.get(name)
    if env:
        return env
    for base in ("/usr/share/OVMF", "/usr/share/edk2/ovmf",
                 "/usr/share/qemu-kvm", "/usr/share/OVMF/x64"):
        path = os.path.join(base, name + ".fd")
        if os.path.exists(path):
            return path
    return f"/usr/share/OVMF/{name}.fd"


OVMF_CODE = ovmf("OVMF_CODE")
OVMF_VARS = ovmf("OVMF_VARS")

results = []


def record(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}: {name} {detail}", flush=True)
    return bool(ok)


def ppm_to_png(ppm_path, png_path):
    """QEMU screendump writes PPM (P6); convert to PNG with the
    stdlib only so screenshots are viewable anywhere."""
    with open(ppm_path, "rb") as handle:
        data = handle.read()
    # Parse P6 header: magic, width, height, maxval, whitespace.
    parts = []
    idx = 0
    while len(parts) < 4:
        while idx < len(data) and data[idx:idx + 1].isspace():
            idx += 1
        if data[idx:idx + 1] == b"#":
            while idx < len(data) and data[idx:idx + 1] != b"\n":
                idx += 1
            continue
        start = idx
        while idx < len(data) and not data[idx:idx + 1].isspace():
            idx += 1
        parts.append(data[start:idx])
    idx += 1  # single whitespace after maxval
    assert parts[0] == b"P6", parts
    width, height, maxval = int(parts[1]), int(parts[2]), int(parts[3])
    assert maxval == 255
    pixels = data[idx:idx + width * height * 3]
    raw = b"".join(
        b"\x00" + pixels[row * width * 3:(row + 1) * width * 3]
        for row in range(height))

    def chunk(kind, payload):
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF))

    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 6))
           + chunk(b"IEND", b""))
    with open(png_path, "wb") as handle:
        handle.write(png)
    return png_path


class Guest:
    def __init__(self, name, drives, boot_order=None):
        self.name = name
        self.transcript = bytearray()
        self.lock = threading.Lock()
        self.cursor = 0
        serial_sock = os.path.join(WORK, f"{name}-serial.sock")
        monitor_sock = os.path.join(WORK, f"{name}-monitor.sock")
        for path in (serial_sock, monitor_sock):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        self.serial_sock = serial_sock
        self.monitor_sock = monitor_sock
        self.log = open(os.path.join(WORK, f"{name}-serial.log"), "wb")
        vars_copy = os.path.join(WORK, f"{name}-OVMF_VARS.fd")
        shutil.copyfile(OVMF_VARS, vars_copy)
        accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
        cmd = ["qemu-system-x86_64",
               "-machine", f"q35,accel={accel}",
               "-cpu", "host" if accel == "kvm" else "qemu64",
               "-m", MEM, "-smp", "2",
               "-display", "none", "-vga", "std",
               "-monitor", f"unix:{monitor_sock},server,nowait",
               "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
               "-drive", f"if=pflash,format=raw,file={vars_copy}",
               "-serial", f"unix:{serial_sock},server,nowait",
               "-netdev", f"user,id=net0,hostfwd=tcp::{SSH_PORT}-:22",
               "-device", "virtio-net-pci,netdev=net0"] + drives
        if boot_order:
            cmd += ["-boot", f"order={boot_order}"]
        print(f"[{name}] qemu:", " ".join(cmd), flush=True)
        self.start = time.monotonic()
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True)
        self.sock = self._connect(serial_sock)
        self.reader = threading.Thread(target=self._drain, daemon=True)
        self.reader.start()

    def _connect(self, path):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.connect(path)
                sock.settimeout(0.5)
                return sock
            except OSError:
                time.sleep(0.1)
        raise RuntimeError(f"[{self.name}] socket {path} never appeared")

    def _drain(self):
        while True:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                if self.proc.poll() is not None:
                    return
                continue
            except OSError:
                return
            if not chunk:
                return
            with self.lock:
                self.transcript.extend(chunk)
                self.log.write(chunk)
                self.log.flush()
            sys.stdout.write(chunk.decode(errors="replace"))
            sys.stdout.flush()

    def elapsed(self):
        return time.monotonic() - self.start

    def mark(self):
        with self.lock:
            return len(self.transcript)

    def segment(self, pos):
        with self.lock:
            return bytes(self.transcript[pos:]).decode(errors="replace")

    def wait_since(self, pos, marker, timeout=120):
        if isinstance(marker, str):
            marker = marker.encode()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                if marker in bytes(self.transcript[pos:]):
                    print(f"[{self.name} {self.elapsed():6.2f}s] saw {marker!r}",
                          flush=True)
                    return self.elapsed()
            if self.proc.poll() is not None:
                print(f"[{self.name}] qemu exited rc={self.proc.returncode} "
                      f"waiting {marker!r}", flush=True)
                return None
            time.sleep(0.1)
        print(f"[{self.name}] TIMEOUT waiting {marker!r}", flush=True)
        return None

    def wait(self, marker, timeout=120):
        return self.wait_since(0, marker, timeout)

    def expect(self, marker, timeout=120):
        """Wait for marker after the last consumed position.
        The cursor advances to the end of the match (not the
        end of the transcript), so later markers on the same
        screen are still found, and a screen that printed
        before expect() was called is not missed."""
        needle = marker.encode() if isinstance(marker, str) else marker
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                idx = bytes(self.transcript).find(needle, self.cursor)
            if idx >= 0:
                self.cursor = idx + len(needle)
                print(f"[{self.name} {self.elapsed():6.2f}s] saw {needle!r}",
                      flush=True)
                return self.cursor
            if self.proc.poll() is not None:
                print(f"[{self.name}] qemu exited rc={self.proc.returncode} "
                      f"waiting {needle!r}", flush=True)
                return None
            time.sleep(0.1)
        print(f"[{self.name}] TIMEOUT waiting {needle!r}", flush=True)
        return None

    def send(self, line):
        self.sock.sendall(line.encode() + b"\n")
        time.sleep(0.3)

    def monitor(self, command):
        sock = self._connect(self.monitor_sock)
        sock.settimeout(5)
        try:
            sock.recv(65536)
        except OSError:
            pass
        sock.sendall(command.encode() + b"\n")
        time.sleep(0.5)
        try:
            out = sock.recv(65536).decode(errors="replace")
        except OSError:
            out = ""
        sock.close()
        print(f"[{self.name}] monitor {command!r} -> {out.strip()[-200:]}",
              flush=True)
        return out

    def screenshot(self, label):
        screens = os.path.join(WORK, "screens")
        os.makedirs(screens, exist_ok=True)
        ppm = os.path.join(screens, f"{label}.ppm")
        png = os.path.join(screens, f"{label}.png")
        # Let the VGA console settle on the new screen first.
        time.sleep(1.0)
        self.monitor(f"screendump {ppm}")
        for _ in range(50):
            if os.path.exists(ppm) and os.path.getsize(ppm) > 0:
                break
            time.sleep(0.1)
        ppm_to_png(ppm, png)
        os.unlink(ppm)
        print(f"[{self.name}] screenshot {png} ({os.path.getsize(png)} bytes)",
              flush=True)
        return png

    def stop(self, wait_s=0):
        if wait_s:
            try:
                self.proc.wait(timeout=wait_s)
                print(f"[{self.name}] qemu exited rc={self.proc.returncode}",
                      flush=True)
                return self.proc.returncode
            except subprocess.TimeoutExpired:
                print(f"[{self.name}] qemu did not exit in {wait_s}s",
                      flush=True)
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self.log.close()
        return self.proc.returncode


def ssh(key, command, timeout=30):
    return subprocess.run(
        ["ssh", "-i", key, "-p", SSH_PORT,
         "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null",
         "-o", "ConnectTimeout=5",
         "-o", "BatchMode=yes",
         f"{ADMIN}@127.0.0.1", command],
        capture_output=True, text=True, timeout=timeout)


def ssh_until(key, command, deadline_s=120):
    start = time.monotonic()
    last = None
    while time.monotonic() - start < deadline_s:
        try:
            last = ssh(key, command)
        except subprocess.TimeoutExpired:
            last = None
        if last is not None and last.returncode == 0:
            return last
        time.sleep(3)
    return last


def console_login(guest, timeout=180):
    """Wait for the getty, log in with the installer password."""
    if guest.expect("login:", timeout) is None:
        return False
    guest.send(ADMIN)
    if guest.expect("Password:", 30) is None:
        return False
    guest.send(PASSWORD)
    return guest.expect(f"Welcome, {ADMIN}.", 30) is not None


def shell(guest, command, marker, timeout=30):
    pos = guest.mark()
    guest.send(command)
    return guest.wait_since(pos, marker, timeout) is not None


def main():
    os.makedirs(WORK, exist_ok=True)
    if not os.path.exists(ISO):
        print(f"FAIL: ISO {ISO} not found")
        return 1
    print(f"ISO: {ISO} ({os.path.getsize(ISO)} bytes)")
    print(f"OVMF: {OVMF_CODE} / {OVMF_VARS}")

    key = os.path.join(WORK, "proof-key")
    if not os.path.exists(key):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-C", "oxidation-installer-proof", "-f", key],
                       check=True)
    with open(key + ".pub") as handle:
        pubkey = handle.read().strip()

    disk = os.path.join(WORK, "target-disk.img")
    with open(disk, "wb") as handle:
        handle.truncate(8 * 1024 * 1024 * 1024)

    ok = True
    iso_drive = f"file={os.path.abspath(ISO)},media=cdrom,readonly=on,id=installcd"
    disk_drive = f"file={os.path.abspath(disk)},format=raw,if=virtio"

    # ---- 1: GRUB Install entry reaches the hub welcome ----
    g = Guest("grub-install", ["-drive", iso_drive, "-drive", disk_drive],
              boot_order="d")
    try:
        time.sleep(3)
        g.screenshot("01-grub-menu")
        g.monitor("sendkey down")
        time.sleep(0.5)
        g.screenshot("02-grub-install-selected")
        g.monitor("sendkey ret")
        reached = g.wait("Welcome to Oxidation Pure.", 180)
        if reached is not None:
            g.screenshot("03-hub-welcome-grub-entry")
        ok &= record("grub-install-entry-hub", reached is not None)
    finally:
        g.stop()

    # ---- 2: live boot -> wizard Install -> hub -> install ----
    # Fresh blank disk again (leg 1 wrote nothing, but be exact).
    with open(disk, "wb") as handle:
        handle.truncate(8 * 1024 * 1024 * 1024)
    g = Guest("install", ["-drive", iso_drive, "-drive", disk_drive],
              boot_order="d")
    try:
        step1 = g.wait("Step 1 of 4: how do you want to run Oxidation Pure?", 240)
        ok &= record("live-wizard-step1", step1 is not None)
        g.screenshot("04-wizard-live-or-install")
        g.send("2")
        welcome = g.expect("Welcome to Oxidation Pure.", 60)
        ok &= record("hub-welcome", welcome is not None)
        g.screenshot("05-hub-welcome")
        g.send("")  # language -> hub
        hub = g.expect("Installation hub", 30)
        ok &= record("hub-screen", hub is not None)
        g.screenshot("06-hub")
        g.send("")  # next incomplete: destination
        dest = g.expect("Installation destination", 30)
        dest_list = g.expect("/dev/vda", 30)
        ok &= record("hub-destination-lists-vda",
                     dest is not None and dest_list is not None)
        g.screenshot("07-destination")
        g.send("1")
        g.expect("Installation hub", 30)
        g.send("")  # network
        net = g.expect("Network & hostname", 30)
        ok &= record("hub-network", net is not None)
        g.screenshot("08-network")
        g.send(HOSTNAME)
        g.expect("Choose 1 or 2 [1]:", 30)
        g.send("")  # DHCP
        g.expect("Installation hub", 30)
        g.send("")  # admin
        admin = g.expect("Admin user & password", 30)
        ok &= record("hub-admin", admin is not None)
        g.screenshot("09-admin")
        g.send(ADMIN)
        g.expect("Console password (12-256 characters, hidden):", 30)
        g.send(PASSWORD)
        g.expect("Repeat console password (hidden):", 30)
        g.send(PASSWORD)
        g.expect("Optional SSH public key", 30)
        g.send(pubkey)
        hub_done = g.expect("All sections are complete.", 30)
        ok &= record("hub-complete", hub_done is not None)
        g.screenshot("10-hub-complete")
        g.send("b")
        summary = g.expect("will be ERASED completely.", 30)
        ok &= record("hub-summary-warning", summary is not None)
        g.screenshot("11-summary")
        g.expect("Type vda to erase and install:", 30)
        g.send("vda")
        progress = g.expect("[100%] Install complete.", 600)
        ok &= record("hub-install-progress-complete", progress is not None)
        done = g.expect("Oxidation Pure is installed on /dev/vda.", 60)
        ok &= record("hub-done-screen", done is not None)
        g.screenshot("12-done")
        # Remove install media, then reboot into installed disk.
        g.monitor("eject -f installcd")
        g.send("1")
        # ---- 3: installed boot alone (same QEMU, media gone) ----
        ready = g.expect("OXIDATION_PURE_READY", 300)
        ok &= record("installed-boot-ready", ready is not None)
        g.screenshot("13-installed-login")
        logged_in = console_login(g)
        ok &= record("installed-console-login-installer-password", logged_in)
        if logged_in:
            ok &= record("installed-hostname",
                         shell(g, "hostname; echo OX\"\"HOST_DONE",
                               f"{HOSTNAME}"))
            ok &= record(
                "installed-payload-and-mke2fs-absent",
                shell(g,
                      "test ! -e /bin/mke2fs && "
                      "test ! -e /usr/lib/oxidation/installer && "
                      "test ! -e /bin/oxidation-pure-install && "
                      "echo OX\"\"STRIPPED_OK",
                      "OXSTRIPPED_OK"))
            ok &= record(
                "installed-marker-write",
                shell(g, f"echo {MARKER} > ~/marker.txt; echo OX\"\"MARKER_WROTE",
                      "OXMARKER_WROTE"))
            g.screenshot("14-installed-shell")
        ssh_result = ssh_until(key, "hostname; cat ~/marker.txt")
        ok &= record(
            "installed-ssh-login-installer-key",
            ssh_result is not None and ssh_result.returncode == 0
            and HOSTNAME in ssh_result.stdout
            and MARKER in ssh_result.stdout,
            f"rc={ssh_result.returncode if ssh_result else None}")
        # ---- 4: reboot installed, persistence ----
        if logged_in:
            g.send("reboot")
            ready2 = g.expect("OXIDATION_PURE_READY", 300)
            ok &= record("installed-reboot-ready", ready2 is not None)
            logged_in2 = console_login(g)
            ok &= record("installed-relogin-after-reboot", logged_in2)
            if logged_in2:
                ok &= record(
                    "installed-marker-persists",
                    shell(g, "cat ~/marker.txt; echo OX\"\"PERSIST_DONE",
                          MARKER))
                g.screenshot("15-installed-after-reboot")
                g.send("poweroff")
                rc = g.stop(wait_s=60)
                ok &= record("installed-clean-poweroff", rc == 0, f"rc={rc}")
    finally:
        g.stop()

    # ---- 5: live mode intact (ISO alone; OVMF would prefer
    # the installed ESP over the cdrom with both attached) ----
    g = Guest("live", ["-drive", iso_drive], boot_order="d")
    try:
        step1 = g.wait("Step 1 of 4: how do you want to run Oxidation Pure?", 240)
        g.send("1")  # live / trial
        g.expect("Step 2 of 4: names.", 30)
        g.send(ADMIN)
        g.expect("Hostname [oxidation]:", 30)
        g.send("live-01")
        g.expect("Step 3 of 4: first credential.", 30)
        g.send("2")  # console password
        g.expect("Console password (12-256 characters, hidden):", 30)
        g.send(PASSWORD)
        g.expect("Repeat console password (hidden):", 30)
        g.send(PASSWORD)
        g.expect("Step 4 of 4: review.", 30)
        g.send("YES")
        ready = g.expect("OXIDATION_PURE_READY", 300)
        ok &= record("live-mode-intact-ready",
                     step1 is not None and ready is not None)
        g.screenshot("16-live-login")
        logged_in = console_login(g)
        ok &= record("live-mode-login", logged_in)
        if logged_in:
            g.send("poweroff")
            rc = g.stop(wait_s=60)
            ok &= record("live-clean-poweroff", rc == 0, f"rc={rc}")
    finally:
        g.stop()

    screens = sorted(os.listdir(os.path.join(WORK, "screens")))
    print(f"screenshots: {screens}")
    failed = [name for name, passed in results if not passed]
    print(f"RESULT: {'PASS' if ok and not failed else 'FAIL'} "
          f"({sum(1 for _, p in results if p)}/{len(results)} legs)")
    if failed:
        print(f"failed legs: {failed}")
    return 0 if ok and not failed else 1


if __name__ == "__main__":
    sys.exit(main())
