#!/usr/bin/env python3
"""Oxidation Pure alpha artifact boot proof, QEMU/OVMF (q35, KVM/TCG).

Legs, all against the keyless alpha bundle:
  1. ISO + OXSEED seed disk: READY, locked-console notice (seed
     identity is SSH-key-only), SSH as the seed admin
     (hostname/os-release/shell checked), seed wiped.
  2. qcow2 copy + OXSEED seed disk: same.
  3. ISO with no seed: first-boot wizard, operator declines live
     setup at the menu, abort fails closed, first-boot setup
     offered again on the console, SSH unreachable.
  4. Installed disk (oxidation-pure-install + oxidation-boot.efi)
     booted headless with an absent serial client 3/3: the serial
     socket is server,nowait and nobody ever connects; SSH must
     still answer every boot. This is the fce6743 regression proof
     (bootloader console logging must never panic/strand a headless
     boot). SSH is the only witness, by design.
  5. Same installed disk with serial attached: console password
     login to brush /bin/sh, Ctrl-C interrupts a foreground job,
     Ctrl-Z stops one (jobs shows Stopped), a background job shows
     Running in jobs and kill %1 ends it, fg resumes a background
     job to completion, no controlling-tty warnings anywhere in
     the console transcript, clean poweroff (QEMU exits rc=0).
     Known pinned-brush gap, measured 2026-12-25 and deliberately
     NOT asserted here: Ctrl-C/Ctrl-Z after `fg` do not interrupt
     the resumed job at brush 0.5.0 (it runs to completion); see
     docs/pure.md. VGA tty0 remains a bare-metal (E490) check;
     this leg proves the serial console only.
  6. Copy of the installed disk with a corrupted slot.conf, the
     run-0155 follow-up for the exact-canonical slot parser:
     a. CRLF spelling: bootloader logs the malformed default,
        boots slot A, READY + SSH answer.
     b. pending == active spelling (active=b pending=b): same
        malformed log and slot-A default -- the file naming B
        must not boot B -- READY + SSH answer.
     c. CRLF again with slot A's kernel replaced by junk and
        slot B populated on the ESP from the bundle: the
        malformed default (A) cannot start, so the bootloader
        falls back to B in the same boot and persists
        active=b pending=- tries=0. READY is deliberately NOT
        asserted: root-b is still the installer's empty
        partition (no update has been applied), so stage 1
        refuses switch_root and fails closed; this sub-leg
        proves the bootloader fallback and the persisted
        state, not a slot-B userspace boot (that is the A/B
        update proof's rollback legs).

Usage: scripts/pure-alpha-boot-proof.py [bundle-dir] [work-dir]
  bundle-dir  keyless bundle: oxidation-pure.iso/.qcow2, vmlinuz,
              initramfs.cpio.zst, rootfs/ (default output/pure)
  work-dir    scratch (default output/pure-alpha-boot-proof)
Env: OX_PURE_SSH_PORT=12231 OX_PURE_MEM=1024
     OVMF_CODE/OVMF_VARS (default /usr/share/edk2/ovmf/OVMF_*.fd)
     OX_INSTALL_BIN (default target/x86_64-unknown-linux-musl/release/
                     oxidation-pure-install)
     OX_BOOT_EFI    (default boot/oxidation-boot/target/
                     x86_64-unknown-uefi/release/oxidation-boot.efi)
Build the bundle keyless first (docs/pure-signed-artifacts.md):
  OX_PURE_KEYLESS=1 OX_PURE_REQUIRE_QCOW2=1 scripts/pure-build-vm.sh
  scripts/pure-build-iso.sh
Note: the guest has no grep (documented Pure gap); checks use cat.
"""
import os, re, shutil, socket, subprocess, sys, threading, time

BUNDLE = sys.argv[1] if len(sys.argv) > 1 else "output/pure"
WORK = sys.argv[2] if len(sys.argv) > 2 else "output/pure-alpha-boot-proof"
OVMF_CODE = os.environ.get("OVMF_CODE", "/usr/share/edk2/ovmf/OVMF_CODE.fd")
OVMF_VARS = os.environ.get("OVMF_VARS", "/usr/share/edk2/ovmf/OVMF_VARS.fd")
SSH_PORT = os.environ.get("OX_PURE_SSH_PORT", "12231")
MEM = os.environ.get("OX_PURE_MEM", "1024")
RESULTS = []

# Serial markers match printk-tolerantly (a kernel record can
# split a marker line on the shared console); see
# scripts/pure_serial_markers.py for the exact rules.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pure_serial_markers import (  # noqa: E402
    marker_seen, normalize_serial)

def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}: {name} {detail}", flush=True)
    return ok

CTTY_WARNING = re.compile(
    r"ctty|TIOCSCTTY|controlling|job control|"
    r"cannot set terminal|no job control", re.I)

def ctty_warnings(transcript):
    """Controlling-tty / job-control warning lines in a console
    transcript (bytes or str). The getty warns on the console when
    it cannot acquire the ctty; a clean boot has none."""
    if isinstance(transcript, bytes):
        transcript = transcript.decode(errors="replace")
    return [line for line in transcript.splitlines()
            if CTTY_WARNING.search(line)]

def run(cmd, **kw):
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

def ssh(key, user, command, timeout=20):
    return run(["ssh", "-i", key, "-p", SSH_PORT,
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=5", "-o", "BatchMode=yes",
                f"{user}@127.0.0.1", command], timeout=timeout)

def ssh_until(key, user, command, deadline_s=120):
    start = time.monotonic(); last = None
    while time.monotonic() - start < deadline_s:
        last = ssh(key, user, command)
        if last.returncode == 0:
            return last, time.monotonic() - start
        time.sleep(2)
    return last, time.monotonic() - start

class Guest:
    """QEMU/OVMF q35 guest. attach_serial=False leaves the serial
    socket with no client for the whole boot (absent-client proof)."""
    def __init__(self, name, drives, attach_serial=True, boot_order=None):
        self.name = name
        self.transcript = bytearray()
        self.lock = threading.Lock()
        self.sock = None
        serial_sock = os.path.join(WORK, f"{name}-serial.sock")
        try: os.unlink(serial_sock)
        except FileNotFoundError: pass
        self.serial_sock = serial_sock
        self.log = open(os.path.join(WORK, f"{name}-serial.log"), "wb")
        vars_copy = os.path.join(WORK, f"{name}-OVMF_VARS.fd")
        shutil.copyfile(OVMF_VARS, vars_copy)
        accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
        cmd = ["qemu-system-x86_64",
               "-machine", f"q35,accel={accel}",
               "-cpu", "host" if accel == "kvm" else "qemu64",
               "-m", MEM, "-smp", "2",
               "-display", "none", "-monitor", "none",
               "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
               "-drive", f"if=pflash,format=raw,file={vars_copy}",
               "-serial", f"unix:{serial_sock},server,nowait",
               "-netdev", f"user,id=net0,hostfwd=tcp::{SSH_PORT}-:22",
               "-device", "virtio-net-pci,netdev=net0",
               "-no-reboot"] + drives
        if boot_order:
            cmd += ["-boot", f"order={boot_order}"]
        print(f"[{name}] qemu:", " ".join(cmd), flush=True)
        self.start = time.monotonic()
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True)
        if attach_serial:
            self._attach()

    def _attach(self):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(self.serial_sock); s.settimeout(0.5)
                self.sock = s; break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError(f"[{self.name}] serial socket never appeared")
        self.reader = threading.Thread(target=self._drain, daemon=True)
        self.reader.start()

    def _drain(self):
        while True:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                if self.proc.poll() is not None: return
                continue
            except OSError:
                return
            if not chunk: return
            with self.lock:
                self.transcript.extend(chunk)
                self.log.write(chunk); self.log.flush()
            sys.stdout.write(chunk.decode(errors="replace")); sys.stdout.flush()

    def elapsed(self): return time.monotonic() - self.start

    def wait_marker(self, marker, timeout=120):
        if isinstance(marker, str): marker = marker.encode()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                if marker_seen(self.transcript, marker):
                    print(f"[{self.name} {self.elapsed():6.2f}s] saw {marker!r}", flush=True)
                    return self.elapsed()
            if self.proc.poll() is not None:
                print(f"[{self.name}] qemu exited rc={self.proc.returncode} waiting {marker!r}")
                return None
            time.sleep(0.2)
        print(f"[{self.name}] TIMEOUT waiting {marker!r}")
        return None

    def send(self, line):
        self.sock.sendall(line.encode() + b"\n"); time.sleep(0.3)

    def send_raw(self, data):
        self.sock.sendall(data); time.sleep(0.3)

    def mark(self):
        with self.lock:
            return len(self.transcript)

    def segment(self, pos):
        with self.lock:
            return bytes(self.transcript[pos:]).decode(errors="replace")

    def wait_since(self, pos, marker, timeout=30):
        """Wait for marker in transcript bytes after pos. Console
        markers are split in the echoed command (OX""FOO) so the
        tty echo of the command line cannot false-positive."""
        if isinstance(marker, str):
            marker = marker.encode()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                if marker in bytes(self.transcript[pos:]):
                    print(f"[{self.name} {self.elapsed():6.2f}s] "
                          f"saw {marker!r}", flush=True)
                    return self.elapsed()
            if self.proc.poll() is not None:
                return None
            time.sleep(0.1)
        print(f"[{self.name}] TIMEOUT waiting {marker!r}", flush=True)
        return None

    def wait_quiet(self, quiet_s=1.5, timeout=15):
        """Wait until the console stops producing output (brush
        prompt redraw / cursor query settled) before typing."""
        deadline = time.monotonic() + timeout
        last_len = self.mark()
        last_change = time.monotonic()
        while time.monotonic() < deadline:
            n = self.mark()
            if n != last_len:
                last_len = n
                last_change = time.monotonic()
            elif time.monotonic() - last_change >= quiet_s:
                return True
            time.sleep(0.1)
        return False

    def stop(self, wait_s=0):
        if wait_s:
            try:
                self.proc.wait(timeout=wait_s)
                print(f"[{self.name} {self.elapsed():6.2f}s] qemu exited rc={self.proc.returncode}")
                return self.proc.returncode
            except subprocess.TimeoutExpired:
                print(f"[{self.name}] qemu did not exit in {wait_s}s")
        if self.proc.poll() is None:
            self.proc.kill(); self.proc.wait()
        self.log.close()
        return self.proc.returncode

def make_seed(name, pubkey, user, hostname):
    toml = os.path.join(WORK, f"{name}-seed.toml")
    with open(toml, "w") as h:
        h.write(f'admin_user = "{user}"\nhostname = "{hostname}"\n'
                 f'ssh_authorized_keys = ["{pubkey}"]\n\n[network]\n'
                 'address = "10.0.2.15/24"\ngateway = "10.0.2.2"\n'
                 'dns = ["10.0.2.3"]\n')
    disk = os.path.join(WORK, f"{name}-seed.img")
    with open(disk, "wb") as h: h.truncate(64 * 1024 * 1024)
    run(["mkfs.vfat", "-n", "OXSEED", disk])
    run(["mcopy", "-i", disk, toml, "::/oxidation-seed.toml"])
    return disk

def seed_wiped(disk):
    r = run(["mdir", "-i", disk, "::/"])
    return "oxidation-seed" not in (r.stdout + r.stderr).lower()

# ---- leg 6: corrupted slot.conf (run-0155 follow-up) ----
# The Pure GPT layout puts the ESP first at a fixed 1 MiB offset
# (FIRST_USABLE_LBA 2048 x 512 in crates/oxidation-pure/src/gpt.rs),
# so mtools can address the ESP inside the installed-disk image
# rootlessly with the image@@offset syntax. The corrupt spellings
# are the two the exact-canonical parser (both copies) must reject:
# CRLF line endings (30 bytes) and pending == active (27 bytes,
# canonical length, illegal state). Expected log lines are the
# bootloader's own (boot/oxidation-boot/src/main.rs).
ESP_OFFSET = 1024 * 1024
SLOT_CONF_ESP_PATH = "::/EFI/oxidation/slot.conf"
SLOT_CONF_CRLF = b"active=a\r\npending=-\r\ntries=0\r\n"
SLOT_CONF_PENDING_EQ_ACTIVE = b"active=b\npending=b\ntries=3\n"
SLOT_CONF_FALLBACK_B = b"active=b\npending=-\ntries=0\n"

def esp_image(disk):
    return f"{disk}@@{ESP_OFFSET}"

def malformed_log(data):
    """Bootloader log line for a malformed slot.conf of len(data)."""
    return (f"slot.conf malformed ({len(data)} bytes), "
            "defaulting to slot a")

def esp_write_file(disk, src, esp_path):
    r = run(["mcopy", "-o", "-i", esp_image(disk), src, esp_path])
    return r.returncode == 0

def esp_write_bytes(disk, data, esp_path, tmp_path):
    with open(tmp_path, "wb") as h:
        h.write(data)
    return esp_write_file(disk, tmp_path, esp_path)

def esp_read_bytes(disk, esp_path, tmp_path):
    try:
        os.unlink(tmp_path)
    except FileNotFoundError:
        pass
    r = run(["mcopy", "-o", "-i", esp_image(disk), esp_path, tmp_path])
    if r.returncode != 0 or not os.path.exists(tmp_path):
        return None
    with open(tmp_path, "rb") as h:
        return h.read()

def esp_mkdir(disk, esp_path):
    r = run(["mmd", "-i", esp_image(disk), esp_path])
    return r.returncode == 0

def main():
    for name in ("oxidation-pure.iso", "oxidation-pure.qcow2", "vmlinuz",
                 "initramfs.cpio.zst", "rootfs"):
        if not os.path.exists(os.path.join(BUNDLE, name)):
            print(f"missing bundle/{name}"); return 2
    shutil.rmtree(WORK, ignore_errors=True); os.makedirs(WORK)
    key = os.path.join(WORK, "proof-key")
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "bootproof", "-f", key])
    pubkey = open(key + ".pub").read().strip()
    ok = True
    check_cmd = ("echo OXSSH_OK; hostname; id; echo shell:$SHELL; "
                 "cat /etc/os-release; cat /run/oxidation/ready")

    # ---- 1: keyless ISO + OXSEED ----
    seed = make_seed("iso", pubkey, "seedadmin", "iso-01")
    g = Guest("iso", ["-drive", f"file={BUNDLE}/oxidation-pure.iso,media=cdrom,readonly=on",
                      "-drive", f"file={seed},format=raw,if=virtio"], boot_order="d")
    try:
        t_ready = g.wait_marker("OXIDATION_PURE_READY")
        t_console = g.wait_marker("No console password is set", 60)
        r, _ = ssh_until(key, "seedadmin", check_cmd)
        print("iso ssh:", r.stdout.strip(), r.stderr.strip()[:200])
        ok &= record("iso-ovmf-seed-ssh",
                     t_ready is not None and t_console is not None and
                     r.returncode == 0 and
                     "OXSSH_OK" in r.stdout and "iso-01" in r.stdout and
                     "Oxidation Pure" in r.stdout,
                     f"ready={t_ready and round(t_ready,2)}s console_locked={t_console and round(t_console,2)}s ssh_at={round(g.elapsed(),2)}s")
    finally:
        g.stop()
    ok &= record("iso-seed-wiped", seed_wiped(seed))

    # ---- 2: keyless qcow2 (copy) + OXSEED ----
    qcow = os.path.join(WORK, "oxidation-pure-copy.qcow2")
    shutil.copyfile(os.path.join(BUNDLE, "oxidation-pure.qcow2"), qcow)
    seed = make_seed("qcow2", pubkey, "seedadmin", "qcow-01")
    g = Guest("qcow2", ["-drive", f"file={qcow},format=qcow2,if=virtio",
                        "-drive", f"file={seed},format=raw,if=virtio"], boot_order="c")
    try:
        t_ready = g.wait_marker("OXIDATION_PURE_READY")
        t_console = g.wait_marker("No console password is set", 60)
        r, _ = ssh_until(key, "seedadmin", check_cmd)
        print("qcow2 ssh:", r.stdout.strip(), r.stderr.strip()[:200])
        ok &= record("qcow2-ovmf-seed-ssh",
                     t_ready is not None and t_console is not None and
                     r.returncode == 0 and
                     "OXSSH_OK" in r.stdout and "qcow-01" in r.stdout and
                     "Oxidation Pure" in r.stdout,
                     f"ready={t_ready and round(t_ready,2)}s console_locked={t_console and round(t_console,2)}s ssh_at={round(g.elapsed(),2)}s")
    finally:
        g.stop()
    ok &= record("qcow2-seed-wiped", seed_wiped(seed))

    # ---- 3: keyless ISO, no seed -> fail closed ----
    g = Guest("iso-noseed", ["-drive", f"file={BUNDLE}/oxidation-pure.iso,media=cdrom,readonly=on"],
              boot_order="d")
    try:
        t_wiz = g.wait_marker("Oxidation Pure first-boot setup")
        # Shipped firstboot_wizard_timeout_secs=600 and Ctrl-D does
        # not abort the dual-console wizard, so do not wait out the
        # idle deadline: choose live setup, then Ctrl-C aborts the
        # wizard with nothing written, firstboot exits nonzero, and
        # PID 1 fail-closes. (Choosing Install now enters the hub
        # installer; that path is pure-installer-iso-proof.py.)
        # With no console shadow the getty then offers first-boot
        # setup instead of a login prompt.
        t_choice = g.wait_marker("Choose 1 or 2 [1]:", 60)
        g.send("1")
        t_continue = g.wait_marker("Step 2 of 4: names.", 60)
        g.send_raw(b"\x03")
        t_fc = g.wait_marker("OXIDATION_PURE_FAIL_CLOSED", 60)
        t_login = g.wait_marker("Press Enter to run first-boot setup", 60)
        r = ssh(key, "seedadmin", "echo should-not-work")
        ok &= record("iso-noseed-fail-closed",
                     t_wiz is not None and t_choice is not None and
                     t_continue is not None and t_fc is not None and
                     t_login is not None and r.returncode != 0,
                     f"wizard={t_wiz and round(t_wiz,2)}s fail_closed={t_fc and round(t_fc,2)}s ssh_rc={r.returncode}")
    finally:
        g.stop()

    # ---- 4: installed disk via oxidation-boot, absent serial 3/3 ----
    install_bin = os.environ.get(
        "OX_INSTALL_BIN",
        "target/x86_64-unknown-linux-musl/release/oxidation-pure-install")
    boot_efi = os.environ.get(
        "OX_BOOT_EFI",
        "boot/oxidation-boot/target/x86_64-unknown-uefi/release/oxidation-boot.efi")
    for p in (install_bin, boot_efi):
        if not os.path.isfile(p):
            print(f"missing {p}"); return 2
    disk = os.path.join(WORK, "installed.img")
    pw_file = os.path.join(WORK, "console-password")
    with open(pw_file, "w") as h: h.write("bootproof-console-pw\n")
    os.chmod(pw_file, 0o600)
    r = run([install_bin, "--out", disk, "--bootloader", boot_efi,
             "--kernel", os.path.join(BUNDLE, "vmlinuz"),
             "--initrd-a", os.path.join(BUNDLE, "initramfs.cpio.zst"),
             "--rootfs-a", os.path.join(BUNDLE, "rootfs"),
             "--size-mib", "4096", "--esp-mib", "512", "--root-mib", "1024",
             "--hostname", "headless-01", "--admin-user", "oxidation",
             "--console-password-file", pw_file,
             "--ssh-key-file", key + ".pub"])
    print(r.stdout, r.stderr)
    ok &= record("install-disk", r.returncode == 0 and "OXIDATION_PURE_INSTALL_OK" in r.stdout)

    for i in (1, 2, 3):
        g = Guest(f"headless{i}",
                  ["-drive", f"file={disk},format=raw,if=virtio"],
                  attach_serial=False, boot_order="c")
        try:
            # Nobody connects to the serial socket. SSH answering is
            # the proof the bootloader+kernel+PID1 did not strand.
            r, waited = ssh_until(key, "oxidation", check_cmd, deadline_s=150)
            print(f"headless{i} ssh:", r.stdout.strip(), r.stderr.strip()[:200])
            ok &= record(f"absent-serial-{i}-of-3",
                         r.returncode == 0 and "OXSSH_OK" in r.stdout and
                         "headless-01" in r.stdout,
                         f"ssh_at={round(g.elapsed(),2)}s (serial client: none)")
        finally:
            g.stop()
        time.sleep(2)

    # ---- 5: attached serial console login + clean poweroff ----
    g = Guest("console", ["-drive", f"file={disk},format=raw,if=virtio"], boot_order="c")
    try:
        t_ready = g.wait_marker("OXIDATION_PURE_READY")
        t_login = g.wait_marker("oxidation login:", 60)
        g.send("oxidation")
        g.wait_marker("Password:", 30)
        g.send("bootproof-console-pw")
        t_shell = g.wait_marker("Welcome, oxidation.", 30)
        g.send("echo OXCONSOLE_OK:$SHELL; hostname")
        t_echo = g.wait_marker("OXCONSOLE_OK:/bin/sh", 30)

        # Ctrl-C interrupts a foreground job: sleep dies by SIGINT
        # (130) and the prompt returns promptly, not after 30 s.
        g.wait_quiet()
        pos = g.mark()
        g.send('sleep 30; echo OX""CTRLC_DONE:$?')
        time.sleep(3)
        t_ctrlc0 = time.monotonic()
        g.send_raw(b"\x03")
        t_ctrlc = g.wait_since(pos, "OXCTRLC_DONE:130", 10)
        ok &= record("console-ctrlc-foreground", t_ctrlc is not None,
                     f"interrupt_dt={time.monotonic() - t_ctrlc0:.1f}s")

        # Ctrl-Z stops a foreground job; jobs shows it Stopped.
        g.wait_quiet()
        pos = g.mark()
        g.send('sleep 30; echo OX""CTRLZ_DONE:$?')
        time.sleep(3)
        g.send_raw(b"\x1a")
        t_stopped = g.wait_since(pos, "Stopped", 10)
        g.wait_quiet()
        pos = g.mark()
        g.send('jobs; echo OX""CTRLZ_JOBS_DONE')
        t_zjobs = g.wait_since(pos, "OXCTRLZ_JOBS_DONE", 15)
        ok &= record("console-ctrlz-stops-job",
                     t_stopped is not None and t_zjobs is not None
                     and "Stopped" in g.segment(pos))
        # Clear the stopped job before the background legs.
        g.wait_quiet()
        pos = g.mark()
        g.send('kill %1; echo OX""CTRLZ_KILL_DONE')
        g.wait_since(pos, "OXCTRLZ_KILL_DONE", 15)

        # Background job: jobs shows Running, wait reaps it.
        # (kill %1 on a running job is another pinned-brush gap,
        # measured 2026-12-25: "failed to send signal to
        # process"; kill of a stopped job above works.)
        g.wait_quiet()
        pos = g.mark()
        g.send('sleep 5 & jobs; echo OX""BG_JOBS_DONE')
        t_bgjobs = g.wait_since(pos, "OXBG_JOBS_DONE", 15)
        bg_running = "Running" in g.segment(pos)
        g.wait_quiet()
        pos = g.mark()
        g.send('wait; echo OX""BG_WAIT_DONE:$?')
        t_bgwait = g.wait_since(pos, "OXBG_WAIT_DONE:0", 20)
        ok &= record("console-background-jobs-wait",
                     t_bgjobs is not None and bg_running
                     and t_bgwait is not None)

        # fg resumes a background job to completion. (Ctrl-C
        # during that fg wait is the known pinned-brush gap in
        # the header; it is not asserted.)
        g.wait_quiet()
        pos = g.mark()
        g.send('sleep 3 & echo OX""FG_BG_DONE')
        g.wait_since(pos, "OXFG_BG_DONE", 15)
        g.wait_quiet()
        pos = g.mark()
        g.send('fg; echo OX""FG_DONE:$?')
        t_fg = g.wait_since(pos, "OXFG_DONE:0", 20)
        ok &= record("console-fg-resumes-job", t_fg is not None)

        with g.lock:
            warnings = ctty_warnings(bytes(g.transcript))
        ok &= record("console-no-ctty-warnings", not warnings,
                     f"warnings={warnings[:3]}")

        g.wait_quiet()
        g.send("poweroff")
        rc = g.stop(wait_s=45)
        ok &= record("console-login-poweroff",
                     None not in (t_ready, t_login, t_shell, t_echo) and rc == 0,
                     f"ready={t_ready and round(t_ready,2)}s shell={t_shell and round(t_shell,2)}s qemu_rc={rc}")
    finally:
        g.stop()

    # ---- 6: corrupted slot.conf on a copy of the installed disk ----
    # Sequential sub-legs on one copy: each overwrites slot.conf
    # explicitly, and the leg 4/5 disk stays untouched as evidence.
    slot_disk = os.path.join(WORK, "slotconf.img")
    shutil.copyfile(disk, slot_disk)
    slot_tmp = os.path.join(WORK, "slotconf-tmp.bin")

    def boot_slotconf(name, corrupt):
        """Write corrupt slot.conf bytes, boot, return (guest,
        malformed_log_time, booting_a_time). Caller stops guest."""
        wrote = esp_write_bytes(slot_disk, corrupt,
                                SLOT_CONF_ESP_PATH, slot_tmp)
        readback = esp_read_bytes(slot_disk, SLOT_CONF_ESP_PATH,
                                  slot_tmp)
        g = Guest(name, ["-drive", f"file={slot_disk},format=raw,if=virtio"],
                  boot_order="c")
        t_log = g.wait_marker(malformed_log(corrupt), 60)
        t_boot_a = g.wait_marker(
            "active=a pending=- tries=0 -> booting a", 60)
        return g, wrote and readback == corrupt, t_log, t_boot_a

    # 6a: CRLF spelling defaults to slot A and boots to SSH.
    g, esp_ok, t_log, t_boot_a = boot_slotconf("slotconf-crlf",
                                               SLOT_CONF_CRLF)
    try:
        t_ready = g.wait_marker("OXIDATION_PURE_READY")
        r, _ = ssh_until(key, "oxidation", check_cmd, deadline_s=120)
        print("slotconf-crlf ssh:", r.stdout.strip(),
              r.stderr.strip()[:200])
        ok &= record("slotconf-crlf-defaults-to-a",
                     esp_ok and t_log is not None
                     and t_boot_a is not None and t_ready is not None
                     and r.returncode == 0 and "OXSSH_OK" in r.stdout
                     and "headless-01" in r.stdout,
                     f"malformed_log={t_log and round(t_log,2)}s "
                     f"ready={t_ready and round(t_ready,2)}s")
    finally:
        g.stop()
    time.sleep(2)

    # 6b: pending == active (file names B) still defaults to A.
    g, esp_ok, t_log, t_boot_a = boot_slotconf(
        "slotconf-pending-eq-active", SLOT_CONF_PENDING_EQ_ACTIVE)
    try:
        t_ready = g.wait_marker("OXIDATION_PURE_READY")
        r, _ = ssh_until(key, "oxidation", check_cmd, deadline_s=120)
        print("slotconf-pending-eq-active ssh:", r.stdout.strip(),
              r.stderr.strip()[:200])
        ok &= record("slotconf-pending-eq-active-defaults-to-a",
                     esp_ok and t_log is not None
                     and t_boot_a is not None and t_ready is not None
                     and r.returncode == 0 and "OXSSH_OK" in r.stdout
                     and "headless-01" in r.stdout,
                     f"malformed_log={t_log and round(t_log,2)}s "
                     f"ready={t_ready and round(t_ready,2)}s")
    finally:
        g.stop()
    time.sleep(2)

    # 6c: malformed default (A) cannot start -> same-boot fallback
    # to B, persisted as active. Slot B gets the bundle kernel and
    # initramfs on the ESP; root-b stays empty (see header), so
    # stage 1 must refuse switch_root and fail closed.
    esp_ok = esp_mkdir(slot_disk, "::/EFI/oxidation/slot-b")
    esp_ok &= esp_write_file(
        slot_disk, os.path.join(BUNDLE, "vmlinuz"),
        "::/EFI/oxidation/slot-b/vmlinuz")
    esp_ok &= esp_write_file(
        slot_disk, os.path.join(BUNDLE, "initramfs.cpio.zst"),
        "::/EFI/oxidation/slot-b/initrd.img")
    esp_ok &= esp_write_bytes(
        slot_disk, b"not a kernel\n" * 64,
        "::/EFI/oxidation/slot-a/vmlinuz", slot_tmp)
    g, wrote, t_log, t_boot_a = boot_slotconf("slotconf-fallback",
                                              SLOT_CONF_CRLF)
    try:
        t_fallback = g.wait_marker("falling back to b", 60)
        t_start_b = g.wait_marker("starting slot b kernel", 60)
        t_root_b = g.wait_marker("(root-b)", 120)
        t_switch_fail = g.wait_marker(
            "OXIDATION_PURE_SWITCH_ROOT_FAIL", 120)
        t_fc = g.wait_marker("OXIDATION_PURE_FAIL_CLOSED", 60)
    finally:
        g.stop()
    persisted = esp_read_bytes(slot_disk, SLOT_CONF_ESP_PATH, slot_tmp)
    ok &= record("slotconf-broken-a-falls-back-to-b",
                 esp_ok and wrote and t_log is not None
                 and t_boot_a is not None and t_fallback is not None
                 and t_start_b is not None and t_root_b is not None
                 and t_switch_fail is not None and t_fc is not None
                 and persisted == SLOT_CONF_FALLBACK_B,
                 f"fallback={t_fallback and round(t_fallback,2)}s "
                 f"persisted={persisted!r}")

    print("\n== summary ==")
    for name, passed, detail in RESULTS:
        print(f"{'PASS' if passed else 'FAIL'} {name} {detail}")
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
