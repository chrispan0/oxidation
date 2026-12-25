#!/usr/bin/env python3
"""First-boot seed proof for Oxidation Pure (alpha track).

Proves the keyless first-run paths end to end under QEMU/OVMF:

  A. Keyless ISO + OXSEED seed disk (FAT, label OXSEED,
     oxidation-seed.toml with admin user, hostname, SSH key and
     static IPv4): first boot applies the seed, services start,
     SSH login as the seed admin works, and the seed file is
     wiped from the seed disk afterwards.
  B. Keyless ISO with no seed: the console wizard appears, an
     EOF/abort leaves the machine fail-closed
     (OXIDATION_PURE_FAIL_CLOSED, SSH unreachable), console
     rescue login prompt still offered.
  C. Direct-kernel keyless boot with ox.wizard_timeout=5 and no
     input at all: wizard times out, fail-closed.
  D. Direct-kernel keyless boot answering the wizard on the
     serial console (username, hostname, pasted SSH key, YES):
     identity is written, services start, SSH login works.
  E. Keyless ISO + NoCloud cidata seed disk (meta-data/user-data
     with a named user): first boot applies it, SSH login works.

Usage: scripts/pure-seed-proof.py [bundle-dir] [work-dir]
  bundle-dir  keyless bundle with vmlinuz, initramfs.cpio.zst and
              oxidation-pure.iso (default output/pure-seed)
  work-dir    scratch (default output/pure-seed-proof)
Env: OX_PURE_SSH_PORT=12225 OX_PURE_MEM=1024
     OVMF_CODE=/usr/share/edk2/ovmf/OVMF_CODE.fd
     OVMF_VARS=/usr/share/edk2/ovmf/OVMF_VARS.fd
Build the bundle with:
  OX_PURE_KEYLESS=1 OX_PURE_OUT=output/pure-seed scripts/pure-build-vm.sh
  OX_PURE_OUT=output/pure-seed scripts/pure-build-iso.sh
"""
import os
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pure_serial_markers import marker_seen  # noqa: E402

BUNDLE = sys.argv[1] if len(sys.argv) > 1 else "output/pure-seed"
WORK = sys.argv[2] if len(sys.argv) > 2 else "output/pure-seed-proof"
SSH_PORT = os.environ.get("OX_PURE_SSH_PORT", "12225")
MEM = os.environ.get("OX_PURE_MEM", "1024")
OVMF_CODE = os.environ.get("OVMF_CODE", "/usr/share/edk2/ovmf/OVMF_CODE.fd")
OVMF_VARS = os.environ.get("OVMF_VARS", "/usr/share/edk2/ovmf/OVMF_VARS.fd")


def run(cmd, **kwargs):
    print("+", " ".join(cmd))
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


class Guest:
    """One QEMU boot with a serial socket transcript."""

    def __init__(self, name, extra_args, kernel_boot=False, wizard_timeout=5):
        self.name = name
        self.transcript = bytearray()
        self.serial_sock = os.path.join(WORK, f"{name}-serial.sock")
        self.serial_log = open(os.path.join(WORK, f"{name}-serial.log"), "wb")
        try:
            os.unlink(self.serial_sock)
        except FileNotFoundError:
            pass
        accel = "kvm" if os.access("/dev/kvm", os.W_OK) else "tcg"
        cmd = [
            "qemu-system-x86_64",
            "-machine", f"accel={accel}",
            "-cpu", "host" if accel == "kvm" else "qemu64",
            "-m", MEM, "-smp", "2",
            "-display", "none", "-monitor", "none",
            "-serial", f"unix:{self.serial_sock},server,nowait",
            "-netdev", f"user,id=net0,hostfwd=tcp::{SSH_PORT}-:22",
            "-device", "virtio-net-pci,netdev=net0",
            "-no-reboot",
        ]
        if kernel_boot:
            cmd += [
                "-kernel", os.path.join(BUNDLE, "vmlinuz"),
                "-initrd", os.path.join(BUNDLE, "initramfs.cpio.zst"),
                "-append",
                f"console=ttyS0,115200 ox.ip=dhcp ox.wizard_timeout={wizard_timeout} "
                "panic=-1 quiet",
            ]
        cmd += extra_args
        print(f"[{name}] qemu:", " ".join(cmd))
        self.start = time.monotonic()
        self.proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.sock = self._connect()

    def _connect(self):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.connect(self.serial_sock)
                sock.settimeout(0.5)
                return sock
            except OSError:
                time.sleep(0.1)
        raise RuntimeError(f"[{self.name}] serial socket never appeared")

    def pump_until(self, marker, timeout=60):
        if isinstance(marker, str):
            marker = marker.encode()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if marker_seen(self.transcript, marker):
                elapsed = time.monotonic() - self.start
                print(f"[{self.name} {elapsed:6.2f}s] saw {marker.decode()!r}")
                return True
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                if self.proc.poll() is not None:
                    break
                continue
            if not chunk:
                break
            self.transcript.extend(chunk)
            self.serial_log.write(chunk)
            self.serial_log.flush()
            sys.stdout.write(chunk.decode(errors="replace"))
            sys.stdout.flush()
        print(f"[{self.name}] TIMEOUT waiting for {marker.decode()!r}")
        return False

    def send(self, line):
        self.sock.sendall(line.encode() + b"\n")
        time.sleep(0.3)

    def send_raw(self, data):
        self.sock.sendall(data)
        time.sleep(0.3)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self.serial_log.close()


def ssh(key, user, command):
    return run(["ssh", "-i", key, "-p", SSH_PORT,
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=5", "-o", "BatchMode=yes",
                f"{user}@127.0.0.1", command], timeout=30)


def ssh_until(key, user, command, attempts=15):
    for _ in range(attempts):
        result = ssh(key, user, command)
        if result.returncode == 0:
            return result
        time.sleep(1)
    return result


def iso_args(name, seed_disk=None):
    vars_copy = os.path.join(WORK, f"{name}-OVMF_VARS.fd")
    shutil.copyfile(OVMF_VARS, vars_copy)
    args = [
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"if=pflash,format=raw,file={vars_copy}",
        "-drive",
        f"file={os.path.join(BUNDLE, 'oxidation-pure.iso')},"
        "media=cdrom,readonly=on",
        "-boot", "order=d",
    ]
    if seed_disk:
        args += ["-drive", f"file={seed_disk},format=raw,if=virtio"]
    return args


def main():
    for name in ("vmlinuz", "initramfs.cpio.zst", "oxidation-pure.iso"):
        if not os.path.isfile(os.path.join(BUNDLE, name)):
            print(f"missing {BUNDLE}/{name}; build the keyless bundle first")
            return 2
    for tool in ("mkfs.vfat", "mcopy", "mdir", "ssh-keygen"):
        if shutil.which(tool) is None:
            print(f"missing host tool {tool}")
            return 2

    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    key = os.path.join(WORK, "seed-key")
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
         "-C", "pure-seed-proof", "-f", key])
    with open(key + ".pub") as handle:
        pubkey = handle.read().strip()

    ok = True

    # ---- A: keyless ISO + OXSEED seed disk --------------------
    print("\n== A: keyless ISO + OXSEED seed disk ==")
    seed_toml = os.path.join(WORK, "oxidation-seed.toml")
    with open(seed_toml, "w") as handle:
        handle.write(
            'admin_user = "seedadmin"\n'
            'hostname = "seed-01"\n'
            f'ssh_authorized_keys = ["{pubkey}"]\n'
            "\n[network]\n"
            'address = "10.0.2.15/24"\n'
            'gateway = "10.0.2.2"\n'
            'dns = ["10.0.2.3"]\n'
        )
    seed_disk = os.path.join(WORK, "seed.img")
    with open(seed_disk, "wb") as handle:
        handle.truncate(64 * 1024 * 1024)
    run(["mkfs.vfat", "-n", "OXSEED", seed_disk])
    run(["mcopy", "-i", seed_disk, seed_toml, "::/oxidation-seed.toml"])
    guest = Guest("seed", iso_args("seed", seed_disk))
    try:
        ok &= guest.pump_until("OXIDATION_SEED_VOLUME label=OXSEED")
        ok &= guest.pump_until("seed=oxseed")
        ok &= guest.pump_until("admin=seedadmin")
        ok &= guest.pump_until("network config from var: mode=Static")
        ok &= guest.pump_until("OXIDATION_PURE_READY")
        result = ssh_until(key, "seedadmin", "cat /etc/os-release")
        print("ssh os-release:", result.stdout.strip(), result.stderr.strip())
        ok &= result.returncode == 0 and "Oxidation Pure" in result.stdout
        result = ssh(key, "seedadmin", "hostname")
        print("ssh hostname:", result.stdout.strip())
        ok &= "seed-01" in result.stdout
        # SSH poweroff is refused by design (console admin only);
        # the seed wipe already flushed via firstboot's unmount,
        # so killing QEMU here loses nothing.
        guest.stop()
    finally:
        guest.stop()
    listing = run(["mdir", "-i", seed_disk, "::/"])
    print("seed disk after boot:\n", listing.stdout, listing.stderr)
    if "oxidation-seed" in (listing.stdout + listing.stderr).lower():
        print("FAIL: seed file was not wiped from OXSEED disk")
        ok = False
    else:
        print("[seed] seed file wiped from OXSEED disk")

    # ---- B: keyless ISO, no seed, wizard abort ----------------
    print("\n== B: keyless ISO, no seed (fail closed) ==")
    guest = Guest("noseed", iso_args("noseed"))
    try:
        ok &= guest.pump_until("Oxidation Pure first-boot setup")
        guest.send_raw(b"\x04")  # Ctrl-D: EOF at the first prompt
        ok &= guest.pump_until("OXIDATION_FIRSTBOOT_FAIL")
        ok &= guest.pump_until("OXIDATION_PURE_FAIL_CLOSED")
        ok &= guest.pump_until("OXIDATION_PURE_READY")
        ok &= guest.pump_until("login:", timeout=30)
        result = ssh(key, "seedadmin", "cat /etc/os-release")
        print("ssh with no seed rc:", result.returncode,
              result.stderr.strip()[:200])
        if result.returncode == 0:
            print("FAIL: SSH reachable on a fail-closed boot")
            ok = False
    finally:
        guest.stop()

    # ---- C: wizard timeout, no input --------------------------
    print("\n== C: wizard timeout with no input (fail closed) ==")
    guest = Guest("timeout", [], kernel_boot=True)
    try:
        ok &= guest.pump_until("Oxidation Pure first-boot setup", timeout=60)
        ok &= guest.pump_until("wizard timed out", timeout=60)
        ok &= guest.pump_until("OXIDATION_PURE_FAIL_CLOSED", timeout=30)
    finally:
        guest.stop()

    # ---- D: wizard success over serial console ----------------
    print("\n== D: console wizard success ==")
    guest = Guest("wizard", [], kernel_boot=True, wizard_timeout=60)
    try:
        # 60s wizard deadline for this boot (ISO default is 120s).
        ok &= guest.pump_until("Admin username", timeout=60)
        guest.send("wizadmin")
        ok &= guest.pump_until("Hostname", timeout=15)
        guest.send("wiz-01")
        ok &= guest.pump_until("Choose 1, 2 or 3", timeout=15)
        guest.send("1")
        ok &= guest.pump_until("Paste SSH public key", timeout=15)
        guest.send(pubkey)
        ok &= guest.pump_until("Another key", timeout=15)
        guest.send("")
        ok &= guest.pump_until("Type YES", timeout=15)
        guest.send("YES")
        ok &= guest.pump_until("seed=wizard", timeout=60)
        ok &= guest.pump_until("admin=wizadmin", timeout=15)
        ok &= guest.pump_until("OXIDATION_PURE_READY", timeout=60)
        result = ssh_until(key, "wizadmin", "cat /etc/os-release")
        print("ssh os-release:", result.stdout.strip(), result.stderr.strip())
        ok &= result.returncode == 0 and "Oxidation Pure" in result.stdout
        guest.stop()
    finally:
        guest.stop()

    # ---- E: keyless ISO + NoCloud cidata seed disk ------------
    print("\n== E: keyless ISO + NoCloud cidata seed disk ==")
    meta = os.path.join(WORK, "meta-data")
    user = os.path.join(WORK, "user-data")
    with open(meta, "w") as handle:
        handle.write("instance-id: iid-seed-proof\nlocal-hostname: cloud-01\n")
    with open(user, "w") as handle:
        handle.write(
            "#cloud-config\nusers:\n  - name: cloudadmin\n"
            f"    ssh_authorized_keys:\n      - {pubkey}\n"
        )
    cidata_disk = os.path.join(WORK, "cidata.img")
    with open(cidata_disk, "wb") as handle:
        handle.truncate(64 * 1024 * 1024)
    run(["mkfs.vfat", "-n", "CIDATA", cidata_disk])
    run(["mcopy", "-i", cidata_disk, meta, "::/meta-data"])
    run(["mcopy", "-i", cidata_disk, user, "::/user-data"])
    guest = Guest("cidata", iso_args("cidata", cidata_disk))
    try:
        ok &= guest.pump_until("seed=nocloud")
        ok &= guest.pump_until("admin=cloudadmin")
        ok &= guest.pump_until("OXIDATION_PURE_READY")
        result = ssh_until(key, "cloudadmin", "cat /etc/os-release")
        print("ssh os-release:", result.stdout.strip(), result.stderr.strip())
        ok &= result.returncode == 0 and "Oxidation Pure" in result.stdout
    finally:
        guest.stop()

    print("\nRESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
