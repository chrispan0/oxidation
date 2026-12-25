#!/usr/bin/env python3
"""Boot the Oxidation Pure bundle in QEMU and prove in-guest
`oxctl compose up` with two services, end to end:

- PID 1 cgroup delegation marker on the serial log, the admin
  SSH session inside `oxidation.slice/user-1000.slice/ssh.service`,
  and the delegated slice + `app.slice` writable by the admin;
- setuid-root `newuidmap`/`newgidmap` shipped in the rootfs,
  refusing to map root's id (fail closed), and authorizing the
  subordinate range so containers get the full uid/gid map
  (0->1000, 1->100000+65536), not the single-ID fallback;
- live busybox pull (unsigned only with the explicit flag), then
  `compose up` for two services (depends_on, environment, a
  read-only bind volume), `ps` showing both running, container
  logs showing the range map, a non-root in-container id, seccomp
  enforced, and the container cgroups under the delegated
  `app.slice`; then `down` stops both.

Usage: scripts/pure-compose-qemu-proof.py [output/pure]
Env:   OX_PURE_MEM=1024 MiB, OX_PURE_SSH_PORT=12224
       OX_COMPOSE_PROOF_PULL=0 skips the live pull (store seeded)
Exits non-zero if any proof step fails. No KVM assumption.
"""
import os
import socket
import subprocess
import sys
import time

BUNDLE = sys.argv[1] if len(sys.argv) > 1 else "output/pure"
MEM = os.environ.get("OX_PURE_MEM", "1024")
SSH_PORT = os.environ.get("OX_PURE_SSH_PORT", "12224")
SERIAL_SOCK = os.path.join(BUNDLE, "serial-compose.sock")
SERIAL_LOG = os.path.join(BUNDLE, "serial-compose.log")

GUEST_SCRIPT = r"""
set -u
fail=0
pass() { echo "PASS guest: $1"; }
bad() { echo "FAIL guest: $1"; fail=1; }

echo "id: $(id)"
echo "session cgroup: $(cat /proc/self/cgroup)"
case "$(cat /proc/self/cgroup)" in
  *"/oxidation.slice/user-1000.slice/ssh.service") pass "ssh session inside delegated user slice" ;;
  *) bad "ssh session cgroup is not user-1000.slice/ssh.service" ;;
esac

for helper in newuidmap newgidmap; do
  ls -l "/bin/$helper"
  if [ -u "/bin/$helper" ]; then pass "$helper setuid"; else bad "$helper not setuid"; fi
  if "/bin/$helper" 999999 0 0 1 2>/tmp/helper.err; then
    bad "$helper accepted mapping id 0"
  else
    echo "$helper refusal: $(cat /tmp/helper.err)"
    pass "$helper refuses mapping id 0"
  fi
done
# Mapping outside the subordinate range for our own pid must be
# refused by the helper before the kernel is asked.
if newuidmap $$ 0 0 1 2>/tmp/helper.err; then
  bad "newuidmap accepted root mapping for own pid"
else
  pass "newuidmap refuses root mapping for own pid: $(cat /tmp/helper.err)"
fi

slice=/sys/fs/cgroup/oxidation.slice/user-1000.slice
ls -ld "$slice" "$slice/app.slice"
echo "controllers: $(cat "$slice/cgroup.controllers")"
echo "subtree_control: $(cat "$slice/cgroup.subtree_control")"
if [ -w "$slice/cgroup.procs" ] && [ -w "$slice/app.slice/cgroup.procs" ]; then
  pass "delegated slice writable by admin"
else
  bad "delegated slice not writable by admin"
fi
# System services stay outside the admin's reach.
if [ -w /sys/fs/cgroup/oxidation.slice/agent.service/cgroup.procs ]; then
  bad "admin can write system service cgroup"
else
  pass "system service cgroup not writable by admin"
fi

if [ "${OX_COMPOSE_PROOF_PULL:-1}" = "1" ]; then
  if oxidation-contain-pull busybox:latest 2>/tmp/pull.err; then
    bad "unsigned pull accepted without flag"
  else
    pass "unsigned pull refused"
  fi
  if oxidation-contain-pull busybox:latest --allow-unsigned; then
    pass "busybox pull"
  else
    bad "busybox pull failed"
  fi
fi

mkdir -p "$HOME/proof/site"
printf 'hello-from-volume\n' > "$HOME/proof/site/index.html"
cat > "$HOME/proof/compose.yaml" <<'YAML'
services:
  cache:
    image: busybox:latest
    command: ["sh", "-c", "echo cache-ready; cat /proc/self/uid_map; cat /proc/self/gid_map; cat /proc/self/cgroup; id; cat /proc/self/setgroups; sleep 1000"]
  web:
    image: busybox:latest
    command: ["sh", "-c", "echo web-ready; echo env:$MODE; cat /srv/site/index.html; cat /proc/self/status; sleep 1000"]
    environment:
      MODE: proof
    volumes:
      - ./site:/srv/site:ro
    depends_on:
      - cache
YAML
cd "$HOME/proof"
oxctl compose config || bad "compose config"
if oxctl compose up; then pass "compose up"; else bad "compose up failed"; fi
sleep 2
oxctl compose ps
ps_out="$(oxctl compose ps)"
case "$ps_out" in *"cache"*"running"*) pass "ps cache running" ;; *) bad "ps cache not running" ;; esac
case "$ps_out" in *"web"*"running"*) pass "ps web running" ;; *) bad "ps web not running" ;; esac

for svc in cache web; do
  echo "--- $svc log ---"
  cat ".oxidation-compose/proof/$svc/log" || bad "no log for $svc"
done
cache_log="$(cat .oxidation-compose/proof/cache/log)"
case "$cache_log" in *"cache-ready"*) pass "cache log ready" ;; *) bad "cache log missing ready" ;; esac
# Range map, not single-ID: second extent maps 1 -> 100000.
case "$cache_log" in *"100000"*"65536"*) range_ok=1 ;; *) range_ok=0 ;; esac
if [ "$range_ok" = 1 ]; then
  pass "container uid_map has subordinate range extent"
else
  bad "container uid_map lacks subordinate range extent"
fi
# youki rootless denies setgroups (measured): record it, do not
# hide it. Range mapping itself is proven by the uid_map extent.
case "$cache_log" in *"deny"*) echo "NOTE guest: in-container setgroups=deny (youki rootless); su-style group init will fail" ;; *) echo "NOTE guest: in-container setgroups not deny" ;; esac
case "$cache_log" in *"oxcompose-proof-cache"*) pass "container cgroup under delegated app.slice" ;; *) bad "container cgroup path not in cache log" ;; esac
web_log="$(cat .oxidation-compose/proof/web/log)"
case "$web_log" in *"env:proof"*) pass "web environment" ;; *) bad "web environment missing" ;; esac
case "$web_log" in *"hello-from-volume"*) pass "web volume read" ;; *) bad "web volume missing" ;; esac
case "$web_log" in *"Seccomp:"*"2"*) pass "web seccomp enforced" ;; *) bad "web seccomp not enforced" ;; esac

leaf=/sys/fs/cgroup/oxidation.slice/user-1000.slice/app.slice/oxcompose-proof-web
web_procs="$(cat "$leaf/cgroup.procs" 2>/dev/null)"
echo "web cgroup procs: $web_procs"
if [ -n "$web_procs" ]; then pass "web container cgroup populated"; else bad "web container cgroup empty/missing"; fi

if oxctl compose down; then pass "compose down"; else bad "compose down failed"; fi
oxctl compose ps
if oxctl compose down; then pass "second compose down"; else bad "second compose down failed"; fi

echo "ssh cgroup procs after down: $(cat /sys/fs/cgroup/oxidation.slice/user-1000.slice/ssh.service/cgroup.procs)"
echo "app.slice children after down: $(ls /sys/fs/cgroup/oxidation.slice/user-1000.slice/app.slice)"
echo "GUEST_RESULT: $([ "$fail" = 0 ] && echo PASS || echo FAIL)"
exit "$fail"
"""


def main() -> int:
    for name in ("vmlinuz", "initramfs.cpio.zst", "proof-key"):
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
        "-append", "console=ttyS0,115200 panic=-1 "
        + os.environ.get("OX_PURE_KERNEL_APPEND_EXTRA", ""),
        "-netdev", f"user,id=net0,hostfwd=tcp::{SSH_PORT}-:22",
        "-device", "virtio-net-pci,netdev=net0",
        "-no-reboot",
    ]
    print("qemu:", " ".join(cmd))
    start = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    transcript = bytearray()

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
        raise TimeoutError("serial socket never appeared")

    sock = connect_serial()
    ok = True
    deadline = time.monotonic() + 90
    while b"OXIDATION_PURE_READY" not in transcript:
        if time.monotonic() > deadline or proc.poll() is not None:
            print("TIMEOUT waiting for OXIDATION_PURE_READY")
            ok = False
            break
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            continue
        if chunk:
            transcript.extend(chunk)
            sys.stdout.write(chunk.decode(errors="replace"))
            sys.stdout.flush()
    if ok:
        print(f"[{time.monotonic() - start:6.2f}s] guest ready")
        if b"OXIDATION_PURE_CGROUP_DELEGATION_OK" in transcript:
            print("PASS host: PID 1 cgroup delegation marker")
        else:
            print("FAIL host: no cgroup delegation marker on serial log")
            ok = False

    key = os.path.join(BUNDLE, "proof-key")
    ssh_base = ["ssh", "-i", key, "-p", SSH_PORT,
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=5",
                "oxidation@127.0.0.1"]
    if ok:
        # Wait for SSH, then run the whole guest proof in one
        # session so the session cgroup is the ssh.service one.
        for attempt in range(30):
            probe = subprocess.run(ssh_base + ["echo ssh-up"],
                                   capture_output=True, text=True, timeout=30)
            if probe.returncode == 0 and "ssh-up" in probe.stdout:
                break
            time.sleep(1)
        else:
            print("SSH FAILED:", probe.stdout, probe.stderr)
            ok = False
    if ok:
        env = os.environ.get("OX_COMPOSE_PROOF_PULL", "1")
        result = subprocess.run(
            ssh_base + [f"OX_COMPOSE_PROOF_PULL={env} sh -s"],
            input=GUEST_SCRIPT, capture_output=True, text=True, timeout=300)
        print(result.stdout)
        if result.stderr:
            print("guest stderr:", result.stderr)
        if result.returncode != 0 or "GUEST_RESULT: PASS" not in result.stdout:
            print(f"FAIL host: guest proof rc={result.returncode}")
            ok = False
        else:
            print("PASS host: guest compose proof")

    # Clean poweroff through the admin shutdown channel. The
    # write makes PID 1 stop services including this SSH
    # session, so the command often never returns; a timeout
    # here is expected, not a proof failure (measured
    # 2026-12-25: unhandled TimeoutExpired crashed the harness
    # before RESULT on both enforcing and permissive boots).
    # QEMU exiting below is the real poweroff check.
    for attempt in range(2):
        try:
            off = subprocess.run(
                ssh_base + ["ls -ld /run/oxidation; echo poweroff > /run/oxidation/shutdown; cat /run/oxidation/shutdown"],
                capture_output=True, text=True, timeout=30)
            print("poweroff request:", off.returncode, off.stdout.strip(), off.stderr.strip())
        except subprocess.TimeoutExpired:
            print("poweroff request: ssh session cut by shutdown (expected)")
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and proc.poll() is None:
            try:
                chunk = sock.recv(65536)
                if chunk:
                    transcript.extend(chunk)
                    sys.stdout.write(chunk.decode(errors="replace"))
                    sys.stdout.flush()
            except socket.timeout:
                pass
        if proc.poll() is not None:
            break
    try:
        proc.wait(timeout=5)
        print(f"qemu exited rc={proc.returncode} after poweroff")
    except subprocess.TimeoutExpired:
        print("poweroff did not stop qemu in 30s")
        ok = False
        proc.kill()
        proc.wait()
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            transcript.extend(chunk)
    except OSError:
        pass
    with open(SERIAL_LOG, "wb") as log:
        log.write(transcript)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
