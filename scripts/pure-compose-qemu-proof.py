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
  read-only bind volume, a named volume, published ports on
  127.0.0.1 and [::1], service-name DNS A+AAAA, peer ping/ping6,
  gateway DNS/ICMP both families, no egress, holder ports
  blocked by the nft guard, guard marker + audit ruleset),
  `ps` showing both running, container logs showing the range
  map, seccomp enforced, the container cgroups under the
  delegated `app.slice`, and web's declared mem_limit/cpus/
  pids_limit applied in its leaf (memory.max/cpu.max/pids.max);
- while the project is up: published ports answer on guest
  loopback (127.0.0.1 and [::1]; hostfwd cannot reach loopback
  binds and SSH direct-tcpip is prohibited by design), the web
  UI (loopback-only) answers /healthz with 401 for no/wrong
  bearer credential, direct hostfwd (LAN) web access is
  refused, SSH exec runs `oxctl status`, SFTP round-trips;
- then `down`, a second `up` (named-volume count persists),
  and `down` again, all in the same enforcing boot.

Usage: scripts/pure-compose-qemu-proof.py [output/pure]
Env:   OX_PURE_MEM=1024 MiB, OX_PURE_SSH_PORT=12224
       OX_PURE_WEB_PORT=19193 OX_PURE_PUBLISH_PORT=18080
       OX_COMPOSE_PROOF_PULL=0 skips the live pull (store seeded)
Exits non-zero if any proof step fails. No KVM assumption.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pure_serial_markers import marker_seen  # noqa: E402

BUNDLE = sys.argv[1] if len(sys.argv) > 1 else "output/pure"
MEM = os.environ.get("OX_PURE_MEM", "1024")
SSH_PORT = os.environ.get("OX_PURE_SSH_PORT", "12224")
WEB_PORT = os.environ.get("OX_PURE_WEB_PORT", "19193")
PUBLISH_PORT = os.environ.get("OX_PURE_PUBLISH_PORT", "18080")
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
    command: ["sh", "-c", "echo cache-ready; cat /proc/self/uid_map; cat /proc/self/gid_map; cat /proc/self/cgroup; id; cat /proc/self/setgroups; while true; do printf 'cache-ok\\n' | nc -l -p 6379; done"]
    ports:
      - "127.0.0.1:16379:6379"
  web:
    image: busybox:latest
    mem_limit: 256m
    cpus: 0.5
    pids_limit: 128
    command: ["sh", "-c", "echo web-ready; echo env:$MODE; cat /srv/site/index.html; cat /proc/self/status; sleep 1; nslookup cache > /data/dns.txt 2>&1; nslookup cache fd10:9977::1 > /data/dns6.txt 2>&1; ping -c1 -W2 cache > /data/ping.txt 2>&1 && echo PING_OK >> /data/ping.txt; ping6 -c1 -W2 cache > /data/ping6.txt 2>&1 && echo PING6_OK >> /data/ping6.txt; nc -w 3 cache 6379 < /dev/null > /data/peer.txt 2>&1; if wget -q -T 3 -O /dev/null http://1.1.1.1/; then echo EGRESS_OPEN > /data/egress.txt; else echo EGRESS_BLOCKED > /data/egress.txt; fi; if ping -c1 -W2 host.containers.internal > /dev/null 2>&1; then echo GATEWAY_OK > /data/gateway.txt; else echo GATEWAY_FAIL > /data/gateway.txt; fi; if ping6 -c1 -W2 fd10:9977::1 > /dev/null 2>&1; then echo GATEWAY6_OK > /data/gateway6.txt; else echo GATEWAY6_FAIL > /data/gateway6.txt; fi; if nc -w 2 host.containers.internal 22 < /dev/null > /dev/null 2>&1; then echo OPEN > /data/gwport.txt; else echo BLOCKED > /data/gwport.txt; fi; if nc -w 2 fd10:9977::1 22 < /dev/null > /dev/null 2>&1; then echo OPEN > /data/gwport6.txt; else echo BLOCKED > /data/gwport6.txt; fi; n=$(cat /data/count.txt 2>/dev/null || echo 0); n=$((n + 1)); echo $n > /data/count.txt; exec httpd -f -p 8080 -h /data"]
    environment:
      MODE: proof
    ports:
      - "127.0.0.1:18080:8080"
      - "[::1]:18081:8080"
    volumes:
      - ./site:/srv/site:ro
      - data:/data
    depends_on:
      - cache
volumes:
  data:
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
# Declared resource limits must land in the delegated leaf:
# mem_limit 256m, cpus 0.5 (quota 50000/period 100000), pids 128.
echo "web memory.max: $(cat "$leaf/memory.max" 2>/dev/null) cpu.max: $(cat "$leaf/cpu.max" 2>/dev/null) pids.max: $(cat "$leaf/pids.max" 2>/dev/null)"
if [ "$(cat "$leaf/memory.max" 2>/dev/null)" = "268435456" ]; then pass "web mem_limit applied (memory.max)"; else bad "web memory.max is not 268435456"; fi
if [ "$(cat "$leaf/cpu.max" 2>/dev/null)" = "50000 100000" ]; then pass "web cpus applied (cpu.max)"; else bad "web cpu.max is not '50000 100000'"; fi
if [ "$(cat "$leaf/pids.max" 2>/dev/null)" = "128" ]; then pass "web pids_limit applied (pids.max)"; else bad "web pids.max is not 128"; fi

# Networking evidence lands in the named volume; web writes it
# before exec'ing httpd, so poll briefly instead of racing it.
vol=.oxidation-compose/proof/volumes/data
i=0
while [ ! -f "$vol/count.txt" ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i + 1)); done
for check in "dns.txt:10.99.77" "dns.txt:fd10:9977" "dns6.txt:fd10:9977" "ping.txt:PING_OK" \
             "ping6.txt:PING6_OK" "peer.txt:cache-ok" \
             "egress.txt:EGRESS_BLOCKED" "gateway.txt:GATEWAY_OK" \
             "gateway6.txt:GATEWAY6_OK" "gwport.txt:BLOCKED" \
             "gwport6.txt:BLOCKED"; do
  file=${check%%:*}; needle=${check#*:}
  if grep -q "$needle" "$vol/$file" 2>/dev/null; then
    pass "compose network $file contains $needle"
  else
    bad "compose network $file missing $needle: $(cat "$vol/$file" 2>/dev/null)"
  fi
done
echo "named volume count: $(cat "$vol/count.txt" 2>/dev/null)"
# nft guard: holder reported it applied before ready, and the
# audit ruleset carries the dual-stack input policy. Pure has
# no nft binary, so marker + audit + the blocked holder-port
# probes above are the in-guest evidence (live counters are
# read on dev hosts by pure-compose-net-proof.sh).
if grep -q "^guard nft oxidation_compose_guard$" .oxidation-compose/proof/network.ready; then
  pass "nft guard reported applied in holder netns"
else
  bad "nft guard marker missing from network.ready"
fi
for needle in "table inet oxidation_compose_guard" "ip6 daddr fd10:9977::1 udp dport 53" \
              "icmpv6 type nd-neighbor-solicit" "ct state established,related counter accept"; do
  if grep -q "$needle" .oxidation-compose/proof/network.guard.nft; then
    pass "guard audit ruleset contains: $needle"
  else
    bad "guard audit ruleset missing: $needle"
  fi
done
# Published ports + web UI on guest loopback. The admin
# shell has no wget/nc/curl and brush has no /dev/tcp
# (both measured), so HTTP uses the pulled busybox from
# the web service rootfs. Hostfwd cannot reach loopback
# binds and SSH direct-tcpip is administratively
# prohibited by design, so guest loopback is the honest
# in-guest check. The correct web credential is a crown
# jewel the admin shell cannot read under enforcing;
# correct-credential 200 is proven by
# scripts/web-lan-qemu-proof.py (seeded).
# The image busybox is dynamically linked; run it through
# its own loader inside the service rootfs.
BB=".oxidation-compose/proof/web/bundle/rootfs/lib64/ld-linux-x86-64.so.2 --library-path .oxidation-compose/proof/web/bundle/rootfs/lib64 .oxidation-compose/proof/web/bundle/rootfs/bin/busybox"
for url in "http://127.0.0.1:18080/count.txt" "http://[::1]:18081/count.txt"; do
  body="$($BB wget -q -T 5 -O - "$url" 2>/dev/null)"
  case "$body" in
    ''|*[!0-9]*) bad "published $url body not a count: $body" ;;
    *) pass "published $url answers count=$body" ;;
  esac
done
web_head() {
  path="$1"; shift
  $BB wget -S -T 5 -O /dev/null "$@" "http://127.0.0.1:9091$path" 2>&1 | grep -m 1 "HTTP/"
}
case "$(web_head /healthz)" in
  *" 200 "*) pass "web /healthz 200 on loopback" ;;
  *) bad "web /healthz not 200: $(web_head /healthz)" ;;
esac
case "$(web_head /api/status)" in
  *" 401 "*) pass "web /api/status without credential is 401" ;;
  *) bad "web /api/status without credential not 401" ;;
esac
case "$(web_head /api/status "--header=Authorization: Bearer wrong-credential")" in
  *" 401 "*) pass "web /api/status with wrong credential is 401" ;;
  *) bad "web /api/status with wrong credential not 401" ;;
esac
echo "enforce: $(cat /sys/fs/selinux/enforce)"
echo "GUEST_UP_RESULT: $([ "$fail" = 0 ] && echo PASS || echo FAIL)"
exit "$fail"
"""

GUEST_DOWN_SCRIPT = r"""
set -u
fail=0
pass() { echo "PASS guest: $1"; }
bad() { echo "FAIL guest: $1"; fail=1; }
cd "$HOME/proof"
vol=.oxidation-compose/proof/volumes/data
count_before="$(cat "$vol/count.txt" 2>/dev/null || echo 0)"
if oxctl compose down; then pass "compose down"; else bad "compose down failed"; fi
oxctl compose ps
if [ -f "$vol/count.txt" ]; then pass "named volume persists across down"; else bad "named volume gone after down"; fi
if oxctl compose up; then pass "compose second up"; else bad "compose second up failed"; fi
i=0
while [ "$(cat "$vol/count.txt" 2>/dev/null || echo 0)" = "$count_before" ] && [ "$i" -lt 30 ]; do
  sleep 1; i=$((i + 1))
done
count_after="$(cat "$vol/count.txt" 2>/dev/null || echo 0)"
echo "named volume count $count_before -> $count_after"
if [ "$count_after" = "$((count_before + 1))" ]; then
  pass "named volume content survives down/up"
else
  bad "named volume count did not persist+increment"
fi
if oxctl compose down; then pass "compose final down"; else bad "compose final down failed"; fi
if oxctl compose down; then pass "second compose down (idempotent)"; else bad "second compose down failed"; fi
echo "ssh cgroup procs after down: $(cat /sys/fs/cgroup/oxidation.slice/user-1000.slice/ssh.service/cgroup.procs)"
echo "app.slice children after down: $(ls /sys/fs/cgroup/oxidation.slice/user-1000.slice/app.slice)"
echo "GUEST_RESULT: $([ "$fail" = 0 ] && echo PASS || echo FAIL)"
exit "$fail"
"""


def http_status(url, token=None):
    request = urllib.request.Request(url)
    if token is not None:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode(errors="replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")
    except OSError as error:
        return None, str(error)


def host_checks(ssh_base, key) -> bool:
    """Host-side checks while the project is up: SSH exec,
    SFTP round-trip, and direct (LAN-shaped) web access
    refused because the guest bind is loopback-only.
    Publish/web checks are guest-side on loopback."""
    ok = True

    def check(label, condition, detail=""):
        nonlocal ok
        print(f"{'PASS' if condition else 'FAIL'} host: {label}"
              + (f" ({detail})" if detail else ""))
        ok = ok and condition

    # SSH exec surface, paced + retried against the per-IP
    # connection cap cleanup lag (see main()).
    exec_ok = False
    exec_detail = ""
    for attempt, delay in enumerate((0, 5, 15)):
        time.sleep(delay)
        try:
            result = subprocess.run(
                ssh_base + ["oxctl status --json"],
                capture_output=True, text=True, timeout=30)
            exec_ok = (result.returncode == 0
                       and '"hostname"' in result.stdout)
            exec_detail = (result.stdout + result.stderr).strip()[:200]
        except subprocess.TimeoutExpired:
            exec_detail = "timed out"
        if exec_ok:
            break
        print(f"NOTE host: ssh exec retry {attempt + 1} "
              f"({exec_detail[:80]})")
    check("ssh exec oxctl status --json", exec_ok, exec_detail)

    # SFTP put/get round-trip in ONE session, confined to the
    # admin home.
    with tempfile.TemporaryDirectory() as tmp:
        local = os.path.join(tmp, "sftp-up.txt")
        back = os.path.join(tmp, "sftp-down.txt")
        with open(local, "w") as handle:
            handle.write("sftp-soak-payload\n")
        sftp = ["sftp", "-i", key, "-P", SSH_PORT,
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=5", "-b", "-",
                "oxidation@127.0.0.1"]
        put = None
        payload = ""
        for attempt, delay in enumerate((0, 5, 15)):
            if delay:
                print(f"NOTE host: sftp retry {attempt} after {delay}s "
                      "(connection cap/penalty pacing)")
                time.sleep(delay)
            try:
                put = subprocess.run(
                    sftp,
                    input=f"put {local} sftp-up.txt\n"
                          f"get sftp-up.txt {back}\n",
                    capture_output=True, text=True, timeout=30)
            except subprocess.TimeoutExpired:
                put = None
                continue
            if os.path.isfile(back):
                with open(back) as handle:
                    payload = handle.read()
            if put.returncode == 0 and payload == "sftp-soak-payload\n":
                break
        check("sftp put/get round-trip",
              put is not None and put.returncode == 0
              and payload == "sftp-soak-payload\n",
              "" if put is None else put.stderr.strip()[:200])

    # Web UI: direct hostfwd reaches the guest eth0 address,
    # where nothing listens (loopback bind) -- LAN access is
    # refused by construction until the documented opt-in.
    status, _body = http_status(f"http://127.0.0.1:{WEB_PORT}/healthz")
    check("web direct/LAN access refused (loopback bind)",
          status is None, f"status={status}")
    # Published-port and web-credential checks run guest-side
    # on loopback (see GUEST_SCRIPT): hostfwd cannot reach
    # loopback binds and SSH direct-tcpip forwarding is
    # administratively prohibited by design.
    return ok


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
        "-netdev",
        f"user,id=net0,hostfwd=tcp::{SSH_PORT}-:22,"
        f"hostfwd=tcp::{WEB_PORT}-:9091,"
        f"hostfwd=tcp::{PUBLISH_PORT}-:18080",
        "-device", "virtio-net-pci,netdev=net0",
        "-no-reboot",
    ]
    print("qemu:", " ".join(cmd))
    start = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    # Never orphan QEMU on a proof crash (measured: a traceback
    # left a guest running on the same serial socket path).
    import atexit
    atexit.register(
        lambda: proc.poll() is None and proc.kill())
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
    # Drain the serial socket continuously for the whole boot.
    # Guest services log to the serial console; if nobody reads
    # it, the tty/socket buffers fill during the guest phase
    # and the next SSH worker blocks writing its startup log
    # line before sending a banner -- measured 2026-12-25 as
    # intermittent banner timeouts, connection-cap refusals
    # and penalty bans on every post-compose-up connection,
    # while the same sequence with serial to a file was clean.
    import threading
    def drain_serial():
        while True:
            try:
                chunk = sock.recv(65536)
            except (socket.timeout, OSError):
                if proc.poll() is not None:
                    return
                continue
            if not chunk:
                if proc.poll() is not None:
                    return
                continue
            transcript.extend(chunk)
            sys.stdout.write(chunk.decode(errors="replace"))
            sys.stdout.flush()
    drainer = threading.Thread(target=drain_serial, daemon=True)
    drainer.start()
    ok = True
    deadline = time.monotonic() + 90
    while not marker_seen(transcript, b"OXIDATION_PURE_READY"):
        if time.monotonic() > deadline or proc.poll() is not None:
            print("TIMEOUT waiting for OXIDATION_PURE_READY")
            ok = False
            break
        time.sleep(0.1)
    if ok:
        print(f"[{time.monotonic() - start:6.2f}s] guest ready")
        if marker_seen(transcript,
                       b"OXIDATION_PURE_CGROUP_DELEGATION_OK"):
            print("PASS host: PID 1 cgroup delegation marker")
        else:
            print("FAIL host: no cgroup delegation marker on serial log")
            ok = False

    key = os.path.join(BUNDLE, "proof-key")
    # One SSH connection per host check. The guest caps
    # concurrent connections per source IP (4) and every
    # hostfwd connection shares the slirp source, so checks
    # stay sequential; retries in host_checks absorb cleanup
    # lag. (An earlier serial-drain bug masqueraded as a
    # connection-cap problem here; see drain_serial.)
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
    def guest_phase(script, marker, label):
        result = subprocess.run(
            ssh_base + ["sh -s"], input=script,
            capture_output=True, text=True, timeout=300)
        print(result.stdout)
        if result.stderr:
            print("guest stderr:", result.stderr)
        if result.returncode != 0 or marker not in result.stdout:
            print(f"FAIL host: {label} rc={result.returncode}")
            return False
        print(f"PASS host: {label}")
        return True

    if ok:
        env = os.environ.get("OX_COMPOSE_PROOF_PULL", "1")
        result = subprocess.run(
            ssh_base + [f"OX_COMPOSE_PROOF_PULL={env} sh -s"],
            input=GUEST_SCRIPT, capture_output=True, text=True, timeout=300)
        print(result.stdout)
        if result.stderr:
            print("guest stderr:", result.stderr)
        if result.returncode != 0 or "GUEST_UP_RESULT: PASS" not in result.stdout:
            print(f"FAIL host: guest compose-up proof rc={result.returncode}")
            ok = False
        else:
            print("PASS host: guest compose-up proof")
    if ok:
        ok = host_checks(ssh_base, key) and ok
    if ok:
        ok = guest_phase(GUEST_DOWN_SCRIPT, "GUEST_RESULT: PASS",
                         "guest compose down/up/down proof") and ok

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
            time.sleep(0.2)  # drainer thread owns the socket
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
    drainer.join(timeout=5)
    with open(SERIAL_LOG, "wb") as log:
        log.write(transcript)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
