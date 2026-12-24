#!/bin/bash
# Container profile test + honest benchmark for oxidation-init as PID 1.
#
# Covers: SIGTERM/SIGINT stop forwarding, stubborn-service SIGKILL
# escalation inside the runtime stop timeout, second-signal immediate
# escalation, orphan reaping as PID 1, socket activation (fd 3), and
# sd_notify READY gating. Then measures boot-to-ready and PID 1 RSS
# against systemd as PID 1 in the same base image.
#
# Caveats printed with the numbers: systemd boots its full default
# target, oxidation-init supervises the services named here. This is
# a container-profile comparison, not a host boot claim. Systemd
# remains PID 1 in the shipped Oxidation OS image.
#
# Usage: scripts/init-container-test.sh
#   OX_INIT_SKIP_BUILD=1  reuse target/release/oxidation-init + image
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=localhost/oxidation-init:dev
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
FAILURES=0

note() { printf '%s\n' "$*"; }
pass() { note "PASS $*"; }
fail() { note "FAIL $*"; FAILURES=$((FAILURES + 1)); }

now_ms() { date +%s%3N; }

if [ "${OX_INIT_SKIP_BUILD:-0}" != "1" ]; then
    cargo build --release -p oxidation-init
    cp target/release/oxidation-init container/oxidation-init.bin
    podman build -f container/Containerfile.init -t "$IMAGE" .
fi

# Service scripts shared into containers at /work.
cat >"$WORK/trap.sh" <<'EOS'
#!/bin/sh
trap 'echo term > /work/got; exit 0' TERM
trap 'echo int > /work/got; exit 0' INT
touch /work/ready
while true; do sleep 1; done
EOS
cat >"$WORK/stubborn.sh" <<'EOS'
#!/bin/sh
trap '' TERM INT
touch /work/ready
while true; do sleep 1; done
EOS
chmod +x "$WORK/trap.sh" "$WORK/stubborn.sh"

run_init() {
    # $1 = name, $2 = OX_INIT_SERVICES, extra podman args in "$@"
    local name=$1 services=$2
    shift 2
    rm -f "$WORK/got" "$WORK/ready"
    podman run -d --name "$name" \
        -v "$WORK:/work:Z" \
        -e OX_INIT_SERVICES="$services" \
        "$@" "$IMAGE" >/dev/null
    local deadline=$(( $(now_ms) + 15000 ))
    while [ ! -e "$WORK/ready" ]; do
        if [ "$(now_ms)" -gt "$deadline" ]; then
            note "container $name never became ready; logs:"
            podman logs "$name" || true
            return 1
        fi
        sleep 0.1
    done
}

wait_exit_ms() {
    # $1 = name; echoes ms until container exits (max 20 s), or -1.
    local name=$1 start deadline
    start=$(now_ms)
    deadline=$((start + 20000))
    # Transient inspect errors under load must not read as "exited":
    # only an explicit false ends the wait.
    while [ "$(podman inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo true)" != "false" ]; do
        if [ "$(now_ms)" -gt "$deadline" ]; then
            echo -1
            return
        fi
        sleep 0.1
    done
    echo $(( $(now_ms) - start ))
}

cleanup() { podman rm -f "$1" >/dev/null 2>&1 || true; }

# 1. SIGTERM stop (podman stop default) forwards SIGTERM, clean exit.
run_init ox-init-term 'worker:/bin/sh /work/trap.sh'
podman stop -t 10 ox-init-term >/dev/null &
elapsed=$(wait_exit_ms ox-init-term)
wait || true
code=$(podman inspect -f '{{.State.ExitCode}}' ox-init-term)
if [ "$(cat "$WORK/got" 2>/dev/null)" = "term" ] && [ "$code" = "0" ] && [ "$elapsed" -ge 0 ] && [ "$elapsed" -lt 5000 ]; then
    pass "sigterm-stop marker=term exit=0 elapsed_ms=$elapsed"
else
    fail "sigterm-stop marker=$(cat "$WORK/got" 2>/dev/null) exit=$code elapsed_ms=$elapsed"
fi
cleanup ox-init-term

# 2. SIGINT stop forwards SIGINT, not a rewritten SIGTERM.
run_init ox-init-int 'worker:/bin/sh /work/trap.sh'
podman kill --signal SIGINT ox-init-int >/dev/null
elapsed=$(wait_exit_ms ox-init-int)
code=$(podman inspect -f '{{.State.ExitCode}}' ox-init-int)
if [ "$(cat "$WORK/got" 2>/dev/null)" = "int" ] && [ "$code" = "0" ] && [ "$elapsed" -ge 0 ] && [ "$elapsed" -lt 5000 ]; then
    pass "sigint-stop marker=int exit=0 elapsed_ms=$elapsed"
else
    fail "sigint-stop marker=$(cat "$WORK/got" 2>/dev/null) exit=$code elapsed_ms=$elapsed"
fi
cleanup ox-init-int

# 3. Stubborn service: SIGKILL escalation at its own 1 s grace, well
#    inside the runtime's 10 s stop timeout.
run_init ox-init-stubborn 'worker[stop_timeout_ms=1000]:/bin/sh /work/stubborn.sh'
podman stop -t 10 ox-init-stubborn >/dev/null &
elapsed=$(wait_exit_ms ox-init-stubborn)
wait || true
if [ "$elapsed" -ge 800 ] && [ "$elapsed" -lt 5000 ]; then
    pass "stubborn-escalation elapsed_ms=$elapsed (grace 1000, runtime timeout 10000)"
else
    fail "stubborn-escalation elapsed_ms=$elapsed"
fi
cleanup ox-init-stubborn

# 4. Second stop signal escalates immediately instead of waiting out
#    the 8 s grace.
run_init ox-init-second 'worker:/bin/sh /work/stubborn.sh'
podman kill --signal SIGTERM ox-init-second >/dev/null
sleep 0.5
start=$(now_ms)
podman kill --signal SIGINT ox-init-second >/dev/null
elapsed=$(wait_exit_ms ox-init-second)
if [ "$elapsed" -ge 0 ] && [ "$elapsed" -lt 4000 ]; then
    pass "second-signal-escalation elapsed_ms=$elapsed (grace was 8000)"
else
    fail "second-signal-escalation elapsed_ms=$elapsed start=$start"
fi
cleanup ox-init-second

# 5+6+7. Socket activation, sd_notify READY gating, orphan reaping.
cat >"$WORK/orphan.sh" <<'EOS'
#!/bin/sh
sleep 1 &
exit 0
EOS
chmod +x "$WORK/orphan.sh"
cat >"$WORK/orphan.service" <<'EOS'
[Service]
ExecStart=/bin/sh /work/orphan.sh
Restart=no
EOS
rm -f "$WORK/dependent-ready"
cat >"$WORK/dependent.sh" <<'EOS'
#!/bin/sh
touch /work/dependent-ready
touch /work/ready
while true; do sleep 1; done
EOS
chmod +x "$WORK/dependent.sh"
run_init ox-init-features \
    'api[type=notify]:/usr/libexec/oxidation-init --notify-after 300 READY=1;dep[after=api,requires=api]:/bin/sh /work/dependent.sh;web[socket=/run/web.sock,fdname=http]:/usr/libexec/oxidation-init --socket-child' \
    -e OX_INIT_RUNTIME_DIR=/run/oxidation-init
if [ -e "$WORK/dependent-ready" ]; then
    pass "sd-notify-ready-gating dependent started after READY=1"
else
    fail "sd-notify-ready-gating dependent never started"
    podman logs ox-init-features || true
fi
# Socket activation end to end: connect to the supervisor-bound
# listener; the service accepts on fd 3 and replies.
reply=$(podman exec ox-init-features socat -T 5 - UNIX-CONNECT:/run/web.sock </dev/null 2>/dev/null || true)
if [ "$reply" = "hello" ]; then
    pass "socket-activation fd3 service replied hello"
else
    fail "socket-activation reply=$reply"
    podman logs ox-init-features || true
fi
cleanup ox-init-features

# Orphan reaping as PID 1: leader exits, grandchild adopted by PID 1,
# exits after 1 s, and must not linger as a zombie.
rm -f "$WORK/ready"
podman run -d --name ox-init-orphan \
    -v "$WORK:/work:Z" \
    --entrypoint /usr/libexec/oxidation-init \
    "$IMAGE" --unit-file /work/orphan.service >/dev/null
sleep 3
zombies=$(podman exec ox-init-orphan sh -c 'ps -eo stat= | grep -c Z || true' 2>/dev/null || echo unknown)
if [ "$zombies" = "0" ]; then
    pass "orphan-reaping no zombies as PID 1"
else
    fail "orphan-reaping zombies=$zombies"
    podman exec ox-init-orphan ps -eo pid,ppid,stat,comm || true
fi
cleanup ox-init-orphan

# --- Benchmark: boot-to-ready + PID 1 RSS, same base image. ---
note "--- benchmark (container only; systemd boots full default target,"
note "    oxidation-init supervises one sleep service; not a host claim) ---"

rm -f "$WORK/got" "$WORK/ready"
start=$(now_ms)
podman run -d --name ox-init-bench -v "$WORK:/work:Z" \
    -e OX_INIT_SERVICES='worker:/bin/sh /work/trap.sh' "$IMAGE" >/dev/null
deadline=$((start + 30000))
while [ ! -e "$WORK/ready" ] && [ "$(now_ms)" -lt "$deadline" ]; do sleep 0.05; done
init_boot_ms=$(( $(now_ms) - start ))
init_rss_kb=$(podman exec ox-init-bench sh -c 'awk "/VmRSS/ {print \$2}" /proc/1/status')
init_mem=$(podman stats --no-stream --format '{{.MemUsage}}' ox-init-bench)
note "oxidation-init boot_to_ready_ms=$init_boot_ms pid1_rss_kb=$init_rss_kb container_mem=$init_mem"
cleanup ox-init-bench

start=$(now_ms)
podman run -d --name ox-systemd-bench --systemd=always \
    --entrypoint /usr/lib/systemd/systemd "$IMAGE" >/dev/null
systemd_state="timeout"
deadline=$((start + 60000))
while [ "$(now_ms)" -lt "$deadline" ]; do
    state=$(podman exec ox-systemd-bench systemctl is-system-running 2>/dev/null || true)
    case "$state" in
        running|degraded)
            systemd_state=$state
            break
            ;;
    esac
    sleep 0.2
done
systemd_boot_ms=$(( $(now_ms) - start ))
systemd_rss_kb=$(podman exec ox-systemd-bench sh -c 'awk "/VmRSS/ {print \$2}" /proc/1/status' 2>/dev/null || echo unknown)
systemd_mem=$(podman stats --no-stream --format '{{.MemUsage}}' ox-systemd-bench 2>/dev/null || echo unknown)
note "systemd boot_to_${systemd_state}_ms=$systemd_boot_ms pid1_rss_kb=$systemd_rss_kb container_mem=$systemd_mem"
cleanup ox-systemd-bench

if [ "$FAILURES" -ne 0 ]; then
    note "init-container-test: $FAILURES failure(s)"
    exit 1
fi
note "init-container-test: all checks passed"
