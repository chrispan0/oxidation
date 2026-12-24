# oxidation-init container profile

`oxidation-init` can run as PID 1 **in a container**. This is the
container profile only: systemd remains PID 1 in the shipped
Oxidation OS image until the host parity gates in
[init-parity.md](init-parity.md) pass. Nothing here changes the OS
image, its boot path, or its shutdown path.

## Build and run

```sh
cargo build --release -p oxidation-init
cp target/release/oxidation-init container/oxidation-init.bin
podman build -f container/Containerfile.init -t oxidation-init .
podman run -e OX_INIT_SERVICES="worker:/usr/bin/sleep 3600" oxidation-init
```

Services come from `OX_INIT_SERVICES` or repeatable
`--unit-file PATH` arguments (see [init-parity.md](init-parity.md)
for the unit subset). The image sets:

- `STOPSIGNAL SIGTERM`
- `OX_INIT_RUNTIME_DIR=/run/oxidation-init` (per-service sd_notify
  sockets; required for `Type=notify` services)
- `OX_INIT_CGROUP_ROOT=/sys/fs/cgroup`
- `OX_INIT_STOP_TIMEOUT_MS=8000` (default stop grace, inside the
  podman/docker 10 s stop timeout; per-service
  `TimeoutStopSec=` / `stop_timeout_ms=` overrides it)

## Stop behaviour

- SIGTERM and SIGINT delivered to PID 1 start a graceful stop. The
  received signal is forwarded as-is to each service's process
  group, so `docker stop --signal=SIGINT` reaches applications as
  SIGINT. A service with an explicit `KillSignal=` (unit file) or
  `stop_signal=` (env spec) always gets that signal instead;
  `KillSignal=SIGKILL` skips the grace period.
- Stop is parallel: every service is signalled in reverse start
  order first, then grace periods run concurrently. Total shutdown
  is bounded by the longest single grace period, not the sum, so
  several stubborn services cannot push shutdown past the runtime
  stop timeout.
- At each service's deadline it escalates to SIGKILL: process group
  first, plus `cgroup.kill` when cgroup placement succeeded.
  Descendants left after the leader exits are killed the same way.
- A second termination signal during shutdown escalates everything
  still in its grace period to SIGKILL immediately.
- Adopted orphans are reaped during shutdown; as PID 1 the
  supervisor adopts and reaps orphaned descendants continuously
  (SIGCHLD + periodic scan), so no zombies accumulate.
- If the supervisor itself runs under a notify-aware manager,
  `NOTIFY_SOCKET` receives `READY=1` after spawn and `STOPPING=1`
  when shutdown starts.

## Cgroups in containers

Placement is best-effort. In a default rootless container
`/sys/fs/cgroup` is read-only, placement is skipped (logged), and
stop escalation relies on process-group SIGKILL. With a writable
delegated cgroup (for example `--privileged`, or a properly
delegated subtree), services are placed in
`oxidation.slice/<name>.service` and `cgroup.kill` escalation
reaches descendants that escaped their process group via `setsid`.

## Test and benchmark

```sh
scripts/init-container-test.sh
```

This builds the image and checks, in real containers: SIGTERM stop,
SIGINT stop, stubborn-service escalation at its own grace, second
signal escalation, sd_notify READY gating, socket activation on
fd 3, and orphan reaping with no zombies. It then measures
boot-to-ready and PID 1 RSS against systemd as PID 1 in the same
base image.

Measured 2026-12-24 on the development laptop under heavy parallel
swarm load (load average 20-46), so boot times are noisy ranges,
not marketing numbers:

| | oxidation-init | systemd |
| --- | --- | --- |
| Boot to ready | 0.36-2.1 s (one sleep service ready) | 2.6-12.1 s (full default target, `degraded`) |
| PID 1 RSS | ~2.7 MB | ~13.6 MB |
| Container memory | ~1.0 MB | 43-72 MB |

The workloads differ: systemd boots its full default target in the
base image, oxidation-init supervises one service. The honest
claims are the small PID 1 footprint and that stop behaviour fits
inside a container runtime's stop timeout. This says nothing about
host boot time, where systemd remains PID 1.
