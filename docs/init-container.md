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
- SIGPWR and SIGRTMIN+3/+4/+5 (systemd sigpwr/halt/poweroff/reboot;
  SIGRTMIN+3 is what `podman stop` sends a systemd-style PID 1, e.g.
  `--stop-signal SIGRTMIN+3`) also start a graceful stop. They are
  shutdown requests to the supervisor, never forwarded to services:
  services get the policy SIGTERM (or their `KillSignal=`) with the
  full grace period, then the supervisor exits 0. Uncaught, these
  signals are dropped by the kernel for PID 1 and the runtime
  SIGKILLs the container after its stop timeout (measured
  2026-12-24: 6.6 s and exit 137 before the fix, about a second and
  exit 0 after). Either stop signal works; the shipped
  `Containerfile.init` declares `STOPSIGNAL SIGTERM`.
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

## Signal audit

Container semantics, deliberately not host-systemd semantics. A
shutdown signal graceful-stops every service (parallel stop above)
and the supervisor exits 0.

| Signal | Host systemd | oxidation-init (container) |
| --- | --- | --- |
| SIGTERM | daemon-reexec | shutdown, forwarded as-is |
| SIGINT | ctrl-alt-del.target | shutdown, forwarded as-is |
| SIGQUIT | manager dump/exit paths | shutdown, forwarded as-is |
| SIGPWR | sigpwr.target | shutdown, services get SIGTERM/KillSignal= |
| SIGRTMIN+3 | halt.target | shutdown, services get SIGTERM/KillSignal= |
| SIGRTMIN+4 | poweroff.target | shutdown, services get SIGTERM/KillSignal= |
| SIGRTMIN+5 | reboot.target | shutdown (exit only; no reboot syscall, no CAP_SYS_BOOT assumption) |
| SIGHUP | daemon-reload | forwarded to service groups (no config reload exists yet; matches tini/dumb-init) |
| SIGUSR1/SIGUSR2 | D-Bus reconnect / state dump | forwarded to service groups |
| SIGCHLD | reap | reap wakeup hint; reaping also polls |
| SIGRTMIN+0/+1/+2, +6/+7, +13..+17 | default/rescue/emergency, kexec/soft-reboot, immediate variants | not caught; as PID 1 the kernel drops them. Documented, not half-emulated |
| SIGKILL/SIGSTOP | cannot be caught | cannot be caught; the runtime escalation of last resort |

Realtime signals are receive-only in the code: rustix has no safe
realtime-signal constructor and the crate allows zero `unsafe`, so
sending one through the rustix sender is a clean error. Nothing
needs to send them; services always get a normal stop signal.
Regression tests: `catcher_observes_every_termination_signal`,
`sighup_does_not_stop_the_catcher`,
`supervisor_graceful_stops_on_sigrtmin_plus_3`,
`received_sigrtmin_stop_maps_to_sigterm_with_grace`.

The same supervisor also runs as a child subreaper under systemd
for one service tree: it marks itself a child subreaper before
spawning, so orphaned descendants are adopted and reaped by it
rather than leaking to PID 1 as zombies. Systemd stays PID 1 on
hosts (VMs, bare metal, cloud): RHEL compatibility is the product
there, and systemd does far more than start services.

## What systemd does that oxidation-init skips

Honest gaps, roughly in the order a container/appliance user would
hit them. Detail and evidence per row: [init-parity.md](init-parity.md).

- **Journal**: structured entries go to stderr, an append file, or
  a datagram sink. No journald storage, rotation, retention,
  indexing, or journalctl query.
- **logind / sessions**: no user manager, seats, session tracking,
  or `loginctl`. Multi-user login hosts need systemd.
- **D-Bus / systemctl / polkit**: a same-uid Unix control socket
  instead. No polkit authorization; any same-uid process can use it.
- **Networking**: no NetworkManager/systemd-networkd, resolved, or
  timesyncd management. The container runtime or appliance image
  must configure networking before/around oxidation-init.
- **tmpfiles / sysusers**: no systemd-tmpfiles or systemd-sysusers
  processing; runtime directories and system users are the image's
  job. (Notify sockets do need `OX_INIT_RUNTIME_DIR` to exist.)
- **udev, mounts, swap**: no device management, mount/automount
  units, or swap activation.
- **Timers**: timer units are parsed and validated only; nothing
  is scheduled, and there is no persistent catch-up.
- **Unit ecosystem**: explicit unit files only, a documented
  subset. No drop-ins, generators, unit discovery, targets,
  job/transaction engine, Conflicts/BindsTo/PartOf, or stop
  propagation to Requires dependents. `Type=forking`,
  `Type=oneshot`, and `Type=notify-reload` are unsupported;
  `NotifyAccess=main` only.
- **Sandboxing directives**: `PrivateTmp=`, `ProtectSystem=`, and
  friends are not implemented (unrecognized directives warn and
  are ignored). A unit that relies on systemd sandboxing gets none
  of it here; do not run untrusted services under this profile yet.
- **SELinux**: no context transitions per service.
- **Cgroups**: placement is best-effort after spawn (an early fork
  can escape), controller delegation/enablement and limit
  enforcement are unverified on a real kernel, and there is no
  resource accounting. Cgroup kill escalation works when placement
  succeeded.
- **Credentials, watchdog hardware, kexec, soft-reboot**: not
  implemented.

## Parity gates

Before oxidation-init is the default PID 1 anywhere beyond an
opt-in container/appliance profile, each gate needs evidence, not
intent:

1. Stop/start signal contract: done for the table above,
   regression tested. Immediate RT variants remain deliberately
   uncaught.
2. Real-kernel cgroup placement before exec, controller
   delegation, and limit enforcement proven in a container and a
   VM, not mocks.
3. Journal story: either a real journald-compatible sink with
   rotation/query, or a documented decision that stderr + runtime
   log collection is the appliance answer.
4. Networking, tmpfiles/sysusers, and runtime-directory setup
   owned by something named, per profile, with boot tests.
5. Sandboxing directives either implemented or rejected at parse
   time, so a unit can never silently lose its isolation.
6. SELinux transitions and an enforcing-mode appliance boot test.
7. Timer scheduling or an explicit no-timers profile statement.
8. Control-socket authorization beyond same-uid before any
   multi-user use.
9. Host PID 1 additionally: logind, D-Bus/systemctl
   compatibility, mount/udev/swap, rescue/emergency modes, and a
   RHEL-compat test pass. Until then systemd remains host PID 1;
   that is a feature decision, not a missing patch.
