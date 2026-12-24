# Container / appliance profile (oxidation-init as PID 1)

Systemd stays PID 1 on hosts (VMs, bare metal, cloud): RHEL
compatibility is the product there, and systemd does far more than
start services (see the gap list below). `oxidation-init` earns its
keep first where that extra machinery is dead weight: as PID 1 of a
container, as the supervisor of a single-purpose appliance image, or
as a child subreaper under systemd for one service tree.

Measured 2026-12-24, same image, container profile, SSH as the
service: time to SSH banner 397 ms with oxidation-init as PID 1 vs
3249 ms with systemd; PID 1 RSS 2.7 MB vs 13.9 MB. Single machine,
single service; treat as a direction, not a benchmark claim. The
stop path mattered more than the start path: `podman stop` sends
SIGRTMIN+3 to a systemd-style PID 1, oxidation-init did not catch
it, and as PID 1 the kernel only delivers handled signals, so stop
hung until the runtime SIGKILLed it (14.5 s observed; 6.6 s with a
5 s stop timeout in the regression check, exit 137). It now catches
the shutdown signals below and stops in about a second (exit 0).

## Running it

The image already ships `/usr/libexec/oxidation-init`. As a container
entrypoint it supervises the services named in `OX_INIT_SERVICES` or
`--unit-file` paths (see [init parity](init-parity.md) for the unit
subset):

```sh
podman run -d --stop-signal SIGRTMIN+3 \
  -e 'OX_INIT_SERVICES=worker:/usr/bin/sleep 300' \
  localhost/oxidation:dev /usr/libexec/oxidation-init
podman stop <container>   # graceful: SIGTERM to services, grace, SIGKILL
```

Either stop signal works: SIGTERM (runtime default) or SIGRTMIN+3
(what systemd images declare). Under systemd instead of replacing
it, run oxidation-init as a normal service; it marks itself a child
subreaper before spawning, so orphaned descendants of its services
are adopted and reaped by it rather than leaking to PID 1 as
zombies.

## Signal audit

Container semantics, deliberately not host-systemd semantics. A
shutdown signal graceful-stops every service (SIGTERM to the process
group, 10 s default grace, then SIGKILL, including cgroup kill when
placement succeeded) and the supervisor exits 0. The shutdown signal
itself is never forwarded to services.

| Signal | Host systemd | oxidation-init (container) |
| --- | --- | --- |
| SIGTERM | daemon-reexec | shutdown |
| SIGINT | ctrl-alt-del.target | shutdown |
| SIGQUIT | (manager dump/exit paths) | shutdown |
| SIGPWR | sigpwr.target | shutdown |
| SIGRTMIN+3 | halt.target | shutdown |
| SIGRTMIN+4 | poweroff.target | shutdown |
| SIGRTMIN+5 | reboot.target | shutdown (exit only; no reboot syscall, no CAP_SYS_BOOT assumption) |
| SIGHUP | daemon-reload | forwarded to service groups (no config reload exists yet; matches tini/dumb-init) |
| SIGUSR1/SIGUSR2 | D-Bus reconnect / state dump | forwarded to service groups |
| SIGCHLD | reap | reap wakeup hint; reaping also polls |
| SIGRTMIN+0/+1/+2, +6/+7, +13..+17 | default/rescue/emergency, kexec/soft-reboot, immediate variants | not caught; as PID 1 the kernel drops them. Documented, not half-emulated |
| SIGKILL/SIGSTOP | cannot be caught | cannot be caught; the runtime escalation of last resort |

Realtime signals are receive-only in the code: rustix has no safe
realtime-signal constructor and the crate allows zero `unsafe`, so
sending one through the rustix sender is a clean error. Nothing needs
to send them; services always get SIGTERM.

## What systemd does that oxidation-init skips

Honest gaps, roughly in the order a container/appliance user would
hit them. Detail and evidence per row: [init parity](init-parity.md).

- **Journal**: structured entries go to stderr, an append file, or a
  datagram sink. No journald storage, rotation, retention, indexing,
  or journalctl query.
- **logind / sessions**: no user manager, seats, session tracking, or
  `loginctl`. Multi-user login hosts need systemd.
- **D-Bus / systemctl / polkit**: a same-uid Unix control socket
  (PING/STATUS/REGISTER/REQUESTFD/PASSFD) instead. No polkit
  authorization; any same-uid process can use it.
- **Networking**: no NetworkManager/systemd-networkd, resolved, or
  timesyncd management. The container runtime or the appliance image
  must configure networking before/around oxidation-init.
- **tmpfiles / sysusers**: no systemd-tmpfiles or systemd-sysusers
  processing; runtime directories and system users are the image's
  job. (Notify sockets do need `OX_INIT_RUNTIME_DIR` to exist.)
- **udev, mounts, swap**: no device management, mount/automount
  units, or swap activation.
- **Timers**: timer units are parsed and validated only; nothing is
  scheduled, and there is no persistent catch-up.
- **Unit ecosystem**: explicit unit files only, a documented subset.
  No drop-ins, generators, unit discovery, targets, job/transaction
  engine, Conflicts/BindsTo/PartOf, or stop propagation to Requires
  dependents. `Type=forking`, `Type=oneshot`, and
  `Type=notify-reload` are unsupported; `NotifyAccess=main` only.
- **Sandboxing directives**: `PrivateTmp=`, `ProtectSystem=`, and
  friends are not implemented (unrecognized directives warn and are
  ignored). A unit that relies on systemd sandboxing gets none of it
  here; do not run untrusted services under this profile yet.
- **SELinux**: no context transitions per service.
- **Cgroups**: placement is best-effort after spawn (an early fork
  can escape), controller delegation/enablement and limit enforcement
  are unverified on a real kernel, and there is no resource
  accounting. Cgroup kill escalation works when placement succeeded.
- **Credentials, watchdog hardware, kexec, soft-reboot**: not
  implemented.

## Parity gates

Before oxidation-init is the default PID 1 anywhere beyond an opt-in
container/appliance profile, each gate needs evidence, not intent:

1. Stop/start signal contract: done for the table above, regression
   tested (`catcher_observes_every_termination_signal`,
   `supervisor_graceful_stops_on_sigrtmin_plus_3`, container stop
   timing). Immediate RT variants remain deliberately uncaught.
2. Real-kernel cgroup placement before exec, controller delegation,
   and limit enforcement proven in a container and a VM, not mocks.
3. Journal story: either a real journald-compatible sink with
   rotation/query, or a documented decision that stderr + runtime
   log collection is the appliance answer.
4. Networking, tmpfiles/sysusers, and runtime-directory setup owned
   by something named, per profile, with boot tests.
5. Sandboxing directives either implemented or rejected at parse
   time, so a unit can never silently lose its isolation.
6. SELinux transitions and an enforcing-mode appliance boot test.
7. Timer scheduling or an explicit no-timers profile statement.
8. Control-socket authorization beyond same-uid before any
   multi-user use.
9. Host PID 1 additionally: logind, D-Bus/systemctl compatibility,
   mount/udev/swap, rescue/emergency modes, and a RHEL-compat test
   pass. Until then systemd remains host PID 1; that is a feature
   decision, not a missing patch.
