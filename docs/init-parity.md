# oxidation-init parity prototypes

Systemd remains PID 1 in the shipped Oxidation image. The
`oxidation-init` crate is a container and service supervisor prototype.
Safe crates only: no `unsafe` anywhere in the crate (workspace
`unsafe_code = "deny"`, no exceptions); signal catching, orphan
reaping, and fd placement use signal-hook, rustix, command-fds, and
listenfd safe APIs.

| Feature | systemd | oxidation-init status | Evidence |
| --- | --- | --- | --- |
| Service spawn, restart, and backoff | Unit restart policies, delays, and start rate limits | Prototype. Supports `no`, `on-failure`, and `always`. `RestartSec=` / `restart_ms=` defaults to 100 ms and doubles per retry, capped at max(5 s, base) and 100 attempts. `StartLimitBurst=` and `StartLimitIntervalSec=` default to 5 attempts per 10 s. The supervisor uses a sliding window and cancels automatic retries when it hits the limit. | `reaps_and_restarts_exited_child_after_backoff`, `start_limit_counts_initial_spawn_and_stops_automatic_restarts`, `start_limit_uses_a_sliding_window_for_failed_spawns`, `zero_start_limit_interval_allows_retries_past_burst` |
| Dependency ordering | Unit ordering and dependency semantics | Partial. Stable startup ordering (`After=`, `Before=`, `Requires=`, `Wants=`) and reverse shutdown. Startup is gated: a dependent starts only once each dependency it orders after has settled. A plain service settles when its spawn attempt finishes; a `Type=notify` service settles on READY=1 from its main process, on failure (start timeout, exit before READY, spawn failure, start limit), or never if its start timeout is 0. A failed `Requires=` dependency fails the dependent without starting it (`DependencyFailed`), transitively; failed `After=`/`Wants=` dependencies only stop gating. Gaps: failures are decided once per run (a later restart or recovery of the dependency does not start dependents that were failed); a dependency that dies after startup does not stop its `Requires=` dependents; no `Conflicts=`, `BindsTo=`, `PartOf=`, or job/transaction model; no stop-time gating beyond reverse order. | `notify_ready_gates_dependent_start`, `notify_gate_does_not_hold_simple_dependencies_or_unrelated_services`, `before_orders_startup_and_gates_on_the_earlier_service`, `start_timeout_kills_notify_service_and_fails_required_dependents_only`, `notify_service_exiting_before_ready_fails_required_dependents`, `failed_spawn_fails_required_dependents_transitively_but_not_wants`, `before_orders_the_named_service_after_this_one`, `dependency_chain_and_reverse_stop_order`, `starts_and_stops_in_dependency_order`, `cli_gates_dependents_on_notify_ready_end_to_end` |
| Cgroup v2 placement | System and service cgroup hierarchy | Prototype. Best-effort placement after spawn in an accessible v2 hierarchy. Successful placement is remembered per service; only then may the supervisor kill or inspect that cgroup, so a cgroup it never placed into is never signalled. | `supervisor_places_pid_in_mock_cgroup`, `stop_escalation_never_kills_a_cgroup_it_did_not_place_into` |
| Cgroup kill (`KillMode=control-group` escalation) | SIGKILL to every process in the unit cgroup | Prototype. Stop and watchdog SIGKILL escalation and leftover-descendant cleanup write `1` to `cgroup.kill` (kernel >= 5.14), reaching descendants that left the process group via `setsid`; kernels without `cgroup.kill` fall back to SIGKILLing the `cgroup.procs` snapshot via rustix (PID 0/1 and the supervisor refused, ESRCH ignored). Leftover detection reads `cgroup.events` `populated`, falling back to non-empty `cgroup.procs`; unknown state is never treated as empty. Graceful stop signal still targets the process group only, and real-kernel enforcement is unverified (mock cgroup roots in tests). | `kill_writes_cgroup_kill_and_reads_populated`, `kill_falls_back_to_signalling_cgroup_procs`, `kill_refuses_guarded_pids_and_never_creates_the_cgroup`, `stop_escalation_writes_cgroup_kill_for_placed_service` |
| Cgroup controller delegation and limits enforcement | Enables and delegates controllers and applies unit resource policy | Partial. Pure PID 1 delegates `oxidation.slice/user-<uid>.slice` (+ `app.slice`) to the admin at boot: cpu/io/memory/pids enabled top-down, slice dir + `cgroup.procs`/`subtree_control`/`threads` chowned, limit files stay root-owned; ssh/console sessions are placed inside the subtree (`cgroup_parent=` spec attribute) so rootless containers can migrate in. Proven in QEMU with two compose services (docs/pure-containers.md). Per-unit resource policy beyond that one delegation is still missing. | `delegation_enables_controllers_and_chowns_the_slice`, `parent_placement_for_session_services`, `scripts/pure-compose-qemu-proof.py` |
| Socket activation | Activation descriptors start at fd 3 and use `LISTEN_PID`, `LISTEN_FDS`, and `LISTEN_FDNAMES` | Prototype. Listener placed at fd 3 via command-fds with optional validated `LISTEN_FDNAMES` name (`fdname=` spec attribute; multi-descriptor placement API at fd 3..); exec launcher stamps `LISTEN_PID` and execs the service (PID/fd preserved); receiving via listenfd; strict contract checked in test child. Legacy stdin fd 0 when no launcher configured. SCM_RIGHTS transfer to a running process implemented via rustix safe `sendmsg`/`recvmsg` (bounded, close-on-exec, truncation rejected) and wired into the supervisor control socket: `PASSFD` forwards a descriptor to a registered running service, `REQUESTFD` sends the activation listener to a requesting running process. Supervisor binds one listener per service. | `child_accepts_activation_socket_on_fd3`, `named_activation_fd3_carries_listen_fdnames`, `child_accepts_legacy_activation_socket_on_stdin`, `supervisor_wires_activation_socket`, `scm_rights_transfers_usable_fds_to_running_process`, `scm_rights_rejects_truncation_and_bad_bounds`, `control_passfd_forwards_to_registered_running_service`, `control_socket_status_and_requestfd_to_running_process` |
| sd_notify READY | Receives readiness notifications with sender attribution and unit policies | Partial. Per-service datagram socket with `SO_PASSCRED`; each datagram carries kernel-reported sender credentials (rustix `recvmsg`, PID translated into the supervisor's namespace). Equivalent of `NotifyAccess=main`: only datagrams from the service's tracked main PID are applied; others, and datagrams without credentials, are dropped, logged, and surfaced as `NotifyRejected`. READY=1 releases dependents (see dependency row). `EXTEND_TIMEOUT_USEC=` from the main PID pushes the start deadline out (clamped to 1 h, never shortens). `TimeoutStartSec=` / `start_timeout_ms` (default 90 s, max 1 h, 0 disables) kills a service that never reports READY, then restart policy applies. Gaps: only `NotifyAccess=main` (no `all`/`exec`; `MAINPID=` is parsed but does not change who is trusted, and `NotifyAccess=` other than `main` is rejected at parse time); `EXTEND_TIMEOUT_USEC` applies to the start phase only, not stop or runtime timeouts; `Type=notify-reload`, `Type=forking`, `Type=oneshot` unsupported; `Type=notify` requires the runtime directory (refused at startup otherwise); `RELOADING=1` is not handled and `STOPPING=1` is only recorded. | `forged_ready_from_another_process_is_rejected`, `forged_extend_timeout_cannot_defer_the_start_timeout`, `extend_timeout_from_the_service_defers_the_start_timeout`, `recv_reports_kernel_attested_sender_pid`, `start_deadline_extends_clamps_and_stops_at_ready`, `extend_timeout_parses_positive_values_only`, `notify_service_without_runtime_dir_is_refused`, `supervisor_receives_ready_and_watchdog` |
| Watchdog | Service watchdog tied to unit startup and notification policy | Prototype. A silent child can expire from spawn time. First READY or later pings (from the main PID only) can extend the deadline. Expiry defaults to immediate SIGKILL. An explicit `WatchdogSignal=` can request SIGABRT, SIGQUIT, or SIGTERM first, with a bounded grace period before SIGKILL. Retry follows the restart policy. `WATCHDOG_USEC` is exported to the service from `WatchdogSec=` / `watchdog_ms`, and any inherited `WATCHDOG_USEC` is removed otherwise. `WATCHDOG_PID` is never set (the PID is unknown before spawn; libsystemd treats it as absent = applies to the caller) and an inherited one is removed. Gaps: the watchdog arms at spawn, not after READY as systemd does for `Type=notify`; `WATCHDOG=trigger` is ignored and `WATCHDOG_USEC=` from the service is parsed but not honoured; the initial watchdog signal targets the process group, and there is no dedicated `TimeoutAbortSec=` or abort-time extension. | `state_and_watchdog_deadlines`, `watchdog_kills_and_restarts_silent_child`, `watchdog_usec_is_exported_to_the_service_environment`, `watchdog_signal_accepts_supported_names_and_rejects_other_values`, `watchdog_sends_configured_signal_and_restarts_after_reaping`, `watchdog_escalates_when_configured_signal_is_ignored` |
| Journal structured logging | journald native protocol and trusted metadata | Prototype. Encodes native fields and writes to a datagram, append file, or stderr. `OX_UNIT` carries the client-supplied unit label because journald supplies trusted fields such as `_SYSTEMD_UNIT` itself. | `simple_encoding`, `multiline_encoding_and_priority_clamp`, `file_sink_appends`, `datagram_sink_delivers` |
| Journal storage, rotation, and query | Persistent or volatile journal, retention, indexing, and journalctl | Missing. The append sink writes raw entries. | `journal` |
| SIGTERM/SIGINT forwarding and process groups | Manager signal handling and unit shutdown policies | Prototype. Services lead their process groups. With `session=true` (default off), the required exec launcher calls `setsid` to create a new session without the supervisor's controlling terminal. Supervisor catches TERM/INT/QUIT/HUP/USR1/USR2/CHLD plus the shutdown requests PWR and SIGRTMIN+3/+4/+5 (systemd halt/poweroff/reboot; SIGRTMIN+3 is the stop signal container runtimes send a systemd PID 1, and uncaught it hangs `podman stop` until SIGKILL because the kernel only delivers handled signals to PID 1) via signal-hook. The shutdown-only signals are never forwarded to services: they map to the policy SIGTERM (or the unit `KillSignal=`) with full grace. Termination triggers a parallel graceful group stop: every service is signalled in reverse order first (the received SIGTERM/SIGINT/SIGQUIT forwarded as-is unless the unit sets `KillSignal=` / `stop_signal=`, which always wins; `KillSignal=SIGKILL` skips grace), grace periods run concurrently (10 s default, `TimeoutStopSec=` / `stop_timeout_ms=` / `OX_INIT_STOP_TIMEOUT_MS`), each service escalates to SIGKILL at its own deadline, a second termination signal escalates immediately, and cleanup after the leader exits plus orphan reaping complete before stop returns. Container profile: [init-container.md](init-container.md), tested by `scripts/init-container-test.sh`. Other forwarded signals target the service group. Guards refuse group 0/1 and the supervisor's own group. A launcher still in the supervisor's group receives signals by PID. Descendants that leave the group, including by calling `setsid`, escape group signalling but not cgroup kill escalation when placement succeeded (see cgroup kill row). | `supervisor_catches_sigterm_delivered_to_itself`, `catcher_observes_every_termination_signal`, `sighup_does_not_stop_the_catcher`, `supervisor_graceful_stops_on_sigrtmin_plus_3`, `received_sigrtmin_stop_maps_to_sigterm_with_grace`, `forward_signal_reaches_running_child_and_never_forwards_kill`, `received_sigint_is_forwarded_not_rewritten_to_sigterm`, `explicit_kill_signal_wins_over_received_signal`, `parallel_stop_bounds_shutdown_by_longest_grace_not_sum`, `second_termination_signal_escalates_without_waiting_out_grace`, `kill_signal_sigkill_skips_grace_period`, `cli_sigint_stops_service_with_sigint_and_exits_clean`, `session_group_sigterm_reaches_grandchild`, `stop_kills_group_members_left_after_leader_exits`, `signals` tests, `scripts/init-container-test.sh` (real containers) |
| Direct-child zombie reaping | Reaps tracked children | Prototype. Polls `Child::try_wait` and waits for children during explicit stop. | `reaps_and_restarts_exited_child_after_backoff` |
| Orphaned-grandchild reaping via waitpid(-1) | Reaps adopted descendants as PID 1 | Prototype. Child-subreaper via rustix prctl before spawn (PID 1 adopts by default); adopted zombies found via `/proc`, tracked direct children excluded, each reaped with targeted `waitpid(pid)` (never any-child, so `Child::try_wait` accounting cannot be stolen). Reap on SIGCHLD + periodic scan. | `orphaned_grandchild_is_adopted_and_reaped`, `orphans` tests |
| Unit file parsing | Unit files, drop-ins, and generators | Partial. Explicitly loaded service files support a subset of dependency (`After`, `Before`, `Requires`, `Wants`), `Type=simple|notify`, `NotifyAccess=main`, `TimeoutStartSec`, start, restart, watchdog, `Environment=`/`EnvironmentFile=` (reserved protocol names refused, values never echoed in errors), `WorkingDirectory=` (dash prefix keeps the inherited directory when missing), numeric `User=`/`Group=` only (named ids refused, no NSS lookup; a non-root `User=` requires an explicit `Group=`; ids are applied at spawn and spawn fails rather than running with the supervisor credentials), and a Condition/Assert subset (PathExists, PathIsDirectory, Architecture, with negation/trigger prefixes; unsupported kinds are parse errors, failed conditions skip the start, failed asserts fail it). Drop-ins, generators, and unit discovery remain missing. | `parses_service_unit_subset`, `notify_readiness_directives_are_validated`, `unit_file_notify_directives_drive_the_supervisor`, `check_units_reports_notify_gating_and_rejects_wider_notify_access`, `check_units_validates_and_reports_without_launching`, `unit_files_override_environment_and_keep_other_services` |
| D-Bus and control interface | Manager D-Bus API and systemctl | Partial. No D-Bus or systemctl; a Unix control socket (`OX_INIT_CONTROL_SOCKET`, mode 0600, same-uid peer-credential gate) serves `PING`/`STATUS`/`REGISTER`/`REQUESTFD`/`PASSFD` from the supervisor tick, with SCM_RIGHTS fd passing to running processes. No polkit, no per-service isolation beyond the REGISTER child-PID check. | `control` tests, `cli_control_socket_wiring_and_clients` |
| Timers | Timer units and calendar schedules | Validation only. The CLI checks a subset of timer unit directives. Scheduling, activation, and persistent catch-up remain unimplemented. | `parses_timer_unit_subset`, `check_timers_reports_each_path_without_launching` |
| Mount and automount | Mount and automount units | Missing. | No implementation |
| SELinux context transitions | SELinux-aware execution and unit configuration | Missing. | No implementation |
| User sessions and logind | User managers and session/seat tracking | Missing. | No implementation |
| Resource accounting | Per-unit cgroup resource accounting | Missing. The cgroup module handles placement and optional limit writes. | `cgroup` |

## Running the prototype

Run the unprivileged tests with `cargo test -p oxidation-init`. Tests use temporary
directories, mock cgroup roots, local Unix sockets, and child processes.

Set `OX_INIT_SERVICES` to a semicolon-separated list. Arguments are split on
whitespace. For example, use
`worker[after=setup,requires=setup,watchdog_ms=5000]:/path/to/worker;setup:/path/to/setup`.
Dependency attributes are `after`, `before`, `requires`, and `wants` (join
several names with `+`). `type=notify` (or `type=simple`) and
`start_timeout_ms=<ms>` (default 90000, at most 3600000, 0 disables)
configure readiness gating; see the notify bullets below.
Set the service attribute `session=true` to start in a new session detached
from the supervisor's controlling terminal. The default is `session=false`.
The service requires an exec launcher for this option. The CLI configures its
own executable as the launcher when available. With socket activation, the
same launcher sets up the session and preserves the fd 3 and `LISTEN_PID`
contract across exec.

Use `oxidation-init --unit-file PATH --unit-file PATH` to load service
units. The filename supplies the service name, with an optional
`.service` suffix stripped. Files override matching `OX_INIT_SERVICES`
entries. Duplicate names within either source are errors. Dependencies
resolve across both sources when running. Use
`oxidation-init --check-units PATH...` to validate the listed files and
their dependency graph without launching services or reading
`OX_INIT_SERVICES`. The command reports parsed services in startup order
and exits 0 on success or 2 on error.

- `[Unit]` accepts whitespace-separated `After`, `Before`, `Requires`, and `Wants`.
  It strips `.service` from dependency names and silently skips other
  unit types, including targets.
- `[Unit] StartLimitBurst` accepts a positive unsigned 32-bit count.
  `[Unit] StartLimitIntervalSec` accepts whole seconds or whole values
  with `s`, `ms`, or `min` suffixes. The equivalent env attributes are
  `start_limit_burst` and `start_limit_interval_ms`. Both formats
  default to 5 attempts in a 10 s window. The initial spawn and failed
  spawn attempts count. At the limit, the supervisor skips the spawn,
  emits `StartLimitHit`, logs the service and limit to the journal, and
  cancels automatic retries for that service. An explicit later start
  can proceed once enough attempts have aged out of the window. A
  zero interval disables the window. Restart delay and the retry cap
  still apply.
- `[Service]` requires one nonempty `ExecStart`. It splits argv on
  whitespace outside simple double quotes. Shell metacharacters
  `; | & $`, backticks, and `%` specifiers are rejected even inside
  quotes. Command prefixes, backslash escapes, and line continuations
  are unsupported.
- `Type=simple` and `Type=notify` are accepted. A plain service releases
  its dependents as soon as it has been spawned. A `Type=notify` service
  releases them only on READY=1 and requires `OX_INIT_RUNTIME_DIR` (the
  supervisor refuses to start otherwise). Until then it is shown as
  `starting` and its dependents as `pending` in the control `STATUS`.
  If the service does not send READY=1 within `TimeoutStartSec=` (default
  90 s, at most 60 min, `0` disables the timeout and waits forever; an
  `EXTEND_TIMEOUT_USEC=` from the service extends it), it is killed
  (cgroup kill when placed, then group kill), a `StartTimeout` event is
  emitted, and the restart policy applies. A service that exits before
  READY, fails to spawn, or hits its start limit counts as failed. The
  dependents of a failed service that name it in `Requires=` are not
  started and emit `DependencyFailed`; dependents that only use `After=`
  or `Wants=` start anyway. `NotifyAccess=main` is accepted and is the
  only supported access level: notifications are trusted only from the
  service's tracked main PID, using kernel-reported sender credentials.
  A wrapper that forks the real daemon and notifies from the child is
  therefore rejected; `NotifyAccess=all` and other values are errors.
- `Restart` defaults to `on-failure` for unit files. `always` also retries
  clean exits and `no` disables retries. Env-defined services continue
  to retry clean exits. `RestartSec` accepts the same whole values and
  `s`/`ms`/`min` suffixes as `WatchdogSec`; it must be nonzero and at
  most 1 h, and is the base delay that doubles per restart attempt
  (capped at max(5 s, base)). The env spec equivalent is
  `restart_ms=<milliseconds>` with the same bounds.
- `TimeoutStartSec` accepts the same value forms as `WatchdogSec`, up to
  60 min; `0` disables it. It only has an effect on `Type=notify`.
- `WatchdogSec` accepts whole seconds or whole values with `s`, `ms`, or
  `min` suffixes. Zero disables the watchdog.
  `X-OxidationSession=true` is a `[Service]` extension that enables the
  same session setup as the env attribute.
- `[Service] WatchdogSignal=` accepts `SIGABRT`, `SIGQUIT`, `SIGTERM`,
  and `SIGKILL`. Other values, including empty values and signal numbers,
  are unit errors. The first three signal the service's process group on
  watchdog expiry and allow up to `TimeoutStopSec=` for the leader to exit
  (10 s with the default supervisor policy). A failed send skips the grace
  period. At the deadline or after the leader exits, remaining processes
  are subject to SIGKILL cleanup through the group and, when placed,
  the service cgroup. The prototype defaults to immediate SIGKILL, which
  can also be selected explicitly. With `WatchdogSec=0` or no watchdog
  interval, the directive has no runtime effect. Systemd defaults to
  SIGABRT and supports a dedicated abort timeout
  ([systemd.kill](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html#WatchdogSignal=),
  [systemd.service](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#TimeoutAbortSec=)).
- `[Unit] Description` and `[Install] WantedBy` are ignored. Other
  unrecognized directives are ignored with a warning on stderr.

Use `oxidation-init --check-timers PATH...` to validate timer files. It prints
an OK line for each valid file and diagnostics on stderr, continuing through all
paths. It exits 0 if every file passes or 2 if any file fails or no paths are
given. Unknown directives produce warnings.

- `[Timer]` requires at least one `OnCalendar`, `OnBootSec`, or
  `OnUnitActiveSec` directive. Time spans accept a single nonnegative whole
  number with `us`, `ms`, `s`, `min`, `h`, `d`, or `w` immediately after it.
  Bare numbers mean seconds.
- `OnCalendar` accepts `hourly`, `daily`, `weekly`, and `monthly`. It also
  accepts comma-separated weekday names or abbreviations, a 24-hour
  `HH:MM[:SS]` clock time, or both. Clock times may follow a wildcard date,
  as in `Mon,Fri *-*-* 07:30`.
- The parser also reads `[Timer] Persistent` and `Unit`, `[Unit] Description`,
  and `[Install] WantedBy`. Referenced units are unchecked.

Use `--check` for the feature summary. `OX_INIT_RUNTIME_DIR` enables per-service
notify sockets. Use dedicated directories and socket paths owned by the supervisor
because binding replaces existing socket files at those paths.
`OX_INIT_CGROUP_ROOT` defaults to `/sys/fs/cgroup`. Set
`OX_INIT_JOURNAL_SOCKET` for a Unix datagram sink or `OX_INIT_JOURNAL_FILE` for an
append file. The socket setting takes precedence. The default sink is stderr.

Set `OX_INIT_CONTROL_SOCKET=<path>` to enable the control socket. Its
parent directories are created mode 0700 when missing and the socket file
is mode 0600; point it at a supervisor-owned directory. The protocol is
one newline-terminated request per connection (512-byte cap):
`PING`, `STATUS`, `REGISTER <service>`, `REQUESTFD <service>`, and
`PASSFD <service> <fdname>` (the last carries exactly one descriptor
via SCM_RIGHTS). Replies are one `OK ...` or `ERR ...` line; a
`REQUESTFD` reply carries a duplicate of the service's activation
listener. A running service sends `REGISTER` to claim its fd inbox
(the supervisor checks the peer PID against the tracked child PID);
after that, `PASSFD` descriptors are forwarded to it as `FD <fdname>`
messages. Inboxes are dropped when the service exits or the supervisor
stops, and there is no store-and-forward: `PASSFD` to an unregistered
service is an error. Only same-uid peers (or root) are accepted, via
`SO_PEERCRED`; there is no polkit-style authorization, so any same-uid
process can `STATUS`, `REQUESTFD`, or `PASSFD`. Clients:
`oxidation-init --control-ping <path>`, `--control-status <path>`,
`--control-request-fd <path> <service>` (accepts one connection on the
received listener), and `--control-pass-file <path> <service> <fdname>
<file>`. Service names containing spaces cannot be addressed over the
control socket. Pending requests are capped (64, 5-second timeout),
so a same-uid peer can briefly crowd out other control clients; a
registered inbox is non-blocking, so a service that stops reading it
loses its registration on the first WouldBlock forward.

The supervisor returns events from `spawn_all`, `tick`, and `stop_all`.
The CLI polls every 100 ms. Notify events use the time the supervisor polls them.
A standalone, unarmed notify state starts its watchdog clock on first READY or
first ping. Supervised services arm from spawn so a process that never notifies can
still time out. Activation listeners stay bound across child restarts while the
supervisor is running.

## Host PID 1 blockers

- Safe-crate rule: no `unsafe` in oxidation-init, even where that leaves
  gaps. Implemented with safe APIs: signal catching (signal-hook),
  sending (rustix `kill_process`/`kill_process_group`), process-group
  spawn (`CommandExt::process_group`), opt-in session setup (rustix `setsid`),
  adoption/reaping (rustix
  subreaper + targeted `waitpid`), fd 3 placement with `LISTEN_FDNAMES`
  (command-fds + exec launcher + listenfd), SCM_RIGHTS transfer to
  a running process (rustix `sendmsg`/`recvmsg`), and the supervisor
  control socket wiring it in (`control`: peer-credential gate,
  REGISTER child-PID check, PASSFD/REQUESTFD). Remaining gaps:
  control authorization is same-uid only (no polkit/D-Bus, any same-uid
  process can request or pass descriptors; only REGISTER is bound to
  the service PID), one descriptor per PASSFD, no fd store-and-forward
  for unregistered or restarting services, and a forwarded descriptor
  shares file-status flags (e.g. `O_NONBLOCK`) with the sender's copy;
  descendants leaving the process group, including through `setsid`, escape
  the graceful group signal and are only caught at SIGKILL escalation via
  cgroup kill, and only when cgroup placement succeeded; supervisor binds one activation listener per
  service despite the multi-descriptor placement API.
- Readiness gating and notify sender attribution are prototype-level:
  there is no job/transaction engine, no stop-time propagation to
  `Requires=` dependents when a dependency dies, and only
  `NotifyAccess=main` is supported. Placement into the service cgroup
  still happens after spawn, so a very early fork can escape it.
- Cgroup controller delegation, enabling controllers through
  `cgroup.subtree_control`, placement before child execution, and real-kernel
  enforcement need integration and validation.
- SELinux transitions and host boot integration, including boot ordering and
  shutdown, remain unimplemented and untested. Systemd stays PID 1 until
  parity gates (including these) pass.
