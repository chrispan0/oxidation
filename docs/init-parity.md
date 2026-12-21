# oxidation-init parity prototypes

Systemd remains PID 1 in the shipped Oxidation image. The
`oxidation-init` crate is a container and service supervisor prototype.
Safe crates only: no `unsafe` anywhere in the crate (workspace
`unsafe_code = "deny"`, no exceptions); signal catching, orphan
reaping, and fd placement use signal-hook, rustix, command-fds, and
listenfd safe APIs.

| Feature | systemd | oxidation-init status | Evidence |
| --- | --- | --- | --- |
| Service spawn, restart, and backoff | Unit restart policies, delays, and start rate limits | Prototype. Retries up to 100 times with exponential delay from 100 ms to 5 s. | `reaps_and_restarts_exited_child_after_backoff`, `supervisor` |
| Dependency ordering | Unit ordering and dependency semantics | Partial. Stable startup ordering and reverse shutdown. Requires checks declarations. Startup proceeds after a dependency's spawn attempt, independent of readiness or success. | `dependency_chain_and_reverse_stop_order`, `starts_and_stops_in_dependency_order` |
| Cgroup v2 placement | System and service cgroup hierarchy | Prototype. Best-effort placement after spawn in an accessible v2 hierarchy. | `supervisor_places_pid_in_mock_cgroup` |
| Cgroup controller delegation and limits enforcement | Enables and delegates controllers and applies unit resource policy | Partial. The library writes requested limits to existing files. Controller enablement, delegation, and kernel enforcement are unverified. | Mock file writes in `mock_placement_and_limits` |
| Socket activation | Activation descriptors start at fd 3 and use `LISTEN_PID`, `LISTEN_FDS`, and `LISTEN_FDNAMES` | Prototype. Listener placed at fd 3 via command-fds with optional validated `LISTEN_FDNAMES` name (`fdname=` spec attribute; multi-descriptor placement API at fd 3..); exec launcher stamps `LISTEN_PID` and execs the service (PID/fd preserved); receiving via listenfd; strict contract checked in test child. Legacy stdin fd 0 when no launcher configured. SCM_RIGHTS transfer to a running process implemented via rustix safe `sendmsg`/`recvmsg` (bounded, close-on-exec, truncation rejected), but not yet wired into a supervisor control path. Supervisor binds one listener per service. | `child_accepts_activation_socket_on_fd3`, `named_activation_fd3_carries_listen_fdnames`, `child_accepts_legacy_activation_socket_on_stdin`, `supervisor_wires_activation_socket`, `scm_rights_transfers_usable_fds_to_running_process`, `scm_rights_rejects_truncation_and_bad_bounds` |
| sd_notify READY | Receives readiness notifications with sender attribution and unit policies | Partial. Parses READY and emits an event from a per-service socket. Sender credentials and readiness gating are missing. | `supervisor_receives_ready_and_watchdog` |
| Watchdog | Service watchdog tied to unit startup and notification policy | Prototype. A silent child can expire from spawn time. First READY or later pings can extend the deadline. Timeout triggers kill, reaping, and restart. | `state_and_watchdog_deadlines`, `watchdog_kills_and_restarts_silent_child` |
| Journal structured logging | journald native protocol and trusted metadata | Prototype. Encodes native fields and writes to a datagram, append file, or stderr. `OX_UNIT` carries the client-supplied unit label because journald supplies trusted fields such as `_SYSTEMD_UNIT` itself. | `simple_encoding`, `multiline_encoding_and_priority_clamp`, `file_sink_appends`, `datagram_sink_delivers` |
| Journal storage, rotation, and query | Persistent or volatile journal, retention, indexing, and journalctl | Missing. The append sink writes raw entries. | `journal` |
| SIGTERM/SIGINT forwarding to children | Manager signal handling and unit shutdown policies | Prototype. Supervisor catches TERM/INT/QUIT/HUP/USR1/USR2/CHLD via signal-hook; services spawn as process-group leaders; termination signals graceful-stop the group (rustix `kill_process_group`, 10 s grace, SIGKILL, including members left after the leader exits) and exit; others forward to service groups. Guards refuse group 0/1 and the supervisor's own group. Descendants that leave the group escape signalling; cgroup kill remains the authoritative path. | `supervisor_catches_sigterm_delivered_to_itself`, `forward_signal_reaches_running_child_and_never_forwards_kill`, `group_sigterm_reaches_grandchild`, `stop_kills_group_members_left_after_leader_exits`, `starts_and_stops_in_dependency_order`, `signals` tests |
| Direct-child zombie reaping | Reaps tracked children | Prototype. Polls `Child::try_wait` and waits for children during explicit stop. | `reaps_and_restarts_exited_child_after_backoff` |
| Orphaned-grandchild reaping via waitpid(-1) | Reaps adopted descendants as PID 1 | Prototype. Child-subreaper via rustix prctl before spawn (PID 1 adopts by default); adopted zombies found via `/proc`, tracked direct children excluded, each reaped with targeted `waitpid(pid)` (never any-child, so `Child::try_wait` accounting cannot be stolen). Reap on SIGCHLD + periodic scan. | `orphaned_grandchild_is_adopted_and_reaped`, `orphans` tests |
| Unit file parsing | Unit files, drop-ins, and generators | Missing. The prototype uses an environment service list. | `spec` |
| D-Bus and control interface | Manager D-Bus API and systemctl | Missing. The library exposes an in-process supervisor. | `supervisor` |
| Timers | Timer units and calendar schedules | Missing. Watchdog and retry deadlines are internal to the supervisor. | `supervisor` |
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
Use `--check` for the feature summary. `OX_INIT_RUNTIME_DIR` enables per-service
notify sockets. Use dedicated directories and socket paths owned by the supervisor
because binding replaces existing socket files at those paths.
`OX_INIT_CGROUP_ROOT` defaults to `/sys/fs/cgroup`. Set
`OX_INIT_JOURNAL_SOCKET` for a Unix datagram sink or `OX_INIT_JOURNAL_FILE` for an
append file. The socket setting takes precedence. The default sink is stderr.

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
  spawn (`CommandExt::process_group`), adoption/reaping (rustix
  subreaper + targeted `waitpid`), fd 3 placement with `LISTEN_FDNAMES`
  (command-fds + exec launcher + listenfd), and SCM_RIGHTS transfer to
  a running process (rustix `sendmsg`/`recvmsg`). Remaining gaps:
  SCM_RIGHTS is a library API, not wired into a supervisor control
  socket; no session setup (`setsid`) or controlling-terminal handling;
  descendants leaving the process group escape group signalling (cgroup
  kill is authoritative); supervisor binds one activation listener per
  service despite the multi-descriptor placement API.
- Cgroup controller delegation, enabling controllers through
  `cgroup.subtree_control`, placement before child execution, and real-kernel
  enforcement need integration and validation.
- SELinux transitions and host boot integration, including boot ordering and
  shutdown, remain unimplemented and untested. Systemd stays PID 1 until
  parity gates (including these) pass.
