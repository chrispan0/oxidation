# oxidation-init parity prototypes

Systemd remains PID 1 in the shipped Oxidation image. The std-only
`oxidation-init` crate is a container and service supervisor prototype.

| Feature | systemd | oxidation-init status | Evidence |
| --- | --- | --- | --- |
| Service spawn, restart, and backoff | Unit restart policies, delays, and start rate limits | Prototype. Retries up to 100 times with exponential delay from 100 ms to 5 s. | `reaps_and_restarts_exited_child_after_backoff`, `supervisor` |
| Dependency ordering | Unit ordering and dependency semantics | Partial. Stable startup ordering and reverse shutdown. Requires checks declarations. Startup proceeds after a dependency's spawn attempt, independent of readiness or success. | `dependency_chain_and_reverse_stop_order`, `starts_and_stops_in_dependency_order` |
| Cgroup v2 placement | System and service cgroup hierarchy | Prototype. Best-effort placement after spawn in an accessible v2 hierarchy. | `supervisor_places_pid_in_mock_cgroup` |
| Cgroup controller delegation and limits enforcement | Enables and delegates controllers and applies unit resource policy | Partial. The library writes requested limits to existing files. Controller enablement, delegation, and kernel enforcement are unverified. | Mock file writes in `mock_placement_and_limits` |
| Socket activation | Activation descriptors start at fd 3 and use `LISTEN_PID` and `LISTEN_FDS` | Partial. A Unix stream listener becomes child stdin at spawn; `activation` parses the `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES` contract and encodes/decodes SCM_RIGHTS wire format. fd>=3 placement and descriptor transport to running processes are missing. | `child_accepts_activation_socket_on_stdin`, `supervisor_wires_activation_socket`, `activation` tests |
| sd_notify READY | Receives readiness notifications with sender attribution and unit policies | Partial. Parses READY and emits an event from a per-service socket. Sender credentials and readiness gating are missing. | `supervisor_receives_ready_and_watchdog` |
| Watchdog | Service watchdog tied to unit startup and notification policy | Prototype. A silent child can expire from spawn time. First READY or later pings can extend the deadline. Timeout triggers kill, reaping, and restart. | `state_and_watchdog_deadlines`, `watchdog_kills_and_restarts_silent_child` |
| Journal structured logging | journald native protocol and trusted metadata | Prototype. Encodes native fields and writes to a datagram, append file, or stderr. `OX_UNIT` carries the client-supplied unit label because journald supplies trusted fields such as `_SYSTEMD_UNIT` itself. | `simple_encoding`, `multiline_encoding_and_priority_clamp`, `file_sink_appends`, `datagram_sink_delivers` |
| Journal storage, rotation, and query | Persistent or volatile journal, retention, indexing, and journalctl | Missing. The append sink writes raw entries. | `journal` |
| SIGTERM/SIGINT forwarding to children | Manager signal handling and unit shutdown policies | Partial. Explicit stop sends SIGTERM to direct children (external `kill` command), waits a grace period (10 s default), then escalates to SIGKILL, with `SignalForwarded`/`StopEscalated` events. Catching signals delivered to the supervisor itself is missing (needs `sigaction(2)`). | `starts_and_stops_in_dependency_order`, `signals` tests |
| Direct-child zombie reaping | Reaps tracked children | Prototype. Polls `Child::try_wait` and waits for children during explicit stop. | `reaps_and_restarts_exited_child_after_backoff` |
| Orphaned-grandchild reaping via waitpid(-1) | Reaps adopted descendants as PID 1 | Partial (detection). Adopted zombies are detected via `/proc` every 50 ticks and journaled once each; reaping is missing (needs `waitpid(-1)` plus PID 1 or `PR_SET_CHILD_SUBREAPER`). | `orphans` tests, `supervisor` tick scan |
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

- Catching supervisor signals (`sigaction(2)`/`signalfd(2)`), sending signals
  without fork/exec or to process groups (`kill(2)`, `setsid(2)`/`setpgid(2)`),
  and reaping adopted descendants (`waitpid(-1)`, `prctl(PR_SET_CHILD_SUBREAPER)`)
  require an API decision. The standard library has no signal API. A libc or
  signal-hook integration and any unsafe-code allowance need a decision. The
  std-only subsets that exist today are `signals` (forwarding policy, graceful
  stop via the external `kill` command), `orphans` (adopted-zombie detection),
  and `activation` (contract parsing, SCM_RIGHTS wire format).
- The std-only activation prototype passes fd 0 at spawn with `LISTEN_FDS=1` and
  `OX_LISTEN_FD=0`. Systemd passes activation descriptors starting at fd 3 with
  `LISTEN_PID` set to the service PID. The `activation` module parses that
  contract and the SCM_RIGHTS wire format, but fd>=3 placement (`dup2(2)` in
  `pre_exec`) and descriptor transfers to already-running processes
  (`sendmsg(2)`/`recvmsg(2)`) still require a libc/unsafe decision.
- Cgroup controller delegation, enabling controllers through
  `cgroup.subtree_control`, placement before child execution, and real-kernel
  enforcement need integration and validation.
- SELinux transitions and host boot integration, including boot ordering and
  shutdown, remain unimplemented and untested.
