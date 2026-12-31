# oxctl and oxpkg

Both are std-only Rust and read-only by default. Probes read `/proc`
and `/sys` directly and shell out only to the platform tools that own
the state (`bootc`, `systemctl`, `journalctl`, `dnf`, `rpm`), each with
a timeout where a hang would otherwise stall the CLI. On a host that
is not image-mode (dev laptop, container) they say so plainly instead
of faking atomic-update state.

## oxctl (crates/oxctl)

```
oxctl status [--json]      host, OS (os-release), kernel, uptime, load,
                           memory, /usr read-only?, OSTree-booted?,
                           bootc summary when present
oxctl doctor [--json] [--strict]
                           health checks (below); exit 1 on any FAIL,
                           with --strict also on any WARN
oxctl tui [--once]         read-only dashboard (below)
oxctl update-check         check for an update (bootc hosts; Pure: A/B)
oxctl update [--apply]     check, or stage the update (root + bootc;
                           Pure: refused, signed A/B bundles)
oxctl rollback-list        booted/staged/rollback deployments
                           (Pure: current/other A/B slot)
oxctl rollback [--apply]   list, or bootc rollback (root + bootc;
                           Pure: automatic A/B rollback)
oxctl service [list]       list services with state/PID
oxctl service [status] <name>
                           one service: state, PID, program
oxctl service logs <name>  last 50 log lines for one service
oxctl log [unit]           last 50 log lines (whole log, or one unit)
oxctl metrics [--json]     metrics from /proc (text by default)
oxctl disk [--json]        block devices and filesystem usage
oxctl net [--json]         network diagnosis (link/address/route/DNS/Wi-Fi)
oxctl user [--json]        human users from /etc/passwd
oxctl compose [--file F] [--project N] [--state-dir D] [--store D]
              [--youki PATH] [--cgroups-path P|none]
              <up|down [--volumes]|ps|config>
                           compose subset (below)
oxctl getenforce [--json]  SELinux mode (Enforcing/Permissive/Disabled)
oxctl sestatus [-v] [-b] [--json]
                           SELinux status block (-v process contexts,
                           -b policy booleans)
```

`getenforce`/`sestatus` are the read-only SELinux operator
tools, pure Rust with no libselinux: they read selinuxfs
(`/sys/fs/selinux/enforce`, `policyvers`, `mls`,
`deny_unknown`, `checkreqprot`, `booleans/*`),
`/proc/{self,1}/attr/current`, and the mode config
(`/etc/selinux/config`, or `/etc/oxidation/pure.conf` on Pure,
where the root directory and loaded policy name report Pure's
own `/etc/oxidation/selinux` / `oxidation-pure`). Both rootfs
builders also install bare `getenforce` and `sestatus`
symlinks to `oxctl`; under those names the output, flags and
exit codes follow the GNU tools for the common cases
(`getenforce` ignores arguments and exits 0, `sestatus`
unknown option exits 255, disabled SELinux prints `Disabled` /
`SELinux status: disabled` and exits 0). `sestatus -v` prints
process contexts only, not GNU's `/etc/sestatus.conf`
file-context list. There is no `setenforce`/`chcon`/`runcon`/
`restorecon`: the Pure policy neverallows enforcement flips
outside PID 1 and `admin_t` holds no relabel grants; the
design notes for that write side are in
docs/pure-selinux-gates.md.

On Oxidation Pure (no systemd) `service list`/`status`/`logs`
and `log` read PID 1's own state instead: the
`/run/oxidation/ready` marker, `service=` lines in
`/etc/oxidation/pure.conf`, live `/proc` state, and a bounded
tail of `/var/log/oxidation-init.log` (plain PID 1 lines plus
the supervisor's journal-native entries, filtered by unit).
Configured-but-not-started and started-but-not-running services
are stated as such, unknown names list the known services, and
exit is nonzero when anything listed is not running. There is
no start/stop/restart command yet (the supervisor control
socket is root-only and Pure has no sudo/root shell for the
admin): those verbs refuse plainly, name the recovery path
(`oxctl service logs <name>`, edit `pure.conf`, reboot), and
never fake success. On systemd hosts the same verbs delegate
to `systemctl`/`journalctl`, and start/stop/restart point at
`sudo systemctl …` because oxctl is read-only apart from
`--apply`.

`oxctl net` names the first broken link — no interface, no link,
Wi-Fi configured but not joined (wrong passphrase looks like
this), no address (DHCP/static), no default route, or no DNS —
with one next step, and exits 1 unless the configuration is
complete. It reads recorded state only (sysfs, /proc/net,
resolv.conf, wifi-ready; wifi.conf contents are never read), so
"ok" means configured, not probed: gateway/nameserver
reachability is not claimed. JSON keeps the v1
`interfaces`/`has_default_route` fields; address, route,
nameservers, wifi and diagnosis fields are additive.

### compose subset

`oxctl compose` drives oxidation-contain + youki. Alpha subset:
`services` with `image`, `command`, `environment`, `ports`,
`volumes` (bind and named), `depends_on` (start order only),
`mem_limit`/`cpus`/`pids_limit` (cgroup limits; `config` and
`up` show them, and `up` refuses plainly if no delegated
cgroup subtree is writable for them),
plus top-level `volumes:` declarations. Unknown or
unsupported keys (`build`, `healthcheck`, `deploy`, secrets,
profiles, `extends`, ...) error by name, never silently ignored.
Images must already be in the store (`oxidation-contain-pull`);
compose resolves them through the store ref index, re-verifies
manifest and every blob digest, unpacks layers with the safe
unpacker, renders an OCI spec with the mandatory strict seccomp
profile + default caps, and creates/starts via youki. State
lives in `.oxidation-compose/<project>/` next to the compose
file unless `--state-dir` says otherwise. Networking is wired:
a per-project holder user+network namespace owns the bridge
(10.99.77.0/24, gateway .1), each service gets a deterministic
address and service-name DNS from the gateway resolver
(authoritative-only, no upstream) plus generated
`/etc/hosts`/`/etc/resolv.conf`; published TCP/UDP ports are
proxied from the exact host address/port to the declared
container port, and the bridge has no external interface, so
there is no egress or host-LAN access. Named volumes declared
under top-level `volumes:` live in `<state>/volumes/<name>`,
persist across `down`, and are removed only by
`down --volumes`. If networking cannot be set up and the file
declares ports or multiple services, `up` fails closed. On
systemd hosts use a
systemd-manager youki build with `--cgroups-path none`; the
no-systemd Pure build takes the default delegated
`app.slice` cgroupsPath. See docs/pure-containers.md.

On Oxidation Pure there is no bootc (and no dnf/rpm): updates are
signed A/B slot bundles. `update-check`, `update --apply` and
`rollback --apply` there explain that in plain English, name the
current slot from PID 1's ready marker and the next step
(in-guest apply/mark-good/rollback are not yet available to the
admin account, so today `oxidation-abupdate apply`/`rollback` run
host-side against the disk image or from installer/rescue media,
or the newer Pure installer image is booted; an init-owned
staging path is the planned design, and a failed new slot rolls
back automatically by bootloader try-count), change nothing, and
exit 1 so scripts do not read "not checked/not staged" as success.
`rollback-list` on Pure lists the current and other slot and exits
0 only when the current slot is known. Booted without an A/B slot
(direct-kernel, live or proof boot; PID 1's ready marker says
`slot=-`) these verbs say there is no A/B slot in this boot and
that updates/rollback apply to the installed system, exiting 1;
a missing ready marker and a present-but-unparsable one are
reported as their own cases, also exit 1. The TUI update panel
says the same instead of "bootc not found".

`--apply` is the only mutating path (bootc hosts). It refuses without root and
without `bootc`, prints the exact command it runs (`bootc upgrade` /
`bootc rollback`), and reminds that a reboot applies the staged
deployment. `oxctl` itself never reboots silently; automatic staging
and opt-in windowed auto-reboot are the `oxpkg auto-update` /
`oxpkg reboot-window` timers, on by default with an opt-out
([update.md](update.md)).

### doctor checks

| Check | Source | FAIL/WARN when |
|---|---|---|
| os-release | `/etc/os-release` | WARN if `ID` is not `oxidation` |
| immutable /usr | `/proc/mounts` (longest match) | WARN if read-write |
| bootc | `bootc status` | FAIL if present but failing, WARN if absent |
| ostree-booted | `/run/ostree-booted` | WARN if absent |
| selinux | `/sys/fs/selinux/enforce`, else config | WARN if permissive or config-only |
| secure-boot | `SecureBoot-*` efivar | WARN if disabled |
| tpm | `/dev/tpmrm0`, `/dev/tpm0` | WARN if absent |
| failed-units | `systemctl --failed` | FAIL if any |
| sshd, firewalld | `systemctl is-active` | WARN if not active |
| root-disk | `df -P /` | WARN ≥85%, FAIL ≥95% |
| dns | `/etc/resolv.conf` | WARN if no nameserver |
| default-route | `/proc/net/route` | WARN if no IPv4 default |
| time-sync | `timedatectl` | WARN if NTP unsynchronized |
| var-disk | `df -P /var` | WARN ≥85% full, FAIL ≥95% full |
| memory-available | `MemAvailable` / `MemTotal` in `/proc/meminfo` | WARN <10% available, FAIL <5% available |
| swap-usage | `SwapTotal` and `SwapFree` in `/proc/meminfo` | WARN >50% used, PASS if no swap is configured |
| load-per-cpu | 1-minute load in `/proc/loadavg` divided by Rust's `available_parallelism()` | WARN >1.5×, FAIL >3× |
| pending-reboot | `/run/reboot-required` and existing `bootc status` output when bootc is installed | WARN if the marker exists or a bootc deployment is staged |
| pure-ready | `/run/oxidation/ready` marker (Pure only) | FAIL/WARN if PID 1 did not report ready or a listed service is not running |
| ssh-host-key | configured host key file (Pure only) | FAIL if missing or not `0600` |
| ssh-authorized-keys | admin `authorized_keys` (Pure only) | FAIL if no usable key is present |
| guard-config | `/etc/oxidation/guard.conf` (Pure only) | FAIL if the default-deny policy does not parse; WARN/UNKNOWN if absent/unreadable |
| network-address | address markers / interfaces (Pure only) | FAIL/WARN if no usable primary address is recorded |

On Oxidation Pure the systemd/bootc rows above are replaced by
native probes: `failed-units`/`sshd`/`firewalld` read PID 1 service
state and the guard, and bootc/OSTree report PASS as not used
(A/B slots instead), so a healthy Pure host is not told to run
`systemctl`. The five Pure-only rows are absent on other hosts.

These five checks report WARN with a reason if required data is unavailable.
On hosts without bootc, the pending reboot check uses the marker alone.

Doctor prints a one-line remediation hint under every non-PASS check
and `--json` carries it as a per-check `hint` (string, or null for
PASS). Hints are static advice text; oxctl never runs them. UNKNOWN
checks never affect the exit code, even with `--strict`. Unknown
`doctor` arguments exit 2 with a usage line. `doctor --json` has a
top-level `schema_version` (currently 2; 1 was the unversioned
shape). Adding fields does not bump it; removing, renaming or
retyping a field does.

`--json` on `status`/`doctor` emits one JSON object (hand-rolled
escaping; no serde dependency) for Cockpit/agent consumption later.
Doctor JSON keeps `fails`/`warns`/`checks` and adds `passes`,
`unknowns`, and a `facts` object: `os_id` (os-release `ID`),
`selinux_mode` (`enforcing`/`permissive`/`disabled`),
`failed_units` (count from `systemctl --failed`), `bootc_present`,
and `root_disk_free_bytes`/`root_disk_total_bytes`/
`root_disk_used_percent` for `/` (from `df -P -k /`). Facts are
read-only, need no sudo, and degrade to `null` when a probe is
unavailable instead of failing the command.

### Argument validation

Every subcommand rejects unknown or repeated arguments with a usage
line and exit code 2: `status`/`metrics`/`disk`/`net`/`user` accept only
`--json`; `update`/`rollback` only `--apply`; `update-check` and
`rollback-list` take none (so `--json` there is an error, not silently
text). `service` takes no argument or `list` (list), a name or
`status <name>`, or `logs <name>`; `log` takes at most one unit.
A name starting with `-` is rejected. `start`/`stop`/`restart`
with a name refuse with exit 1 (above); any other shape is a
usage error with exit 2. These positional arguments are
intentional. `oxctl <command> --help` and `oxctl help <command>`
print that command's usage and exit-code notes and exit 0. An
unknown command exits 2 with the full usage; a near-miss typo
(`doctr`, `stat`) first names the likely command
(`did you mean \`oxctl doctor\`?`) and runs nothing.

### JSON stability

Every `--json` output is a single top-level object (never an array;
lists such as `devices`, `interfaces`, `users` are nested under a key)
whose first key is an integer `schema_version`. A first-versioned
output starts at 1.

| Command | `schema_version` | Why |
|---|---|---|
| `status` | 1 | first versioned shape |
| `metrics` | 1 | first versioned shape |
| `disk` | 1 | first versioned shape |
| `net` | 1 | first versioned shape |
| `user` | 1 | first versioned shape |
| `doctor` | 2 | shape changed after an unversioned v1 |

Policy: the version of one command bumps when a field is removed,
renamed, retyped (including non-null becoming nullable) or changes
meaning. Adding a field does not bump it, so consumers must ignore
unknown keys. Key order is not guaranteed except that `schema_version`
is emitted first. Versions are per command and independent. Before this
change `status`, `metrics`, `disk`, `net` and `user` emitted the same
fields without a version; consumers can treat a missing
`schema_version` as that unversioned shape. Tests parse every output
with a small test-only JSON parser and check version and top-level keys.

### metrics

`oxctl metrics --json` emits one JSON object using the same metric names
and units as the default text output.

| Key | Value |
|---|---|
| `oxidation_uptime_seconds` | Uptime in whole seconds |
| `oxidation_load1` | One-minute load average |
| `oxidation_memory_total_bytes` | Total memory in bytes |
| `oxidation_memory_available_bytes` | Available memory in bytes |

Every key has a numeric value or `null` when the metric is unavailable.
The CPU line from `/proc/stat` appears as a comment in the text output.

### disk, net, and user

Each command defaults to text and emits one JSON object with `--json`.
Extra arguments produce a usage error with exit code 2.

- `disk` lists block devices from `/sys/block` in `devices`, excluding names
  that start with `loop`, `ram`, or `zram`. Each entry has `path` and a numeric
  `size_gib` rounded to one decimal place. An unreadable or invalid size
  appears as zero. `df` contains the text from a successful
  `df -hP / /var /boot` probe, or `null` if the probe is unavailable or fails.
- `net` is the diagnosis above, not just a listing: text names the
  first broken link and one next step, and exit is 1 unless the
  configuration is complete (this applies to `--json` too). JSON
  keeps the v1 `interfaces` list (`name`/`state`/`mac` from
  `/sys/class/net`; missing values are empty strings) and
  `has_default_route` (an IPv4 default in `/proc/net/route`), and
  additively carries address, route, nameservers, Wi-Fi and the
  diagnosis. "Ok" means configured from recorded state, not probed.
- `user` lists `users` from `/etc/passwd` with `name`, numeric `uid`, `home`,
  and `shell`. It includes UID 0 and UIDs 1000 through 59999.

### tui dashboard

`oxctl tui` draws four panels from the same probes as `status` and
`doctor`: **status** (host/OS/kernel/uptime/memory/immutable /usr),
**services** (failed units first, running-service count, sshd /
firewalld / NetworkManager / cockpit.socket state), **update**
(booted/staged/rollback images from `bootc status`, or a plain
"bootc not found" on a dev host), and **health** (doctor summary with
FAIL/WARN lines before passes, so truncation never hides a problem).
Keys: `q` (or Esc/Ctrl-C) quits, `r` refreshes the snapshot and
re-reads the terminal size after a resize. Wide terminals (>=96
columns) get a 2x2 grid, narrow ones stack the panels.

It is std-only like the rest of oxctl: no ratatui/crossterm/libc.
Raw mode goes through the platform `stty` (`stty -g` is saved and
restored verbatim on exit, including on unwind), drawing is ANSI
alternate-screen with the flat turquoise brand accent (`NO_COLOR`
disables colour). Probe output is stripped of control characters
before rendering, so a hostile unit name cannot inject escape
sequences. The dashboard never mutates anything and never runs the
network update check itself; the update panel points at
`oxctl update-check` / `sudo oxctl update --apply`.

`oxctl tui --once` prints one plain frame and exits. The same
fallback happens automatically when stdin/stdout is not a terminal,
`TERM=dumb`, or `stty` is unavailable, so the dashboard stays
scriptable. Rendering is a pure function of (snapshot, width,
height) with unit tests for layout invariants at wide/narrow sizes,
truncation, sanitising, and keys.

## oxpkg (crates/oxpkg)

Oxidation is image-mode: packages belong in the signed OS image, not
layered onto a read-only `/usr`. oxpkg therefore wraps rpm/dnf
read-only and refuses mutation on immutable hosts. It does not
reimplement dnf's solver (docs/decisions.md: RPM-native, oxpkg wraps).
For Oxidation Pure extra tools there is a separate signed package
manager, `oxpkg extra install|remove|list|verify|rollback`
(content-addressed store, generation profiles, unsigned packages
refused); see [oxpkg-extra.md](oxpkg-extra.md).

```
oxpkg status                    host tools, booted/staged/rollback images
oxpkg update [--dry-run|--apply] [--reboot] [--force]
oxpkg rollback [--dry-run|--apply] [--reboot] [--force]
oxpkg auto-update [--config PATH] [--dry-run|--apply]
oxpkg reboot-window [--config PATH] [--dry-run|--apply]
oxpkg search <term> [--refresh] dnf search
oxpkg info <pkg> [--refresh]    rpm -qi if installed, else dnf info
oxpkg history <pkg> [--json]    install time/size of each installed version,
                                newest first (rpm -q --queryformat, read-only).
                                Not installed: exit 1; rpm missing or bad
                                name: exit 2. Unavailable tags show unknown
                                (null in --json)
oxpkg list [pattern]            installed packages (rpm -qa), sorted
oxpkg query <pkg>               installed? which version (rpm -q)
oxpkg provides|requires <pkg>   rpm --provides/--requires, dnf repoquery
                                fallback for uninstalled packages
oxpkg verify [pkg]              rpm -V <pkg> (silence = clean), or
                                rpm --verifydb with no argument
oxpkg install|remove|upgrade <pkg>...
```

Read-only means read-only: dnf runs with `--cacheonly` so metadata is
never refreshed or written unless `--refresh` is passed explicitly
(a hint is printed when the cache-only path comes up empty). Package
names are validated (no leading `-`, no shell metacharacters) before
anything is executed, and commands are exec'd directly, never via a
shell.

### Image update and rollback

`oxpkg update` previews `bootc upgrade`, and `oxpkg rollback` previews
`bootc rollback`. `--dry-run` selects the same preview explicitly. The
preview prints the command and reads local deployment status. Pass
`--apply` as root on a bootc host to change the queued deployment.

If a staged image is pending reboot, reboot first or use `--force` to
supersede it. Rollback always requires an existing rollback deployment.
`oxpkg status` shows the detected images and whether a staged image is
pending reboot when bootc status is available.

Apply checks for a booted image and failed systemd units before and
after the bootc command. An absent `systemctl` makes health
unverifiable and fails the check closed. If verification fails after an update and oxpkg confirms a
new staged image, it attempts a compensating `bootc rollback` and reports
the outcome. Bootc rollback discards the staged update and queues the
fallback deployment. [bootc rollback manual](https://bootc.dev/bootc/man/bootc-rollback.8.html)
If an explicit rollback still leaves an upgrade staged, oxpkg reports
verification failure, retains the transaction marker, and withholds any
requested reboot.

`oxpkg update` itself does not reboot unless `--reboot` is passed;
`--apply --reboot` requests a reboot only
after the operation and its health checks succeed. `--dry-run --reboot`
previews that request. Test hooks `OXPKG_BOOTC_BIN` and
`OXPKG_SYSTEMCTL_BIN` select alternate executable paths for
unprivileged preview/status only; a root process ignores them and
resolves `bootc`/`systemctl` from `PATH`, so an inherited environment
cannot select the binary a privileged apply/reboot executes.

### Automatic staging (`oxpkg auto-update`)

`oxidation-update-stage.timer` (enabled by the shipped preset) runs
`oxpkg auto-update --apply` daily at 00:30 local plus jitter. It
stages only when `auto_update=true` in `/etc/oxidation/update.conf`
(shipped true; missing/empty/invalid config fails closed), the booted
image follows a registry reference (a local origin such as a
local-ISO install is a clean no-op until `bootc switch` to a registry
ref), and nothing is already staged. Staging delegates to the
health-checked `oxpkg update --apply` path above and never reboots.
Preview is the default; `--apply` requires root. Opt out with
`auto_update=false` or by disabling the timer. Full policy, including
the no-post-boot-watchdog gap: [update.md](update.md).

### Staged-reboot window (opt-in; reboot is user-chosen by default)

A staged deployment boots on the next reboot, whenever that happens.
`oxpkg reboot-window` evaluates whether *now* is an acceptable moment
to reboot into it, using the shared policy in `crates/oxidation-update`.
Preview is the default; it prints one decision: `disabled`, `defer`
(with the reason and when the window next opens), `no staged
deployment`, `unhealthy`, or `would reboot now`.

**Auto-reboot is opt-in:** shipped `auto_reboot=false` and the preset
disables `oxidation-reboot-window.timer`, so a staged deployment
applies on your next manual reboot, never forced. To opt in, set
`auto_reboot=true` in `/etc/oxidation/update.conf` and enable the
timer (runs `oxpkg reboot-window --apply` as root every 15 minutes).
A missing, empty, or invalid config fails closed. Even when opted
in, a reboot happens only when all of these hold, and every probe
failure defers instead of rebooting:

- a deployment is actually staged (`bootc status`),
- local time is inside the window (`window_start`/`window_end`,
  default 02:00-04:00; may wrap midnight, e.g. 23:00-01:00, and
  `window_days` are the weekdays the window *starts* on),
- no operator deferral is active (`defer_until_file` holding a
  unix-seconds timestamp; deferrals beyond `max_defer_hours`,
  default 168, are ignored as typos),
- the health gate passes (`require_healthy=true` by default: no
  failed systemd units; absent `systemctl` fails closed).

Config parsing is strict: unknown or duplicate keys and bad values are errors, so a
typo fails closed. Local time comes from `date` (std has no timezone
API), so the window follows `/etc/localtime` including DST.

`oxidation-agent` evaluates the same policy and reports it - the
`staged_reboot` field in `/healthz`, the
`oxidation_staged_reboot_decision` metric,
`oxidation-agent --reboot-check`, and a journal line when the decision
changes (`OX_AGENT_REBOOT_CHECK_SECS`, default 60, 0 disables) - but
never reboots: its unit is `DynamicUser` + `NoNewPrivileges`, and
actuation stays with the root timer/`oxpkg --apply` path above.

### install/remove/upgrade refusal

A host is immutable if it is OSTree-booted (`/run/ostree-booted`) or
`/usr` is mounted read-only. There, mutation is refused (exit 1) with
the supported paths spelled out:

1. **Add it to the image** - `RUN dnf install -y <pkg> && dnf clean all`
   in the Containerfile, rebuild + push, then
   `oxctl update-check && sudo oxctl update --apply` (`bootc upgrade`).
   Rollback stays `sudo oxctl rollback --apply`.
2. **User-space app** - `flatpak install <app>` where available.
3. **Dev/mutable sandbox** - toolbox/distrobox/`podman run`, none of
   which touch the host `/usr`.

If `rpm-ostree` is present the refusal notes that layering exists but
is deliberately not wrapped (it complicates upgrades/rollback).

On a mutable dev host oxpkg still refuses by default; passing
`--allow-mutable-host` delegates to `dnf install|remove|upgrade`
(dnf itself enforces root). That flag exists for development only and
must never be needed on an Oxidation host.

## Shell completions

`oxctl completions <fish|bash|zsh>` prints a completion script for all
subcommands and flags to stdout, generated from the same command table as
the usage text. Redirect it to your shell's completion directory; oxctl
itself writes no files.
