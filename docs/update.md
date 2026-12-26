# Automatic updates

Background staging on by default, reboot is the user's choice
(Chris, 2026-12-23, decisions #10). One timer enabled by the shipped
preset, gated by `/etc/oxidation/update.conf` (shipped
`auto_update=true`, `auto_reboot=false`):

| Timer | When | Does |
|---|---|---|
| `oxidation-update-stage.timer` | daily 00:30 local + up to 30 min jitter, `Persistent=true` | `oxpkg auto-update --apply`: stage the next deployment (`bootc upgrade` via the health-checked `oxpkg update` path) |
| `oxidation-reboot-window.timer` | every 15 min, **opt-in only** (shipped disabled) | `oxpkg reboot-window --apply`: reboot into a staged deployment only inside the configured window (default 02:00-04:00 local) |

Staging never reboots. A staged deployment boots on your next manual
reboot, whenever you choose it. No forced auto reboot.

## Opt out of staging / opt in to auto-reboot

In `/etc/oxidation/update.conf`:

- `auto_update=false`: never stage automatically. Update manually
  with `sudo oxpkg update --apply`. Or
  `sudo systemctl disable --now oxidation-update-stage.timer`.
- Windowed auto-reboot is opt-in: set `auto_reboot=true` **and**
  `sudo systemctl enable --now oxidation-reboot-window.timer`.
  Shipped default is `auto_reboot=false` with the timer disabled.
Deleting or emptying the config file also fails closed: the code
defaults are both false, so only the shipped file's explicit `true`
values enable anything. An invalid file (unknown/duplicate key, bad
value) is an error and stages/reboots nothing; a typo never guesses.
On the actuating (`--apply`) path the config must also be a regular
file, not group/world writable, and root-owned.

Note: `oxidation-firstboot --no-auto-updates` only omits its own
check-only `oxidation-bootc-check.timer`; it does not disable the
shipped staging/reboot timers. Use the opt-out above.

## Local image origin: clean no-op

Staging only follows a registry reference (`ghcr.io/...`,
`docker.io/...`, `host:port/...`). A booted image with a local origin
stages nothing and exits 0: an install-media path
(`/run/install/repo/container`, the local-ISO case), `localhost/`, a
loopback registry, a transport prefix (`oci:`, `containers-storage:`,
...), or an unqualified name. `bootc upgrade` has no remote reference
to follow there. Point the host at a registry image once
(`sudo bootc switch ghcr.io/chrispan0/oxidation:<tag>`); that stages
the switch for the next reboot, and daily staging follows the tag
from then on. A digest-pinned or exact-version tag does not move, so
it receives no updates. An already-staged deployment is never
superseded silently.

## Health checks and rollback: what is and is not covered

Staging delegates to `oxpkg update --apply`:

- Pre-stage: bootc status parses, a booted image exists, no failed
  systemd units, no leftover transaction marker, deployment lock held.
- Post-stage: status re-read, failed-unit check again, and a digest
  that previously failed is quarantined and not re-applied. On
  failure, a compensating `bootc rollback` runs and is verified by
  re-reading status; unverifiable compensation exits 3 (human must
  look) and keeps the transaction marker.
- Reboot gate: staged deployment present, inside the window, no
  operator deferral, health gate (`require_healthy=true`, no failed
  units; absent `systemctl` fails closed), reboot-loop ledger.
  Every probe failure defers instead of rebooting.

**Gap: there is no post-boot watchdog.** A deployment that stages
cleanly but fails to boot, or breaks after boot, is not rolled back
automatically. Rollback is then manual (`sudo oxpkg rollback --apply`,
previous deployment only; it does not undo `/var` or application data
changes). Host update signature policy is also not yet enforced, so
auto-staging trusts the registry reference the host follows
([security.md](security.md)). The signed release upgrade/rollback
path is unproven; an unsigned local KVM lab passed on older commits.

## Config reference

`/etc/oxidation/update.conf`, `key=value`, `#` comments, strict parse.

| Key | Shipped | Code default (missing file) | Meaning |
|---|---|---|---|
| `auto_update` | `true` | `false` | stage automatically |
| `auto_reboot` | `false` | `false` | opt-in: reboot into staged deployment in window (also enable the timer) |
| `window_start` / `window_end` | commented | `02:00` / `04:00` | local-time reboot window; may wrap midnight |
| `window_days` | commented | every day | weekdays the window starts on |
| `defer_until_file` | commented | none | file with a unix-seconds "do not reboot before" timestamp; empty/garbage defers (fail closed), absent means no deferral |
| `max_defer_hours` | commented | `168` | deferrals further out are ignored as typos; values over `720` (30 days) are a parse error |
| `require_healthy` | `true` | `true` | require no failed systemd units before auto-reboot |

## CLI

    oxpkg auto-update [--config PATH] [--dry-run|--apply]
    oxpkg reboot-window [--config PATH] [--dry-run|--apply]
    oxidation-update check-config [--config PATH] [--json]
    oxidation-update status [--config PATH] [--json]

Preview is the default for both `oxpkg` commands; `--apply` requires
root. `oxidation-update` is read-only (installed at
`/usr/libexec/oxidation-update`): `check-config` prints the effective
settings including `auto_update`/`auto_reboot` (missing file: exit 0,
`missing (defaults)`, both false; invalid: exit 2, reason on stderr);
`status` evaluates the reboot decision exactly as `oxidation-agent`
reports it and never reboots. See [oxctl.md](oxctl.md) for the full
`oxpkg` reference and [eol-policy.md](eol-policy.md) for what happens
when a stream reaches end of life (the tag stops moving; switching
streams is an operator action).

To test an upgrade and rollback on a booted guest, use
`scripts/upgrade-rollback-test.sh`
([testing.md](testing.md#upgrade-and-rollback-harness)).
