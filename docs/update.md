# oxidation-update

Staged-reboot window policy, shared by `oxidation-agent` (reports) and
`oxpkg reboot-window` (actuates with `--apply` as root). Config lives at
`/etc/oxidation/update.conf`; `auto_reboot` defaults to false.

## CLI

The `oxidation-update` binary is read-only. It never reboots: `status`
calls `evaluate` and does not call `act`.

    oxidation-update check-config [--config PATH]
    oxidation-update status [--config PATH] [--json]
    oxidation-update --help | --version

`--config` defaults to `/etc/oxidation/update.conf`.

### check-config

Parses and validates the file (strict: unknown keys and bad values are
errors) and prints the effective settings: `auto_reboot`, `window`,
`defer_until_file`, `max_defer_hours`, `require_healthy`.

* Valid: exit 0.
* Invalid or unreadable: reason on stderr, exit 2.
* Missing file: exit 0, reported as `[missing (defaults)]` with
  `auto_reboot: false`. This matches `Config::load`, which treats only
  "not found" as defaults; any other read error is exit 2.

### status

Evaluates the decision with the same probes as the agent (`date`,
`bootc status`, `systemctl --failed`) and prints the token and
description, e.g. `disabled` / `disabled: auto_reboot is false ...`.
With `--json`:

    {"decision":"disabled","description":"...","auto_reboot":false,
     "config":"/etc/oxidation/update.conf","config_source":"file"}

`config_source` is `file` or `missing (defaults)`. Exit 0 whatever the
decision is (probe failures show up as `defer`/`unhealthy`); exit 2 only
for an invalid config or bad usage. With `auto_reboot=false` nothing is
probed.

## Packaging

The binary is not yet installed in the image (the Containerfile only
installs `oxctl` and `oxpkg` from the workspace build).
