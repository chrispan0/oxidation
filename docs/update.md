# oxidation-update

Staged-reboot window policy, shared by `oxidation-agent` (reports) and
`oxpkg reboot-window` (actuates with `--apply` as root). Config lives at
`/etc/oxidation/update.conf`; `auto_reboot` defaults to false.

## CLI

The `oxidation-update` binary is read-only. The `status` command reports
the result of `evaluate_deferral`.

    oxidation-update check-config [--config PATH] [--json]
    oxidation-update status [--config PATH] [--json]
    oxidation-update --help | --version

`--config` defaults to `/etc/oxidation/update.conf`.

### check-config

Parses and validates the file (strict: unknown or duplicate keys and bad
values are errors) and prints the effective settings: `auto_reboot`, `window`,
`defer_until_file`, `max_defer_hours`, `require_healthy`.

With `--json`, stdout contains one JSON object with those settings plus
`config` (the path), `config_source` (`file` or `missing (defaults)`),
and `valid` (always `true` on success). The window uses the same
description as the text output. An unset `defer_until_file` is `null`.

* Valid: exit 0.
* Invalid or unreadable: reason on stderr, empty stdout, exit 2 in either format.
* Missing file: exit 0, reported as `missing (defaults)` with
  `auto_reboot` set to false. This matches `Config::load`, which treats only
  "not found" as defaults.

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

A configured operator deferral file must contain a single Unix-seconds
timestamp. Leading and trailing whitespace is allowed. An empty or unreadable
file, trailing text, or a second timestamp blocks the staged reboot.
An absent file means there is no operator deferral.

## Packaging

The `Containerfile` installs the binary at
`/usr/libexec/oxidation-update` (not on `PATH`); it has not been run on
a booted host. To test an upgrade and rollback on a booted guest, use
`scripts/upgrade-rollback-test.sh` ([testing.md](testing.md#upgrade-and-rollback-harness)).
