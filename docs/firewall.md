# oxidation-fw

`oxidation-fw` is a thin, std-only Rust wrapper around `firewall-cmd` for
reading firewall configuration and adding or removing ports and services.
Firewalld remains the source of truth and the compatibility API. The wrapper
uses the host's `firewall-cmd` and inherits firewalld's authorization rules.

## Usage

| Command | Behavior |
|---|---|
| `oxidation-fw status [--zone <zone>]` | Show daemon state, the default zone, and active zones. With `--zone`, show that zone's details instead of the active zones. |
| `oxidation-fw list [--zone <zone>] [--permanent]` | Print the zone's `--list-all` output verbatim. |
| `oxidation-fw export [--zone <zone>] [--permanent]` | Print a portable text export of the zone's services and ports. |
| `oxidation-fw check [--zone <zone>]` | Compare runtime and permanent services and ports and flag risky openings. |
| `oxidation-fw add-port <port>/<proto> [--zone <zone>] [--permanent] [--apply]` | Preview or add a port or port range. |
| `oxidation-fw remove-port <port>/<proto> [--zone <zone>] [--permanent] [--apply]` | Preview or remove a port or port range. |
| `oxidation-fw add-service <service> [--zone <zone>] [--permanent] [--apply]` | Preview or add a named service. |
| `oxidation-fw remove-service <service> [--zone <zone>] [--permanent] [--apply]` | Preview or remove a named service. |
| `oxidation-fw --help`, `oxidation-fw -h`, `oxidation-fw help` | Show usage. |
| `oxidation-fw --version` | Show the wrapper version. |

`--zone=<zone>` is also accepted. For `list` and mutations, omitting the
zone uses firewalld's default zone. `status`, `list`, and `export` are read-only and
reject `--apply`. `status` stops at the first failed query and preserves
the output from the queries it ran.

## Export services and ports

Run `oxidation-fw export --zone public` to read the runtime configuration
with `firewall-cmd --list-all`. Pass `--permanent` to read the saved
configuration. With no `--zone`, the command resolves and queries firewalld's
default zone.

```text
# zone: public
# scope: runtime
service https
service ssh
port 443/tcp
port 8000-8010/udp
```

The export includes the two headers, followed by service names and explicit
port entries. Each group is sorted lexicographically and deduplicated. Port
ranges stay as individual entries and use the same normalization as CLI
arguments. An empty zone produces just the headers. A failed query or
unreadable listing exits with code 1 and leaves stdout empty.

The library's `parse_export` function reads this format and reports malformed
lines by their 1-based line numbers. The CLI provides export only.

## Check for configuration drift

Run `oxidation-fw check --zone public` to compare the two configurations
for the `public` zone. With no `--zone`, the command resolves the default
zone once and uses it for both queries. The command is read-only and
accepts only the `--zone` option.

For services and ports, the report lists entries and counts under
`only-runtime`, `only-permanent`, and `in-both`. Port ranges are compared
as listed entries. The report also flags `telnet`, `ftp`, and `tftp`
services, port entries covering 21, 23, or 69, and permitting rich rules
with a non-inverted wildcard source or destination (`0.0.0.0`,
`0.0.0.0/0`, `::`, or `::/0`).
Risk flags come from the two zone listings and do not affect the exit code.

| Code | Meaning for `check` |
|---|---|
| 0 | The listed services and ports match. |
| 1 | The listed services or ports differ. |
| 2 | Invalid usage, unavailable or failed `firewall-cmd`, or unreadable listing output. |

Tests can set `OX_FW_FIREWALL_CMD` to a substitute executable path.
The wrapper passes arguments directly to that executable. The
override is honoured only for unprivileged runs: when the effective
uid is root (for example under `sudo ... --apply`) it is ignored, and
`firewall-cmd` is taken from a fixed trusted directory list
(`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin` — the Pure image ships it at
`/usr/bin/firewall-cmd`), never from the inherited `PATH`, so neither
an env-selected binary nor a spoofed search path can redirect a
privileged run. If no trusted candidate exists, the root run fails
closed with an error instead of falling back to `PATH`; the child's
own `PATH` is pinned to the trusted list as well. Unprivileged runs
without the override resolve `firewall-cmd` from `PATH` as before.

## Runtime and permanent changes

Mutations are dry-run by default. A preview prints
`dry-run: would run: firewall-cmd <arguments>` and makes no process calls.
It validates argument syntax locally. Firewalld checks whether zones and
services exist when the command runs.

Pass `--apply` to make a change. The default target is the runtime
configuration. Pass `--permanent` to target the saved configuration.
Permanent previews and successful permanent changes print a reload
reminder. To load the saved configuration into the running firewall,
run `firewall-cmd --reload` manually. The wrapper never reloads
automatically. A reload normally discards runtime-only changes.
[firewall-cmd manual](https://firewalld.org/documentation/man-pages/firewall-cmd.html)

## Validation

The wrapper starts `firewall-cmd` directly with an argument vector and
never uses a shell. A validated value occupies a single argument with
its option, such as `--zone=public` or `--add-port=8080/tcp`.

Zone and service names must be 1–64 ASCII characters. The first character
must be a letter or digit. Subsequent characters may also be hyphens or
underscores. Port specifications accept `<port>/<proto>` or
`<low>-<high>/<proto>`. Ports are decimal integers from 1 through 65535,
and the lower endpoint must be at most the upper endpoint. Leading zeros
are normalized away. Protocols are `tcp`, `udp`, `sctp`, and `dccp`,
accepted case-insensitively and passed in lowercase. Validation
diagnostics escape control characters in rejected values.

## Exit codes for other commands

| Code | Meaning |
|---|---|
| 0 | Success, dry run, help, or version. |
| 1 | Runtime failure, including a missing `firewall-cmd` or a failed command. |
| 2 | Usage or validation error. Usage is printed to stderr. |

## Examples

```sh
oxidation-fw status
oxidation-fw status --zone public
oxidation-fw list --zone public --permanent
oxidation-fw add-port 8080/tcp --zone public
sudo oxidation-fw add-port 8080/tcp --zone public --apply
oxidation-fw remove-port 8000-8010/udp --zone public
oxidation-fw add-service cockpit --zone public --permanent
sudo oxidation-fw add-service cockpit --zone public --permanent --apply
sudo firewall-cmd --reload
```

Use `firewall-cmd` directly for rich rules, zone creation, masquerading,
and other operations outside this command set.
