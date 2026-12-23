# First boot

`oxidation-firstboot` prints a configuration plan by default. Use
`--interactive` to enter settings through prompts.

```sh
cargo run -p oxidation-firstboot -- --dry-run \
  --hostname oxidation-01 --timezone America/Toronto --locale fr_CA.UTF-8 --user admin \
  --keymap us \
  --ssh-key "$(cat /path/to/admin.pub)" \
  --firewall-service ssh --firewall-service cockpit
```

The defaults are hostname `oxidation`, timezone `UTC`, locale `en_US.UTF-8`, user `admin`,
firewall services `ssh` and `cockpit`, and daily bootc update checks.
Firstboot accepts hostnames up to the Linux limit of 64 bytes total, including dots.
Each dot-separated label must contain 1–63 characters drawn from ASCII letters,
digits and hyphens, and must begin and end with a letter or digit. An overlong `--hostname`
exits with status 2 before staging. Interactive mode prompts again.
Repeat `--ssh-key` for multiple public keys. Public keys and timezone
names receive syntax checks. Supply keys and a timezone that are valid
for the target system. `--locale` accepts `ll_CC.UTF-8` with a lowercase
two-letter language and uppercase two-letter country code, or `C.UTF-8`
or `POSIX`. Use a locale supported by the target system. The plan shows
the `LANG` value to be staged. Providing any `--firewall-service`
replaces the default list.

Use `--keymap KEYMAP` to specify a console keymap such as `us`, `de-latin1`
or `uk`. The value must be 1–32 characters long, start with a lowercase ASCII
letter or digit, and contain only lowercase ASCII letters, digits, hyphens
and underscores. The plan shows the `KEYMAP` value to be staged. Firstboot
checks the syntax only. Choose a keymap supported by the target system.

## Stage files under a root directory

```sh
stage_root=$(mktemp -d)
cargo run -p oxidation-firstboot -- --apply --root "$stage_root" \
  --hostname oxidation-01 --ssh-key "$(cat /path/to/admin.pub)"
```

`--apply` stages files under the existing `--root` directory and prints
commands for review. It never executes the commands, creates users,
changes the live timezone or firewall, or enables services. `--apply`
and `--dry-run` are mutually exclusive. A path resolving to `/` also
requires `--allow-system-root`. Use an offline, trusted directory tree
and keep other writers out during staging.

| Staged path | Purpose |
| --- | --- |
| `etc/hostname` | Target hostname |
| `etc/locale.conf` | System locale as `LANG=<locale>` |
| `etc/vconsole.conf` | Console keymap as `KEYMAP=<keymap>`, written only when `--keymap` is given |
| `etc/oxidation/firstboot.toml` | Configuration summary |
| `home/<user>/.ssh/authorized_keys` | Existing entries plus new keys, deduplicated by key type and data |
| `etc/ssh/sshd_config.d/60-oxidation-firstboot.conf` | Disables root SSH login and disables SSH password authentication when keys are supplied |
| `etc/firewalld/oxidation-firstboot.plan` | Firewall commands for review |
| `etc/systemd/system/oxidation-bootc-check.{service,timer}` | Daily `bootc upgrade --check` with randomized delay |
| `var/lib/oxidation/firstboot.done` | Records completed file staging |

On Unix, `.ssh` is set to `0700` and `authorized_keys` to `0600`.
Existing key restrictions and comments are preserved. Staged files use
the staging process's ownership and the target directory's creation
rules. Review ownership and SELinux labels before using the files on a
target system. A staging failure can leave earlier files written.

### Restaging requires `--force`

If `var/lib/oxidation/firstboot.done` already exists under `--root`,
`--apply` exits with status 2 and a message naming `--force`, and writes
nothing. Pass `--force` to stage again. With `--force`, keys still
deduplicate by key type and data, so re-running with the same keys does
not append duplicates. `--force` without `--apply` is a usage error. The
check runs before any interactive prompt. The first apply under a root is
unchanged.

## Check staging status

```sh
cargo run -p oxidation-firstboot -- --status --root "$stage_root"
```

`--status` is read-only. It reports whether the stamp file exists under
`--root` and, if `etc/oxidation/firstboot.toml` exists, prints only its
non-secret fields: hostname, timezone, locale and keymap when present, user,
SSH key count (never key material), firewall services and auto-updates.
Older summaries without locale or keymap fields still report staging status.
`--root` is required.
`--status` conflicts with `--apply`, `--dry-run`, `--interactive` and
`--force`. It does not need `--allow-system-root`: `--root /` is
accepted because nothing is written. It does not verify that the staged
files match the summary or that any commands were run.

| Exit code | Meaning |
| --- | --- |
| 0 | Stamp present (staged) |
| 3 | Stamp absent (not staged) |
| 2 | Usage error, including an unusable `--root` |
| 1 | I/O error while reading |

## Interactive mode

`--interactive` prompts for hostname, timezone, locale and admin user
(current values are the defaults), then:

- SSH keys: prompts repeatedly for a public key. A blank line ends the
  loop and an invalid key is re-prompted. If `--ssh-key` was given on the
  command line, the loop is skipped and the summary says so.
- Firewall services: a comma-separated list with the current default
  shown. A blank answer keeps the default and an invalid entry
  re-prompts.
- Update checks: yes or no.

Set the keymap through `--keymap` on the command line.

It then prints a summary (hostname, timezone, locale, user, SSH key count,
firewall services, auto-updates, and mode: dry-run, or apply with the
root) and asks `Proceed? [y/N]`. Only `y` or `yes` (any case) continues.
Anything else, including end of input, exits with status 1 and prints or
stages nothing further. Prompts go to stderr. Non-interactive runs never
ask for confirmation.

Everything above still only stages files. The tool never executes the
printed commands, creates users, or changes the live system.

`--no-auto-updates` omits writing that check-only timer and service.
It does **not** disable the shipped background staging timer
(on by default; reboot is user-chosen); opt out in
`/etc/oxidation/update.conf` ([update.md](update.md)). If a previous
run staged or enabled them, review the printed disable command and
manage the existing unit files on the target.

`oxidation-firstboot --status --root DIR --json` prints the same
allowlisted status fields as one JSON object (null when absent), with the
same exit codes as text status. `--json` without `--status` is a usage
error.
