# First boot

`oxidation-firstboot` prints a configuration plan by default. Use
`--interactive` to enter settings through prompts.

```sh
cargo run -p oxidation-firstboot -- --dry-run \
  --hostname oxidation-01 --timezone America/Toronto --user admin \
  --ssh-key "$(cat /path/to/admin.pub)" \
  --firewall-service ssh --firewall-service cockpit
```

The defaults are hostname `oxidation`, timezone `UTC`, user `admin`,
firewall services `ssh` and `cockpit`, and daily bootc update checks.
Repeat `--ssh-key` for multiple public keys. Public keys and timezone
names receive syntax checks. Supply keys and a timezone that are valid
for the target system. Providing any `--firewall-service` replaces the
default list.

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
Re-running with the same settings does not append duplicate keys.

`--no-auto-updates` omits writing the timer and service. If a previous
run staged or enabled them, review the printed disable command and
manage the existing unit files on the target.
