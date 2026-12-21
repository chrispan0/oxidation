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
oxctl doctor [--json]      health checks (below); exit 1 on any FAIL
oxctl update-check         bootc upgrade --check
oxctl update [--apply]     check, or stage the update (root + bootc)
oxctl rollback-list        booted/staged/rollback deployments
oxctl rollback [--apply]   list, or bootc rollback (root + bootc)
oxctl service <unit>       systemctl status (20 log lines)
oxctl log [unit]           journalctl, last 50 lines
oxctl metrics              text metrics from /proc (node-exporter names)
oxctl disk | net | user    block devices + df / interfaces / human users
```

`--apply` is the only mutating path. It refuses without root and
without `bootc`, prints the exact command it runs (`bootc upgrade` /
`bootc rollback`), and reminds that a reboot applies the staged
deployment. There is no silent auto-reboot here; staged security
updates with health-check rollback are a separate, later mechanism
(see docs/architecture.md).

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

`--json` on `status`/`doctor` emits one JSON object (hand-rolled
escaping; no serde dependency) for Cockpit/agent consumption later.

## oxpkg (crates/oxpkg)

Oxidation is image-mode: packages belong in the signed OS image, not
layered onto a read-only `/usr`. oxpkg therefore wraps rpm/dnf
read-only and refuses mutation on immutable hosts. It does not
reimplement dnf's solver (docs/decisions.md: RPM-native, oxpkg wraps).

```
oxpkg status                    immutable? ostree-booted? bootc/rpm/dnf?
oxpkg search <term> [--refresh] dnf search
oxpkg info <pkg> [--refresh]    rpm -qi if installed, else dnf info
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

### install/remove/upgrade refusal

A host is immutable if it is OSTree-booted (`/run/ostree-booted`) or
`/usr` is mounted read-only. There, mutation is refused (exit 1) with
the supported paths spelled out:

1. **Add it to the image** — `RUN dnf install -y <pkg> && dnf clean all`
   in the Containerfile, rebuild + push, then
   `oxctl update-check && sudo oxctl update --apply` (`bootc upgrade`).
   Rollback stays `sudo oxctl rollback --apply`.
2. **User-space app** — `flatpak install <app>` where available.
3. **Dev/mutable sandbox** — toolbox/distrobox/`podman run`, none of
   which touch the host `/usr`.

If `rpm-ostree` is present the refusal notes that layering exists but
is deliberately not wrapped (it complicates upgrades/rollback).

On a mutable dev host oxpkg still refuses by default; passing
`--allow-mutable-host` delegates to `dnf install|remove|upgrade`
(dnf itself enforces root). That flag exists for development only and
must never be needed on an Oxidation host.
