# Pure nftables guard and RSS budget

Canonical for guard design, the guard-vs-firewalld measurement,
and the Pure RSS budget. Network/SSH context:
[pure-network-ssh.md](pure-network-ssh.md), which defers here
for the guard. Docs map: [README.md](README.md).

Oxidation Pure 2.4.0-alpha Bronze direction (2026-12-24, updated
2026-12-25): fully Rust userspace on a
well-kept Linux kernel. The appliance stack (systemd, firewalld,
NetworkManager) is donor material and a measured baseline, not the
product. This page covers the firewall piece, the resident-memory
budget it sits in, and every appliance function Pure still has to own.

## The guard

`oxidation-guard` (`crates/oxidation-guard`, zero unsafe in Oxidation code)
owns host packet-filter policy with no resident daemon:

- Config `/etc/oxidation/guard.conf`: `allow_tcp`, `allow_udp`,
  `icmp`, `forward`, `allow_no_ssh`, `ssh_sources` (CIDRs allowed
  to reach SSH, empty = anywhere), `ssh_rate` (new SSH connections
  per minute per source before drop, 0 = off),
  `ssh_rate_exempt_sources` (CIDRs exempt from `ssh_rate` only,
  for automation/monitoring; empty by default), `web_sources`
  (LAN CIDRs allowed to reach the web UI on tcp 9091; required
  when 9091 is in `allow_tcp`), `web_rate` (new web connections
  per minute per source, default 120, 0 = off), `dhcp_client`,
  `log_drops`. Unknown or duplicate keys, port ranges, duplicates,
  port 0 and unparseable CIDRs are refused. A config with no
  port 22 is refused unless `allow_no_ssh=yes` is set explicitly,
  so a typo cannot lock an operator out of a remote host.
- Default policy: inbound and forwarded default-deny, loopback and
  established/related flows pass, invalid conntrack dropped,
  DHCPv4 replies pass (`udp 67->68`; they are not established
  flows and `oxidation-net` cannot lease without them), essential
  ICMP/ICMPv6 accepted with echo rate-limited (PMTU and IPv6
  neighbour discovery need it, the rest is not owed), SSH behind a
  per-source new-connection meter, new connections only to
  configured ports (default TCP 22; the web UI stays loopback-only
  behind an SSH tunnel unless the alpha LAN opt-in adds 9091 with
  a LAN-only `web_sources` rule — see
  [web-ui-auth-tls.md](web-ui-auth-tls.md)), drops
  logged rate-limited, everything else rejected
  `admin-prohibited`.
- Automation exemption: the meter still bites automation and
  monitoring that opens more than `ssh_rate` short SSH sessions a
  minute sustained. The default is 60/min with burst 60 (burst
  equals the rate in both the rendered ruleset and the nfnetlink
  encoder): the earlier 10/min burst-5 default SYN-dropped a
  legitimate admin after ~5 rapid sequential connections, seen by
  clients as a banner-exchange timeout with nothing in the daemon
  log (2026-12-25 QEMU churn finding; the per-IP concurrent cap in
  the privsep monitor was not the cause). Auth brute force stays
  bounded by the daemon's per-source penalties and concurrent cap.
  `ssh_rate_exempt_sources=<CIDRs>` accepts those sources before
  the meter rules — exemption from
  the rate meter only, nothing else. Default is empty (policy
  unchanged). Guard rails, all validated fail-closed: a `/0`
  exemption is refused (disabling the meter is spelled
  `ssh_rate=0`), an exemption with `ssh_rate=0` or without port
  22 is refused as dead config, and when `ssh_sources` restricts
  who may reach SSH every exempt network must be contained in it,
  so exemption can never widen reachability. Prefer a `/32` (or
  `/128`) for the monitoring host; the daemon's own auth
  penalties and key-only auth still apply to exempt sources.
  Example: `ssh_rate_exempt_sources=198.51.100.10/32`.
- Meter state cannot brick SSH: it is kernel nftables state only,
  rebuilt empty on every boot and every `apply`, and nothing about
  it is persisted to `/var`, so no amount of polling bans a source
  across a reboot (the daemon's per-source auth penalties are
  likewise in-process and capped at `penalty_max_ban_secs`, 1 h by
  default). Meter elements expire after 120 s idle
  (`METER_ELEMENT_TIMEOUT_SECS`, twice the meter window, so a
  drained bucket has refilled before its element can expire):
  without an element timeout every source that ever connected --
  spoofed SYNs included -- kept a set element forever until the
  set filled and new sources could no longer be metered or
  let through. Sustained polling above `ssh_rate` still gets
  its SYNs dropped while it polls; that is the meter working, and
  it ends within a minute of the polling stopping.
- Web UI LAN rule: opening tcp 9091 without `web_sources` is
  refused, and every `web_sources` CIDR must lie wholly inside a
  private/link-local/ULA range (RFC1918, `100.64.0.0/10`,
  `169.254.0.0/16`, `fc00::/7`, `fe80::/10`), so the plain-HTTP
  token login can never be opened to the public internet by typo.
  Web sources get the same per-source new-connection meter shape
  as SSH (`web_rate`, default 120/min) in front of
  `oxidation-web`'s failed-token lockout. `web_sources` without
  9091 in `allow_tcp` is refused as dead config.
- `render` prints the ruleset for humans, `check` validates the
  config and encodes the nfnetlink batch without sending it,
  `apply` atomically replaces only table
  `inet oxidation_guard` (other
  tables, including podman/netavark and a legacy firewalld during
  rollback, are never touched), `status` shows the live table,
  `remove` deletes it. A missing config file means the default
  ssh-only policy, so an unconfigured Pure image still boots guarded.
- The systemd unit is a hardened oneshot (`CAP_NET_ADMIN` only,
  `ProtectSystem=strict`, `NoNewPrivileges`, address families limited
  to netlink/unix) ordered before `network-pre.target` and sshd.
  It ships disabled in the preset while firewalld is still the
  appliance default; enable one policy owner, never both:

```bash
systemctl mask firewalld
systemctl enable --now oxidation-guard
```

### One guard: PR #27 + #28 reconciliation

Two Pure firewall designs landed in parallel: PR #27 added
`oxidation-fw nft-*` (default-deny `inet oxidation`, SSH + web
80/443 open by default, CLI flags, dry-run unless `--apply`) and
PR #28 added this crate (config file, hardened oneshot unit,
disabled preset, SSH-only default, measured RSS). One guard
survives; the decision, so it is not re-litigated:

- **Kept from #28:** the crate, config file, unit, preset,
  `inet oxidation_guard` table, atomic replace of only our table,
  lockout refusal, `status`/`remove`, and the SSH-only default.
  Web ports are not opened by default; an operator who wants
  80/443 writes `allow_tcp=22,80,443`. Forward keeps
  established/related accept (return traffic for container
  egress; the podman/netavark gate below still applies).
- **Ported from #27:** DHCP-reply accept, `ssh_sources` CIDR
  restriction, the per-source SSH new-connection meter (split
  per-family, `ssh_rate4`/`ssh_rate6`; a single `ip saddr` meter
  key never matches IPv6 in an inet table), essential-ICMP-only
  with rate-limited echo (narrower than #28's accept-all-ICMP),
  rate-limited drop logging, and check-then-apply.
- **Dropped:** the `oxidation-fw nft-*` CLI and `inet oxidation`
  table. `render`/`check` are the dry-run; `apply` is explicit,
  so no `--apply` flag is needed. `oxidation-fw` remains the
  appliance firewalld donor CLI only and owns no Pure policy.

### Direct nfnetlink backend (landed, track B)

The `nft` binary is gone from the path. `apply` hand-encodes the
whole policy as one atomic nfnetlink batch
(`crates/oxidation-guard/src/nfnetlink.rs`: table/chains/sets/rules,
meta/cmp/payload/ct/bitwise/lookup/dynset-meter/limit/log/reject
expressions) over a `NETLINK_NETFILTER` socket and the kernel
commits it or rolls it back whole; `status` reads live
chains/sets/rules back over nfnetlink; `remove` is idempotent.
No C parser runs at boot and the Pure rootfs no longer ships an
`nft` binary. Zero unsafe in Oxidation code; the socket goes
through the same pinned `nix` safe wrappers oxidation-net uses.

Proof: `scripts/pure-guard-netns-proof.sh` (user+net namespace, no
root) applies the default policy, diffs kernel state against the
rendered ruleset applied by `nft` itself (normalizing only nft's
decompiler spelling for payload matches it has no datatype userdata
for — same expressions, different printout), checks packets across
a veth pair (TCP 22 open, TCP 23 rejected, ICMP echo answered),
applies an `ssh_sources` + extra-ports config, re-applies, and
removes. Verified on the BITSoc server kernel 6.19, 2026-12-24.
One encoding note for the next reader: nfnetlink attribute integers
are big-endian (unlike rtnetlink), and an anonymous set binds to
exactly one rule, so the SSH source set is emitted once per rule
that references it.

SELinux: the guard runs under the init domain from `/usr/libexec`
with the unit sandbox above; it needs no policy exception in the
appliance image. A dedicated `oxidation_guard_t` domain is part of
the Pure policy work, alongside domains for init and russh.

### Legacy rollback (appliance only)

firewalld stays installed in the appliance image as the rollback
path. Verified live in the test VM on 2026-12-24, SSH session
surviving the switch in both directions:

```bash
systemctl disable --now oxidation-guard
systemctl unmask firewalld
systemctl enable --now firewalld
firewall-cmd --list-all
```

## Measured: same VM, guard vs firewalld (2026-12-24)

Method: published 1.1.0 Azure qcow2, one QEMU/KVM guest on the
BITSoc server (2 vCPU, 4 GiB, OVMF, user networking, NoCloud seed),
variants toggled in the same guest across reboots, probe after
`is-system-running=running` plus settle. Caveats: the 1.1.0 image
predates the ntpd-rs and idle-strip merges (chronyd and irqbalance
still run), and boot wall-times across these reboots were dominated
by cloud-init and kdump arming, so no boot-time claim is made from
this run. Idle RSS is the measured quantity.

| Variant | Idle RSS sum | Mem used | Services running | Failed |
|---|---:|---:|---:|---:|
| Stock (firewalld) | 254 MiB | 452 MiB | 16 | 0 |
| Guard (firewalld masked) | 211 MiB | 441 MiB | 15 | 0 |
| Guard + trim masks | 175 MiB | 516 MiB | 13 | 0 |

- firewalld idle RSS measured 45.0 MiB, the largest single daemon
  after systemd itself (50.0 MiB). Removing it cut idle RSS sum by
  43 MiB (17 percent of the stock sum) in the same guest. The guard
  binary is 410 KiB, peak RSS 2.5 MiB while applying, zero at idle,
  unit start measured 162 ms in the guest.
- Trim masks in row 3: `gssproxy` + `auth-rpcgss-module` (7.1 MiB,
  NFS GSS only; wanted by `nfs-client.target`, nothing else) and
  `systemd-userdbd` socket/service (6.0 MiB; nsswitch has `systemd`
  but no homed users, `getent` and `id` verified working masked).
  Expected saving is about 13 MiB; the larger observed delta
  includes user-manager variance between probes, and mem-used rose
  on page cache, so only the per-daemon figures are claimed.
- Security tests in the guest, SELinux enforcing throughout: from a
  separate network namespace over a veth pair (real input-hook
  traffic, not loopback-routed), TCP 22 accepted and 8080, 9090
  (live cockpit listener), 9091 and 9109 blocked; loopback service
  reachable; lockout config refused; `oxidation-guard check` valid;
  rollback to firewalld verified as above. Not yet tested: podman
  container egress under `forward=drop` (netavark owns its own
  table; the guard forward chain must be proven against a real
  container network before the guard becomes default), IPv6-only
  hosts, and bare metal.

## Pure resident RSS budget (measured 2026-12-24)

Component idle RSS, release builds. Laptop loopback unless noted;
guest figures from the VM run above.

| Pure component | Idle RSS | Notes |
|---|---:|---|
| oxidation-init (supervising 1 service) | 3.0 MiB | container profile today |
| oxidation-ssh-beta (russh listener) | 3.7 MiB | per-session cost extra |
| oxidation-web | 3.3 MiB | socket-activated; 0 when idle-exited |
| oxidation-agent | 2.9 MiB | 2.3 MiB measured in guest |
| ntpd-rs (`ntp-daemon`, guest) | 4.5 MiB | EPEL 1.7.2 |
| oxidation-guard | 0 | oneshot; 2.5 MiB peak applying |
| sudo-rs / uutils | 0 | transient peaks about 1 MiB |
| **Resident total** | **about 17 MiB** | web excluded when exited: about 14 MiB |

Appliance stack measured in the same guest for comparison, idle
RSS: systemd 50.0, firewalld 45.0, NetworkManager 18.4, journald
15.7, udevd 11.4, logind 10.0, polkitd 9.1, gssproxy 7.1, sshd 6.3,
systemd-userdbd 6.0, chronyd 5.4, agetty 5.0, dbus-broker about
7.2, irqbalance 3.6 MiB; idle RSS sum 254 MiB, mem used 452 MiB.
The 2026-12-24 VM comparison recorded Debian 13 at 161 MiB idle
RSS sum and 272 MiB mem used in the same VM shape
(`benchmarks/vm-compare/results/2026-12-24/SUMMARY.md`).

Read the budget honestly: 17 MiB is the components that exist, not
a finished Pure system. The checklist below is the missing mass.
Kernel, page cache, shell sessions and whatever logging, DHCP, DNS
and device management Pure grows will add to it. The claim that
survives measurement today is narrow: the named Pure components
idle at about 17 MiB combined, and the guard removes a 45 MiB
resident daemon for zero idle cost.

## Replacement checklist: what Pure must own

Every function the appliance gets from systemd, firewalld and
NetworkManager, with the Pure owner or the open gap. Nothing here
is optional by default; each row needs an owner, a measured RSS,
or an explicit decision to drop the function.

### From systemd (PID 1 and friends)

| Function | Appliance provider | Pure status |
|---|---|---|
| PID 1, service supervision, restart policy | systemd | oxidation-init, container profile; host profile open |
| Boot ordering, targets, dependencies | systemd units | init service graph; parity gates open |
| Socket activation (web, russh, podman) | systemd sockets | init must own; web/russh designed for it |
| Timers (update, telemetry, kdump arm) | systemd timers | gap: scheduler in init or agent |
| Logging, journal, log rotation | journald 15.7 MiB | gap: oxidation-log is a tool, not a daemon |
| Device events, /dev population | udevd 11.4 MiB | gap: kernel devtmpfs plus a Rust uevent listener |
| Login sessions, seats, inhibitors | logind 10.0 MiB | gap: decide scope for a server |
| User/group database | userdbd 6.0 MiB, nss-systemd | files only is viable; decide |
| Hostname, machine-id, random seed | hostnamed, systemd | small; init/firstboot own |
| tmpfiles, sysusers, sysctl, modules | systemd-* oneshots | firstboot/init oneshots |
| Getty/console login | agetty 5.0 MiB | gap: console login path |
| cgroups, resource limits | systemd slices | init cgroup placement exists |
| D-Bus system bus | dbus-broker about 7.2 MiB | gap: drop or replace; NM/polkit depend on it |
| Authorization prompts | polkitd 9.1 MiB | gap: drop with cockpit, or Rust policy check |
| Time sync | chronyd/ntpd-rs | ntpd-rs measured, keep |
| Crash dumps | kdump | keep opt-in; arming logic is ours already |
| Update staging/rollback | bootc + our timers | Pure boot/update track owns |

### From firewalld

| Function | Pure status |
|---|---|
| Default-deny host policy | oxidation-guard, measured above |
| Zones, rich rules, service definitions | dropped by design; named ports only |
| Runtime vs permanent config, reload | config file + re-apply; no daemon state |
| D-Bus API for cockpit/VM tools | dropped; CLI is the API |
| Forwarding/masquerade for containers | open: prove netavark under forward=drop |
| Lockout protection | guard refuses no-SSH policy by default |

### From NetworkManager

| Function | Appliance cost | Pure status |
|---|---|---|
| DHCPv4/DHCPv6, SLAAC, static config | NM 18.4 MiB | gap: Rust DHCP client or kernel ip= for static |
| DNS resolver config, resolv.conf | NM + glibc | gap: own resolv.conf writer |
| Wi-Fi association | NM + wpa_supplicant | gap: supplicant is C; decide scope |
| Bonding, VLAN, bridges | NM | gap: netlink config tool |
| VPN | NM plugins | dropped unless demanded |
| Connectivity checks, dispatcher hooks | NM | dropped or agent-owned |
| Cockpit network page backend | NM D-Bus | dropped with cockpit |

### Also in the appliance idle set

gssproxy (NFS GSS, mask candidate measured above), irqbalance
(already off by default on main), cloud-init (Python; Pure needs a
Rust seed-provisioning path or installer-only provisioning),
qemu-guest-agent, and the update/telemetry timers. Each needs the
same treatment: Rust owner, measured cost, or explicit drop.
