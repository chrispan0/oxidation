# Boot strip round 3: idle daemons, ISO cloud-init, keep-or-cut table

Branch `perf/boot-strip-a`, stacked on `perf/speed-slim`
(kdump/cockpit-issue off the critical path, crashkernel >= 8 GiB,
early sshd, CA-bundle self-heal; see perf-boot.md, perf-slim.md).
Measured 2026-12-24 from the built `localhost/oxidation:perf-slim`
image (rpm sizes, enabled-unit list, unit files) and the
2026-12-24 VM comparison. No boot-time claim is made for this round
until the A/B run. The perf-slim A/B (same day, 2 vCPU / 4 GiB,
5 boots) landed while this round was written: boot-finished
33.710s to 14.929s, MemTotal 3648 to 3904 MiB (+256 MiB
crashkernel back), idle available 3206 to 3442 MiB, SSH median
unchanged at ~15.1s, kdump dump proven at 8 GiB (perf-slim.md).
Its critical chain is now cloud-init-local 1.571s ->
NetworkManager-wait-online -> cloud-init 782ms, which is exactly
what items 2 and 3 below target on the ISO route.

## Changed

1. **sssd, irqbalance, bootc-fetch-apply-updates.timer off by
   default** (preset + image disable list). sssd ships with no
   sssd.conf, no pam_sss and no sss in nsswitch: the daemon idled
   in front of systemd-user-sessions and did nothing. Domain join
   (realmd/Cockpit) enables it when there is a domain. This
   reverses the perf-slim "kept" call for the daemon only; the
   packages stay. irqbalance earns its keep on multi-NIC bare
   metal, not the VM/cloud default. The upstream bootc timer ran
   `bootc upgrade --apply` (stage AND reboot) 1h after boot and
   every 8h, bypassing the stage-daily/reboot-is-the-users-choice
   policy and duplicating the staging download;
   oxidation-update-stage.timer is the one update path. Existing
   installs keep their /etc enable symlinks until disabled there
   (same caveat as kdump).
2. **cloud-init off on ISO installs, on in the cloud image.**
   Profile split: Anaconda already provisioned user, key and
   hostname, so on an ISO install cloud-init only adds four Python
   stages and metadata probing to every boot, worst case
   datasource timeouts on bare metal with no metadata service. The
   cloud/qcow2 image keeps it enabled; that is the
   seed-provisioning path. Compromise: an ISO-installed VM no
   longer provisions from a NoCloud seed by default; re-enable
   with `systemctl enable cloud-init-local cloud-init
   cloud-config cloud-final`. On the ISO route this also removes
   cloud-init-local/cloud-init (~2.35s of the perf-slim critical
   chain) from every boot; the qcow2 route keeps that cost
   because seed provisioning is the point there.
3. **NetworkManager-wait-online capped at 20s** (upstream 60s).
   sshd and multi-user.target do not wait on it; cloud-init
   config/final do. Broken DHCP should not hold those for a
   minute; cloud-init retries metadata internally.

## Measured keep-or-cut (image, 2026-12-24)

| Item | Size | Python? | Decision |
|---|---|---|---|
| python3 (40 pkgs) | 84.0 MiB | - | keep, see below |
| NetworkManager (4 pkgs) | 19.4 MiB | no | keep |
| cloud-init | 6.4 MiB | yes | keep in image, off on ISO |
| firewalld (2 pkgs) | 2.1 MiB | yes | keep |
| cockpit (6 pkgs) | 9.9 MiB | bridge yes | keep, socket-activated |
| sssd (9 pkgs) | 7.7 MiB | no | installed, daemon off |
| dnf + libdnf | 4.7 MiB | dnf yes | keep for now |
| bluez | 3.9 MiB | no | installed, daemon off (perf-slim) |
| toolbox | 12.3 MiB | no | keep, disk-only |
| fwupd (2 pkgs) | 12.2 MiB | no | keep, timer/D-Bus activated |
| udisks2 | 3.0 MiB | no | keep, D-Bus activated |

Python cannot leave while cloud-init, firewalld, cockpit-bridge,
dnf and policycoreutils-python-utils (semanage) are features; each
of those requires /usr/bin/python3 in the built image (verified
with rpm -qR). Cutting Python means cutting Cockpit and firewalld
first, which is a product decision, not a strip. What this round
does instead is stop paying Python at boot where it does no work
(ISO cloud-init). dnf5 (C++) would remove dnf Python packages
but not the interpreter, and dnf5 is not in the image today;
that swap is only worth it bundled with a firewalld replacement.

NetworkManager vs systemd-networkd: NM is 19.4 MiB, no Python,
and Cockpit network page, Wi-Fi, bonding and VPN all go through
it. networkd would break the Cockpit network page for an
unmeasured idle-RAM saving. Keep NM; the wait-online cap above is
the boot compromise. Revisit only as a cloud-only variant.

firewalld: already on the nftables backend with
IndividualCalls=no in the shipped config. oxidation-fw wraps
firewall-cmd, it is not a replacement daemon. A direct-nftables
Rust service is the real swap and is medium-risk work of its own
(zone semantics, Cockpit firewall page, podman netavark
coexistence); not smuggled into a strip round.

Checked and already free: mdmonitor (condition on
/etc/mdadm.conf, absent), nvmefc-boot-connections (condition on
the FC sysfs node), rpmdb-migrate/rebuild (condition on marker
files), qemu-guest-agent (device-bound, KVM/QEMU condition),
udisks2/fwupd (activated, not resident).

## A/B verification still owed

Same harness and shape as perf-boot.md (2 vCPU / 4 GiB, 5 boots,
medians, host load recorded), ISO-install route so the cloud-init
profile change is exercised, plus a qcow2 boot proving cloud-init
still provisions there. Until then: enabled-unit and size numbers
above are measured; boot/RAM deltas for this round are not.
