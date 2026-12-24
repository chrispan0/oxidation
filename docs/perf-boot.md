# Boot speed: what changed and why

Measured baseline, 2026-12-24 VM comparison (2 vCPU / 4 GiB,
`benchmarks/vm-compare/results/2026-12-24/`, medians of 5 boots):
SSH works at 15.0s but boot does not finish until 33.7s
(`systemd-analyze`: 858ms kernel + 2.313s initrd + 30.538s
userspace), idle RAM 442 MiB used / 3206 MiB available of a
3648 MiB MemTotal, image file 1.22 GiB. The blame log names the
causes: `kdump.service` 23.894s and `cockpit-issue.service`
3.820s. Debian 13 in the same shape finished in 9.8s and idled at
272 MiB. Oxidation will not match Debian's footprint (EL10 bootc
base + Cockpit + NetworkManager + firewalld is a bigger scope than
a minimal cloud image); the goal here is removing self-inflicted
boot delay, not a smaller-than-Debian claim.

## Changes (branch perf/boot-speed)

1. **kdump off the boot critical path, reservation only >= 8 GiB.**
   `crashkernel=8G-64G:256M,64G-:512M`
   (`rootfs/usr/lib/bootc/kargs.d/20-oxidation-kdump.toml`, same
   range appended by the installer kickstart with Anaconda's kdump
   addon disabled so it cannot re-add `crashkernel=auto`). Below
   8 GiB nothing is reserved: a 4 GiB guest gets the 256 MiB back
   that the old `2G-64G:256M` range hid. `kdump.service` is
   disabled in the preset and removed from the image enable list;
   `oxidation-kdump.timer` arms it 60s after boot, where the
   existing drop-in conditions on `/sys/kernel/kexec_crash_size`
   and skips cleanly when nothing is reserved. Trade-off: a crash
   in roughly the first minute after boot produces no dump, and
   below 8 GiB there is no dump at all unless the operator opts
   in. That is the deliberate small/cloud default; crash dumps on
   a 1-4 GiB VPS cost 256 MiB of RAM plus 24s of boot, which the
   measurements say is the wrong default there.
2. **Cockpit banner refresh after boot.** `cockpit.socket` no
   longer `Wants=cockpit-issue.service` during boot (drop-in
   resets the list); the socket's own `ExecStartPost` still writes
   a localhost banner immediately, and
   `oxidation-cockpit-issue.timer` refreshes it with the real
   hostname/IP 45s after boot. A condition on
   `/run/cockpit/active.issue` keeps the refresh from advertising
   a web console where `cockpit.socket` is disabled. The
   3.820s was hostname/DNS stall in `update-issue`, not work the
   boot needs.
3. **sshd does not wait for cloud-init/network-online.** Upstream
   `cloud-init.service` is `Before=sshd.service` and
   `After=NetworkManager-wait-online.service`. A drop-in resets
   that `Before=` list and re-adds everything except `sshd`, so
   the listener comes up as soon as network/firewall ordering
   allows (`sshd` drop-in: `After=firewalld.service`, ordering
   only). This is safe because the shipped sshd policy is already
   key-only before cloud-init runs; on first boot, authentication
   still succeeds only once cloud-init creates the user and key.
   `RestartSec` drops from upstream 42s to 5s so one transient
   early-boot failure is not most of a minute without SSH.
4. **1s boot-menu timeout** in the installer kickstart
   (`bootloader --timeout=1`). The BIB qcow2 path generates its
   own grub config; its timeout is whatever bootc-image-builder
   writes and is reported with the A/B numbers, not assumed.
5. **qemu-guest-agent stays device-bound** (upstream `BindsTo=` /
   `WantedBy=` the virtio-serial device, so it cannot run on bare
   metal), plus a drop-in `ConditionVirtualization=|kvm` /
   `|qemu` so it only ever runs under QEMU/KVM.

Existing installs: the `/usr` drop-ins and kargs apply on update,
but enablement symlinks live in `/etc`, so an already-installed
host keeps `kdump.service` enabled in the boot transaction until
the operator runs `systemctl disable kdump.service` (the timer
ships enabled in the image; check `systemctl is-enabled
oxidation-kdump.timer`).

## Opting back in to crash dumps

Immediate arming at any size (still needs a reservation):

```sh
sudo systemctl enable --now kdump.service
```

Reservation below 8 GiB (256 MiB is the EL10 x86_64 size for this
range; reboot required, the memory is carved out at kernel boot):

```sh
sudo bootc kargs --append=crashkernel=256M
sudo systemctl reboot
cat /sys/kernel/kexec_crash_size   # must be > 0
sudo systemctl enable --now kdump.service
```

## Proving a crash dump still works

Not claimed until run. Proof plan, in a throwaway VM snapshot at
>= 8 GiB RAM (so the default reservation applies) or with the
opt-in karg above: boot, wait for `oxidation-kdump.timer` (or
enable kdump immediately), confirm `systemctl status
kdump.service` is active and `/sys/kernel/kexec_crash_size` > 0,
then trigger a panic with `echo c > /proc/sysrq-trigger` as root.
The capture kernel should boot and write a vmcore under
`/var/crash/`; record the vmcore size, `makedumpfile` log, and
that the host rebooted into the normal deployment afterwards.
Until that run exists, the honest statement is: kdump arming is
deferred and conditional, dump capture is unproven on this branch.

## Image/RAM trims: measured, mostly kept

Package sizes are measured from the built image and recorded with
the A/B run below. Decisions taken on the 2026-12-24 numbers and
the image inventory: the 24 Noto script fonts stay in the payload
(they were added so installed systems render the scripts the
installer offers; removing them reopens the missing-glyph bug for
a small saving), and the Rust shell tools (fish, helix, atuin,
starship, bottom, bat, lsd, duf, git-delta) stay: they are the
Rust-userspace identity of the image, ripgrep/fd are measured
wins, and none of them run at boot or idle, so they cost disk
only. The RAM win is the crashkernel change above; the boot win
is kdump/cockpit-issue leaving the critical path. Firmware
packages are the largest single disk item and are deliberately
not trimmed blind: bare-metal hardware needs its NIC/GPU firmware
present at install time.

## A/B verification

Same harness as the baseline (`benchmarks/vm-compare/run.py`
shape: 2 vCPU / 4 GiB, OVMF, NoCloud seed, 5 boots, medians, host
load recorded). Results are appended here with raw logs once run;
no faster/smaller claim is made before that.
