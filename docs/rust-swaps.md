# Rust swaps: safe defaults, fallbacks, test matrix

Chris's direction (Dec 24, 2026): replace anything with Rust where it
is faster or safer, with safe defaults and a documented way back.
This page is the record for the `feat/rust-swaps-speed` changes.
No speed or size claim is made here without a measurement next to it;
the Dec 24 benchmark plan's rule stands (same harness, A/B, publish
where Oxidation still loses).

## What changed

| Area | Default now | Fallback kept | Why / evidence |
|---|---|---|---|
| sudo | sudo-rs 0.2.16 as `/usr/bin/sudo`, `su`, `/usr/sbin/visudo` (setuid 4755) | C originals as `sudo-c`/`su-c`/`visudo-c`; sudo package stays installed (PAM services, `/etc/sudoers`) | Audited upstream, Ubuntu default. `sudo-rs`/`su-rs`/`visudo-rs` remain as compat symlinks |
| coreutils | uutils 0.7.0 (EPEL `uu_*`) symlinked as the default `/usr/bin/<name>` for most tools | GNU originals hardlinked in `/usr/libexec/gnu-coreutils/`; GNU `cp`/`mv`/`rm`/`df` stay default, plus `stdbuf` (uutils stdbuf emits an ld.so preload warning on EL10, verified in image) | Ubuntu held back cp/mv/rm/df over SELinux-context and edge-case risk; same call here |
| time sync | ntpd-rs 1.7.2 (EPEL) `ntpd-rs.service`, `time.nrc.ca` only | chrony package removed from image; reinstall + enable chronyd to revert (unit Conflicts= already prevents both running) | Real EL10 package, no source build needed. Installer environment still uses chrony internally |
| web UI | oxidation-web socket-activated on `127.0.0.1:9091`, exits after 600 s idle (idle RAM zero) | Cockpit installed, `cockpit.socket` disabled, firewall zone SSH-only | Loopback + SSH tunnel or TLS proxy; no TLS termination, token auth optional on loopback (docs/web-ui-auth-tls.md) |
| dnf | dnf4 stays | - | **Blocker:** no dnf5 package exists in EL10 AppStream/EPEL (repoquery verified Dec 24, 2026). Revisit when EL ships it; do not vendor-build dnf5 |
| Python | `python-unversioned-command` removed (nothing requires it; `/usr/bin/python` gone, `python3` stays) | - | Everything else Python is load-bearing: dnf4, firewalld, cloud-init, Cockpit/sos, policycoreutils (`semanage`). Removing more waits on dnf5 + firewalld/cloud-init replacements |

Preset note: the Oxidation preset is `80-oxidation.preset` because
EL10's `90-default.preset` enables `cockpit.socket` and the first
matching preset file wins; a 90- file could not disable it.

## Rollback (per swap, on a running system)

- sudo: `sudo-c` is always there. To make C sudo the default again
  needs an image change (immutable rootfs): revert the Containerfile
  swap block. Emergency: invoke `sudo-c` explicitly.
- coreutils: GNU originals in `/usr/libexec/gnu-coreutils/<name>`, or
  `uu_<name>` / the symlink target shows what runs. Per-tool revert
  is an image change.
- time: `dnf install chrony` is not how bootc systems change; use
  `rpm-ostree` layering or an image revert, then enable chronyd
  (ntpd-rs unit conflicts with it, so only one can run).
- web UI: `systemctl enable --now cockpit.socket` plus
  `firewall-cmd --permanent --add-service=cockpit && firewall-cmd --reload`
  restores the old default exactly. `systemctl disable --now
  oxidation-web.socket` turns the Rust UI off.

## SELinux

- `/usr/bin/sudo` and `/usr/bin/su` (and `-c` fallbacks) keep the base
  policy `sudo_exec_t`/`su_exec_t` file contexts (selinux/oxidation.fc),
  so confined-user transitions are the base policy's, unchanged.
  Known limitation: sudo-rs has no SELinux support of its own, so
  sudoers `ROLE=`/`TYPE=` options are not honoured by it (C sudo-c
  honours them). Do not ship sudoers drop-ins relying on them.
- oxidation-web runs in its own **enforcing** domain
  (`oxidation_web_t`, no permissive staging): loopback bind on the
  labelled 9091/tcp port, `/proc` + `/sys/class/net` status reads,
  in-domain exec of the read-only systemctl/journalctl/bootc/df
  probes, journal read, and its `/var/lib/oxidation-web` state type.
  No outbound network/DNS and no systemd control are granted, so the
  opt-in mutations stay fail-closed until separately designed.
  Probes needing deeper state (bootc/ostree, df mount types) degrade
  gracefully in the UI. An enforcing-VM AVC sweep
  (`tests/avc-sweep.sh`) is still owed as verification; any AVCs get
  narrow grants, never a permissive line.
- ntpd-rs reuses the base policy `chronyd_t` domain
  (`/usr/bin/ntp-daemon` labelled `chronyd_exec_t`,
  `/run/ntpd-rs` labelled `chronyd_var_run_t`): the confined domain
  built for exactly this job, same reuse pattern as sudo-rs keeping
  `sudo_exec_t`. No hand-rolled NTP domain, nothing permissive.

## sudo-rs test matrix

Container-verified rows run in `scripts/check-rust-tools.sh <image>`.
Enforcing-VM rows are NOT yet proven and must pass before this is
called release-ready; do not claim them from container results.

| # | Case | Where | Status |
|---|---|---|---|
| 1 | `sudo --version` is sudo-rs, mode 4755, root-owned | container check | automated |
| 2 | `sudo-c --version` is C sudo, fallback present | container check | automated |
| 3 | `visudo -c` parses shipped `/etc/sudoers` (+ drop-ins) | container check | automated |
| 4 | root `sudo -n true`, `su -c true` | container check | automated |
| 5 | `matchpathcon /usr/bin/sudo` = `sudo_exec_t`, `su` = `su_exec_t` | container check | automated |
| 6 | wheel user password auth via PAM `sudo` service, wrong password, faillock | enforcing VM | pending |
| 7 | `sudo -i` via `sudo-i` PAM service, session/limits modules | enforcing VM | pending |
| 8 | confined user (staff_u/sysadm_u) transition, zero AVCs | enforcing VM | pending |
| 9 | Cockpit admin escalation (bridge runs sudo) with backup UI enabled | enforcing VM | pending |
| 10 | cloud-init NOPASSWD sudoers drop-in honoured | VM/cloud image | pending |
| 11 | expired password change flow | enforcing VM | pending |
| 12 | audit/journal records for auth success+failure | enforcing VM | pending |

## uutils / ntpd-rs / web checks

`scripts/check-rust-tools.sh` also asserts: default `cat`/`ls` resolve
to `uu_*`, `cp`/`mv`/`rm`/`df`/`stdbuf` are still GNU, GNU fallback
dir populated, chrony absent, ntpd-rs present with time.nrc.ca
config, `python` absent but `python3` present, cockpit.socket
disabled and oxidation-web.socket enabled in the image, firewall
zone SSH-only. `tests/rust-swaps-check.sh` guards the source tree
(Containerfile swap block, preset, fc entries, exclusions list).

## Measurements

Measured Dec 24, 2026 on the laptop build
(`localhost/oxidation:rust-swaps-speed`, bootc lint 13 passed,
`scripts/check-rust-tools.sh` all assertions green):

- Image 2,018,256,372 bytes, 568 packages. The same-day
  `perf-boot` image (different branch/revision, so not a clean A/B)
  was 2,001,929,096 bytes / 569 packages: these swaps do **not**
  shrink the image; fallbacks are kept on purpose. No size claim.
- oxidation-web active RSS 2.7 MiB in-image (3.3 MiB on laptop),
  idle 0 (socket-activated + idle exit, smoke-verified with
  systemd-socket-activate). cockpit-ws alone was 6.1 MiB RSS
  serving its login page, before per-session cockpit-bridge.
  Socket-activated idle RAM is zero for both UIs by construction;
  oxidation-web additionally exits after idle instead of staying
  resident after first use.
- uutils is **slower** to start than GNU here, measured in-image,
  200 runs each: `ls /usr/bin` 1.17 s vs GNU 0.60 s;
  `cat /etc/os-release` 0.67 s vs GNU 0.18 s. The coreutils swap is
  a Rust/memory-safety identity choice, not a speed win. If startup
  latency matters more, reverting the symlink farm is one
  Containerfile block.
- sudo-rs PAM password auth verified in container (wheel user,
  correct password reaches uid 0, wrong password rejected). That is
  not enforcing-SELinux proof; matrix rows 6-12 still pending a VM.
- Boot A/B was not run for this branch; no boot-time claim is made.
  The VM harness (benchmarks/vm-compare) is the way to measure it.

Integration note (Dec 24, 2026, feat/rust-swaps-integrated): this
branch merges feat/russh-beta-2222 (docs/ssh-russh-beta.md) so the
swaps and the opt-in russh beta ship in one image: OpenSSH default
on 22, russh disabled until oxidation-ssh-beta-enable, web UI
socket-activated, Cockpit backup disabled. Verified on the merged
tree: oxidation-ssh 27 tests, oxidation-web 97 tests, live
ssh-beta-itest pass, rust-swaps-check/security-config green.
Found and fixed while proving time sync in-image: ntpd-rs with a
single source and default minimum-agreeing-sources logs "Fewer
sources configured than are required to agree on the current time.
Daemon will not change system time." and never disciplines the
clock; ntp.toml now sets minimum-agreeing-sources = 1 (warning
gone in-image; actual clock discipline still needs a booted VM,
the container lacks CAP_SYS_TIME).
