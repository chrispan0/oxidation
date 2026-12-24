# SELinux policy module

Oxidation ships SELinux **enforcing** with the EL10 targeted policy
(`rootfs/etc/selinux/config`). This directory adds a dedicated confined
domain for `oxidation-agent` so a compromised daemon does not run
unconfined, plus a labelled exec type for the `oxctl` operator CLI.
The Containerfile compiles it (`make -C selinux` with
`selinux-policy-devel` in the build) and installs it with
`semodule -i oxidation.pp`, so the module ships in the image store
under `/etc/selinux/targeted/active`. Compile- and install-verified
against the AlmaLinux 10 bootc base; not yet boot-tested enforcing
with the agent running (see Testing).

## Files

- `oxidation.te` - type enforcement: `oxidation_agent_t` domain,
  `oxidation_agent_exec_t`, `oxidation_agent_port_t` (TCP 9109,
  bind/listen only), `oxctl_exec_t`, plus `oxidation_conf_t`,
  `oxidation_var_lib_t`, `oxidation_log_t`. Grants track the code:
  `/proc` + SELinux-enforce reads, and in-domain exec of the read-only
  `systemctl --failed` / `bootc status` probes with system-bus chat.
  Outbound network, D-Bus/systemd control, and bootc administration
  are deliberately not granted.
- `oxidation.fc` - file contexts for `/usr/libexec/oxidation-agent`,
  `/usr/bin/oxctl`, `/etc/oxidation`, `/var/lib/oxidation`,
  `/var/log/oxidation`, plus the russh beta SSH daemon
  (`oxidation_ssh_t` domain, exec type, `/etc/oxidation/ssh-beta`
  config type, port type for 2222; see docs/ssh-russh-beta.md for
  why the shell stays in-domain in the beta).
- `oxidation.if` - interfaces for other modules (`oxidation_agent_domtrans`,
  `oxidation_agent_connect`, `oxidation_read_state`, `oxidation_read_logs`,
  `oxctl_exec`).
- `Makefile` - builds `oxidation.pp` via the refpolicy devel Makefile.

`oxctl` intentionally has no domain: it is an operator CLI and runs with
the admin user's privileges, gaining nothing from policy. It is labelled
`oxctl_exec_t` so policy can name it, and `unconfined_t`/`sysadm_t`/
`staff_t` may exec it in their own domain (`execute_no_trans`).

## Building

Needs `selinux-policy-devel` (EL10). On a host without it, `make` fails
with instructions instead of a cryptic error:

```sh
make -C selinux            # -> selinux/oxidation.pp
```

## Integrating into the image (done in the Containerfile)

The Containerfile copies `selinux/` in, installs `selinux-policy-devel`
(build-only, removed again in the same layer), runs `make`, and
`semodule -i oxidation.pp`. File labels come from the module's file
contexts database; `matchpathcon /usr/libexec/oxidation-agent
/usr/bin/oxctl` inside the built image must show
`oxidation_agent_exec_t` / `oxctl_exec_t`. Note the agent unit also
sets `DynamicUser=yes`, so systemd may need a `StateDirectory=` (and
matching label handling) before `/var/lib/oxidation` is real state;
today the daemon keeps no files.

## Testing and expanding policy

1. Boot a test image with the module installed, SELinux enforcing.
2. Exercise the agent; collect denials:
   `ausearch -m avc -ts recent` or `journalctl -t setroubleshoot`.
3. For development only, `semanage permissive -a oxidation_agent_t`
   lets the daemon run while logging what it would be denied. Never
   ship a permissive domain, and remove it before release testing.
   Bounded exception (2026-12-24, CodeRabbit PR #15 major):
   `oxidation_web_t` and `oxidation_ntpd_t` ship permissive while
   staged, because removing the lines without an enforcing-VM AVC
   sweep would deny operations the daemons legitimately need and
   break the default web UI / time sync untested. This exception
   covers exactly those two domains, no others
   (`tests/rust-swaps-check.sh` asserts the count), neither daemon
   may be claimed SELinux-confined while it stands, and promotion
   (AVC sweep on a booted enforcing image, narrow grants, delete
   the `permissive` lines) is a gate before the next stable
   release.
4. Turn AVCs into policy by hand where possible; `audit2allow` output
   is a starting point to review line by line, not to paste wholesale.
   Every new grant (especially network, D-Bus, capabilities) needs a
   comment in `oxidation.te` saying which feature needs it.
5. Bump the module version in `policy_module(oxidation, X.Y.Z)` on
   every policy change.

## Rules

- Never solve a denial by setting SELinux permissive/disabled in a
  shipped image, and never grant `unconfined_t` transitions to
  Oxidation daemons.
- New Oxidation daemons get their own domain and exec type, following
  this module's pattern, before they are enabled by default.
