# SELinux policy skeleton

Oxidation ships SELinux **enforcing** with the EL10 targeted policy
(`rootfs/etc/selinux/config`). This directory adds a dedicated confined
domain for `oxidation-agent` so a compromised daemon does not run
unconfined. It is a skeleton: conservative grants only, not yet wired
into the image build, and not yet compiled or boot-tested.

## Files

- `oxidation.te` - type enforcement: `oxidation_agent_t` domain,
  `oxidation_agent_exec_t`, plus `oxidation_conf_t`,
  `oxidation_var_lib_t`, `oxidation_log_t`. Network, D-Bus/systemd
  control, and bootc administration are deliberately not granted yet.
- `oxidation.fc` - file contexts for `/usr/libexec/oxidation-agent`,
  `/etc/oxidation`, `/var/lib/oxidation`, `/var/log/oxidation`.
- `oxidation.if` - interfaces for other modules (`oxidation_agent_domtrans`,
  `oxidation_read_state`, `oxidation_read_logs`).
- `Makefile` - builds `oxidation.pp` via the refpolicy devel Makefile.

`oxctl` intentionally has no domain: it is an operator CLI and runs with
the admin user's privileges, gaining nothing from policy.

## Building

Needs `selinux-policy-devel` (EL10). On a host without it, `make` fails
with instructions instead of a cryptic error:

```sh
make -C selinux            # -> selinux/oxidation.pp
```

## Integrating into the image (future change, not done here)

In the Containerfile build stage: install `selinux-policy-devel`, build
the package, then in the final image `semodule -i oxidation.pp` and
`restorecon` the paths in `oxidation.fc` (or rely on the file-contexts
database plus a relabel on first boot). Verify with
`sesearch -A -s oxidation_agent_t` and `matchpathcon /usr/libexec/oxidation-agent`
inside the image before calling it shipped.

## Testing and expanding policy

1. Boot a test image with the module installed, SELinux enforcing.
2. Exercise the agent; collect denials:
   `ausearch -m avc -ts recent` or `journalctl -t setroubleshoot`.
3. For development only, `semanage permissive -a oxidation_agent_t`
   lets the daemon run while logging what it would be denied. Never
   ship a permissive domain, and remove it before release testing.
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
