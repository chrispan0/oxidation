# Oxidation Pure SELinux policy

Pure's own standalone SELinux policy. There is no refpolicy and
no libselinux in the Pure rootfs: this directory is the whole
policy, compiled on the build host and loaded by PID 1.
The appliance module in `selinux/` (EL10 targeted policy add-on)
is frozen donor code and is not used by Pure.

## Posture

Alpha tries **enforcing** with a documented **permissive
fallback** (Chris, 2026-12-24/25; contract in
`docs/pure-selinux-gates.md`):

- `selinux=enforcing` in `pure.conf` is the shipped default.
- Fallback, in order: `ox.selinux=permissive` on the kernel
  command line, or `selinux=permissive` in `pure.conf`.
  `ox.selinux=off` / `selinux=off` is rescue only.
- A policy that fails to load falls back to permissive in alpha,
  loudly: `OXIDATION_PURE_SELINUX=permissive-fallback` in the
  boot log and `selinux=permissive-fallback` in
  `/run/oxidation/ready`. It is never silent. The beta gate
  requires this to become fail-closed before beta ships.
- No domain is permissive, and the policy has no booleans and
  no `dontaudit` rules, so permissive runs collect real AVCs.

## Files

- `policy.conf` — the policy: domains for init, getty, admin,
  root rescue, agent, web, SSH monitor/worker, guard,
  firstboot, netd, wpa, contain and installer; crown-jewel file
  types (SSH host key, web token, console shadow, Wi-Fi
  passphrase, admin `authorized_keys`) with `neverallow`
  compile-time assertions that network-facing domains cannot
  read each other's secrets.
- `classes.conf` — generated kernel class/permission ABI table
  (`scripts/pure-selinux-gen-classes.py`). Names are the kernel
  class-mapping ABI; the donor kernel ignores names it does not
  know.
- `file_contexts` — operator/restorecon reference for the
  writable trees.

## Labelling model

The slot root is read-only and a build host cannot stamp Pure
contexts onto it (its loaded policy does not know these types),
so rootfs files carry the `rootfs_t` filesystem default and
PID 1 transitions each service explicitly with setexeccon
through its exec launcher (`--selinux-launch`). The SSH monitor
does the same for its worker (`ssh_worker_t`) and session
helper (`admin_t`); the console getty authenticates in
`getty_t` and execs the login shell in `admin_t`/`root_t`.
Writable trees (var, run, tmp) are relabelled by PID 1 from a
known-path map at boot and kept correct by filename
transitions. Contexts are non-MLS: `user:role:type`.

## Building and proving

```sh
scripts/pure-selinux-build.sh /tmp/policy.bin   # checkpolicy, vers 30
scripts/pure-build-vm.sh                        # installs policy.bin
scripts/pure-selinux-gate.py output/pure        # QEMU enforcing gate
```

The builder installs the compiled policy at
`/etc/oxidation/selinux/policy.bin` plus `file_contexts`, and
fails closed when `checkpolicy` is missing
(`OX_PURE_ALLOW_NO_SELINUX_POLICY=1` is the loud explicit
fallback for proof builds; such an image boots
permissive-fallback and says so).

## Rules

- Never solve a denial by adding a permissive domain, a
  `dontaudit`, or a broad allow. Turn AVCs into narrow rules
  with a comment saying which feature needs the grant, or
  record the denial class in the gate report as accepted.
- New network-facing daemons get their own domain before they
  are enabled by default.
- The `neverallow` crown-jewel block only grows.
