# Oxidation Pure SELinux: enforcing alpha try, permissive fallback, enforcing beta gate

Decision (Chris, 2026-12-24, updated 2026-12-25): **alpha tries
SELinux enforcing with a documented permissive fallback; beta
does not ship until enforcing passes its gate.** The original
permissive-alpha posture collected no AVCs because no policy
existed; now that Pure has its own policy, enforcing is the
default and permissive is the explicit fallback, not the other
way round. This page is the gate contract so "enforcing-try"
cannot quietly become an unproven enforcing claim.

## Alpha posture

- Kernel: SELinux compiled in and enabled (`selinux=1` in the
  donor kernel), policy loaded by PID 1 from
  `/etc/oxidation/selinux/policy.bin`, mode **enforcing** by
  default (`selinux=enforcing` in `pure.conf`).
- **Permissive fallback (documented):** `ox.selinux=permissive`
  on the kernel command line, or `selinux=permissive` in
  `pure.conf`. `ox.selinux=off` / `selinux=off` is rescue only.
  A policy that fails to load falls back to permissive in alpha,
  loudly (`OXIDATION_PURE_SELINUX=permissive-fallback` boot
  marker, `selinux=permissive-fallback` in the ready file);
  beta gate item 5 turns that into fail-closed. Rescue
  documentation covers the permissive fallback; it does not
  change the shipped default.
- Policy is Pure's own (`selinux/pure/policy.conf`), written for
  Pure domains (init, getty, admin, root rescue, agent, web,
  SSH monitor/worker, guard, firstboot, netd, wpa, contain,
  installer), compiled on the build host with checkpolicy; the
  policy toolchain never ships in the rootfs. Runtime userspace
  is Rust (own selinuxfs code in
  `crates/oxidation-init/src/selinux.rs`); no libselinux C in
  the image. Contexts are non-MLS `user:role:type`.
- Labelling: the read-only slot root keeps the `rootfs_t`
  filesystem default and PID 1 transitions services explicitly
  with setexeccon; writable trees (var/run/tmp) are relabelled
  from a known-path map and kept correct by filename
  transitions. Crown jewels (SSH host key, web token, console
  shadow, Wi-Fi passphrase, admin `authorized_keys`) have their
  own types and `neverallow` compile-time assertions.
- AVC denials are collected, not ignored: the gate script
  (`scripts/pure-selinux-gate.py`) inventories AVC classes from
  the serial log on every run, and new denial classes are
  triaged into policy fixes or recorded as accepted in the gate
  report. There are no `dontaudit` rules and no booleans.
- No permissive domains. The build script rejects permissive
  domains, `dontaudit` and booleans in the policy source.
- Claims: alpha artifacts say "SELinux enforcing-try with
  permissive fallback" until the beta gate report exists; they
  do not say "SELinux enforcing" unqualified.

## Alpha proof evidence (2026-12-25)

QEMU proof bundle (ephemeral var, oxsh shell, no
brush/coreutils/youki in the proof rootfs), gate script
`scripts/pure-selinux-gate.py`:

- **Enforcing, `--strict-avc`: PASS.** Boot to services with
  `OXIDATION_PURE_SELINUX=enforcing`, `/sys/fs/selinux/enforce`
  = 1, ready marker `selinux=enforcing`, guard applied,
  firstboot identity, console login in `admin_t`, agent/web/SSH
  listening, SSH key login landing in `admin_t`, relabel
  8/8 pre-firstboot and 18/18 post-firstboot. Exactly one AVC:
  the gate own crown-jewel read attempt from the admin shell
  (`admin_t` denied `ssh_conf_t` dir search; host key, web
  token and console shadow all unreadable from console and
  SSH shells). Zero unexplained AVCs.
- **Permissive fallback (`ox.selinux=permissive`): PASS.**
  Same boot/login/SSH surface with `selinux=permissive` in the
  ready marker. Note the fallback cost, measured: the host
  key and web token are admin-owned 0600 files, so in
  permissive mode the admin shell can read them (DAC does not
  separate them; enforcing SELinux does). The console shadow
  stays root-owned and unreadable either way.
- Policy: 32,502 bytes compiled (policyvers 30), zero
  permissive domains, zero dontaudit, zero booleans,
  neverallow assertions over the crown jewels.

This is alpha evidence, not the beta gate: no installer or
installed-disk enforcing boot yet, no soak, no
update/rollback or Wi-Fi surface, contain/netd/wpa/installer
domains exist in policy but their transition wiring is not
landed (oxctl compose/contain-pull still runs in `admin_t`),
and policy-load failure still falls back to permissive
loudly instead of failing closed.

## Beta gate (all must pass; no partial credit)

1. **Enforcing boot proof** in QEMU: installer image and
   installed disk boot to SSH with `getenforce` = Enforcing,
   zero failed services, on the release-candidate rootfs.
2. **Zero unexplained AVCs** across the exercised surface:
   boot, console login, SSH key login + SFTP, DHCP, DNS, WPA2
   association + 4-way (when Wi-Fi lands), guard apply, web
   UI, update + rollback, reboot persistence. No dontaudit
   rules exist in the policy (build-enforced), so no denial is
   hidden; the gate run is `pure-selinux-gate.py --strict-avc`.
3. **Soak:** repeated boot/SSH/update cycles (count recorded
   in the gate report, minimum 10 boots) with no new AVC
   classes and no permissive domains.
4. **Relabel correctness:** fresh install and upgrade both
   produce correct file contexts; `restorecon` equivalent
   (Rust) fixes a deliberately mislabeled tree in proof.
5. **Failure behaviour:** a policy that fails to load fails
   the boot loud (rescue path documented), never silently
   falls back to permissive/disabled in a beta image.
6. **Claims updated same-commit:** README/site/docs say
   "SELinux enforcing" only when this gate report exists;
   before that they say enforcing-try with permissive
   fallback. Marketing copy is
   part of the gate, not an afterthought.

## What enforcing does not mean

Enforcing with a permissive-everything policy is theatre. The
beta policy must confine at least the network-facing domains
(ssh, wpa, web, netd) to their files/sockets/capabilities such
that a compromise of one does not trivially read another's
keys (`/var` host key, Wi-Fi passphrase file, admin
authorized_keys are the named crown jewels). The gate report
lists each confined domain and one denied-action test per
domain (e.g. web domain cannot read the SSH host key, proven
in the VM), or the gate has not passed in spirit.

## Timeline honesty

Policy authoring is the long pole, not the mode flip. Alpha
collects AVCs from the first policy load; if AVC volume shows
the policy is months from clean, beta slips or scope cuts —
the gate does not move. Final 2.0 either ships enforcing or
Chris records an explicit decision not to, in this doc, with
the claim removed everywhere.
