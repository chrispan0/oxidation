# Oxidation Pure SELinux: permissive alpha, enforcing beta gate

Decision (Chris, 2026-12-24): **alpha runs SELinux permissive,
beta does not ship until enforcing passes its gate.** Permissive
alpha is a data-collection posture, not a security claim, and
every alpha artifact says so. This page is the gate contract so
"permissive for now" cannot quietly become "permissive forever".

## Alpha posture

- Kernel: SELinux compiled in and enabled (`selinux=1`), policy
  loaded by init, mode **permissive** (`enforcing=0`) on the
  kernel command line shipped in alpha images. Not disabled:
  disabled collects no AVCs and teaches us nothing.
- Policy is Pure's own, written for Pure domains (init, ssh,
  wpa supplicant, netd/DHCP, web, agent, guard, brush/sh,
  installer), compiled on the build host; the policy toolchain
  (checkpolicy etc., C/Python) never ships in the rootfs.
  Runtime userspace is Rust (rsguard evaluation or own
  selinuxfs code per pure-libc.md); no libselinux C in the
  image by default.
- AVC denials are collected, not ignored: alpha boot proof
  captures the AVC log, and new denial classes are triaged into
  policy fixes or recorded dontaudit-with-reason. A permissive
  boot with unexamined AVC spam is a failed alpha proof.
- No permissive domains by default. A domain that must be
  permissive during alpha is named in this doc with the reason
  and the beta condition that removes it. (None named yet;
  policy does not exist yet — that is the alpha work.)
- Operator override: `enforcing=1` on the command line is
  supported for testing and rescue documentation covers
  `enforcing=0` recovery; neither changes the shipped default
  for the milestone.

## Beta gate (all must pass; no partial credit)

1. **Enforcing boot proof** in QEMU: installer image and
   installed disk boot to SSH with `getenforce` = Enforcing,
   zero failed services, on the release-candidate rootfs.
2. **Zero unexplained AVCs** across the exercised surface:
   boot, console login, SSH key login + SFTP, DHCP, DNS, WPA2
   association + 4-way (when Wi-Fi lands), guard apply, web
   UI, update + rollback, reboot persistence. dontaudit rules
   are disabled for the gate run (`semodule -DB` equivalent)
   so hidden denials surface.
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
   before that they say permissive alpha. Marketing copy is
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
