# CIS Benchmark mapping (self-assessment, not certification)

Status: pre-alpha self-assessment, last reviewed against `main` on
2026-12-21. This document maps Oxidation's shipped configuration to the
control areas of the CIS Benchmarks for the RHEL / AlmaLinux family
(section numbering follows the RHEL 9 / AlmaLinux 9 benchmark family:
1 Initial Setup, 2 Services, 3 Network, 4 Logging and Auditing,
5 Access, Authentication and Authorization, 6 System Maintenance).
Oxidation is based on AlmaLinux 10. A CIS AlmaLinux OS 10 benchmark
exists, but this mapping has **not** been reconciled control-by-control
against it (or against a named Level 1/Level 2 profile); control IDs
and some expectations differ. Pin a benchmark version and profile and
re-map before using this for an audit.

**Oxidation is not CIS certified, has not been assessed with CIS-CAT
or OpenSCAP against a CIS profile, and makes no compliance claim.**
There is no score here on purpose: several areas below are gaps, and a
percentage would hide exactly the items an operator needs to see.
"Aligned" means the shipped config matches the benchmark's intent as
far as we can tell from the image definition; it is not a scanner
verdict, and first-boot behaviour on a booted host is still being
verified (see `docs/security.md`). Where the base image may already
satisfy a control but we have not verified it, the status says
"Verify", not "Aligned".

Run the companion read-only check on a booted host or against an
unpacked image root. The script is not shipped in the image; copy it
from a repo checkout onto the host (or run it from the checkout with
`--root`):

```sh
scripts/cis-check.sh              # live host, read-only
scripts/cis-check.sh --root /mnt/image-root
scripts/cis-check.sh --strict     # warnings also fail
```

It prints PASS / WARN / FAIL / SKIP per item and changes nothing. It
is a tripwire for the items in this table, not a CIS scanner
replacement: for a real assessment use CIS-CAT, or OpenSCAP with the
SCAP Security Guide content for the base OS (not shipped in the
image today).

Status key: **Aligned** = shipped config matches intent ·
**Partial** = some sub-controls met, named gaps remain ·
**Gap** = not implemented · **Verify** = may come from the AlmaLinux
base, not yet confirmed in a built/booted image · **Deviation** =
deliberate difference, documented with its reason.

## 1. Initial setup

| CIS area | Oxidation today (evidence) | Status | Gap / operator action |
| --- | --- | --- | --- |
| 1.1 Filesystem partitions and mount options (`/tmp`, `/var`, `/var/log`, `/var/log/audit`, `/home` separate, `nodev`/`nosuid`/`noexec` where required) | Kickstart creates one growing XFS `/` plus `/boot` and ESP (`installer/oxidation.ks.in`); bootc gives a read-only `/usr` and atomic deployments. No separate partitions or hardened mount options are configured. | Gap (partial credit only for immutable `/usr`) | Largest structural gap. Decide a partition/mount scheme that fits bootc (`/var` is the mutable state) before claiming anything here; until then `cis-check.sh` warns on `/tmp`, `/var/tmp`, `/home` mount options. |
| 1.1 Uncommon filesystem kernel modules disabled (cramfs, freevxfs, jffs2, hfs, udf, …) | No `modprobe.d` blacklist shipped. | Gap | Add blacklist + `install … /bin/false` drop-in, or document why the base module set is acceptable. |
| 1.2 Software updates: GPG-checked packages, no stale updates | Base pinned by digest (`Containerfile`, `docs/base-image.md`); fixes arrive as rebuilt atomic images with rollback (`docs/cve-process.md`). Repository GPG settings and patch freshness of any given build are not verified by the pin alone. No `dnf-automatic`; background staging is on by default and reboot is user-chosen (`rootfs/etc/oxidation/update.conf`, opt-out there), local image origin stages nothing. Image signing/SBOM workflow exists but no image is published and hosts do not yet enforce signature policy (`docs/supply-chain.md`). | Partial | Auto-staging exists, but host signature policy is unenforced and there is no post-boot watchdog (`docs/security.md`, `docs/update.md`); track base-digest bumps and stream EOL. |
| 1.3 Filesystem integrity checking (AIDE or equivalent, scheduled) | Not explicitly installed or scheduled (base-image inheritance unverified). Setuid surface is inventoried instead (`scripts/setuid-inventory.sh`, committed baseline of 21 entries). | Gap | AIDE on an immutable `/usr` is lower value than on a mutable system, but `/etc` and `/var` are unmonitored. Add AIDE (or rpm-ostree/bootc verification plus `/etc` monitoring) or record a formal deviation. |
| 1.4 Secure boot settings (bootloader password, config permissions) | No bootloader password; Secure Boot relies on the base distro chain where firmware supports it. Own key, UKI, TPM measured boot are planned, not present (`docs/security.md`). | Gap | Set a GRUB password where the threat model needs it; do not claim measured boot. |
| 1.5 Additional process hardening (ASLR, core-dump restriction, ptrace scope) | `rootfs/usr/lib/sysctl.d/50-oxidation.conf`: `kernel.randomize_va_space=2`, `fs.suid_dumpable=0`, `kernel.yama.ptrace_scope=1`, `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, unprivileged BPF off, protected hardlinks/symlinks/fifos/regular files. systemd-coredump storage/backtrace limits are not configured. | Partial | Configure coredump limits (or disable storage) to close the core-dump sub-control. |
| 1.6 Mandatory access control: SELinux enforcing, targeted policy, no unconfined daemons, no setroubleshoot/mcstrans | `SELINUX=enforcing`, `SELINUXTYPE=targeted` (`rootfs/etc/selinux/config`); kickstart `selinux --enforcing`; Oxidation policy module compiled and installed in the image build (`selinux/`, `Containerfile`); `oxidation-agent` runs in a dedicated domain and sandboxed unit. Unconfined-service list and setroubleshoot/mcstrans presence have not been audited in a booted image. | Aligned (config) / Verify (booted host) | On first boot confirm `getenforce`, `semanage permissive -l` is empty, and no unexpected unconfined daemons. Never ship permissive to work around an AVC. |
| 1.7 Warning banner (`/etc/issue`, `/etc/issue.net`, MOTD without OS details) | MOTD is informational and names the OS and admin UI (`rootfs/etc/motd`); no legal banner in `/etc/issue*`, no sshd `Banner`. | Gap | Add a site banner if your policy requires one; the shipped MOTD is not a substitute and arguably leaks version detail. |
| 1.8/1.9 GNOME display manager; system-wide crypto policy | No GUI/GDM in the server image. Crypto policy is whatever the AlmaLinux base defaults to (not set to FUTURE or FIPS, no FIPS claim - an explicit non-goal in `docs/security.md`). | Aligned (no GDM) / Verify (crypto policy) | Check `update-crypto-policies --show`; set FUTURE only after testing SSH/Cockpit clients against it. |

## 2. Services

| CIS area | Oxidation today | Status | Gap / operator action |
| --- | --- | --- | --- |
| 2.1 Time synchronization (chrony, authenticated where required) | ntpd-rs (Rust) is explicitly installed and enabled in `Containerfile`/preset, `time.nrc.ca` only, chrony removed so one daemon disciplines the clock. NTS capable but the shipped source is plain NTP. | Aligned (daemon) / Verify (auth) | Enable an NTS source where authenticated time is required. |
| 2.2 Special-purpose services (disable unused: FTP, DNS, HTTP, mail, NFS, RPC, SNMP, etc.) | Enabled by design: `sshd`, `firewalld`, `oxidation-web.socket` (loopback), cloud-init stages, `qemu-guest-agent`, rootful `podman.socket`, `oxidation-agent` (preset + `Containerfile` enable list, kept in sync). No FTP/DNS/mail server packages are installed explicitly; Cockpit is an HTTP admin service (counted as the deviation below, not as 'no HTTP'). Cockpit and the rootful Podman socket are admin surfaces a strict CIS profile would not enable by default. | Partial / Deviation | Justified in `docs/security.md`, but treat as deviations: remove Cockpit from the firewall zone on untrusted networks, disable `podman.socket` if you do not run root containers, disable cloud-init after provisioning. |
| 2.3 Service clients (telnet, ftp, ldap, ypbind, tftp, … not installed) | None installed explicitly; full package list has not been audited against this control. | Verify | Audit `rpm -qa` in a built image. |
| 2.4 (newer benchmarks) Unused services / socket activation hygiene | `oxidation-web` ships socket-activated, loopback-only, idle-exit; Cockpit installed but disabled. `oxidation-update-stage.timer` ships enabled (gated by `/etc/oxidation/update.conf`); `oxidation-reboot-window.timer` ships disabled (reboot user-chosen). | Partial (these two units only; full unit list unaudited) | Keep the web page opt-in (authenticating proxy or SSH tunnel); opt out of staging in `update.conf` where change control requires it. |

## 3. Network configuration

| CIS area | Oxidation today | Status | Gap / operator action |
| --- | --- | --- | --- |
| 3.1/3.2 Network parameters: no IP forwarding (host), no redirects/source routing, martian logging, broadcast ICMP ignored, rp_filter, TCP SYN cookies, IPv6 router advertisements | Sysctl baseline sets redirects and source routing off (v4+v6) and `tcp_syncookies=1`. Forwarding and `rp_filter` are deliberately untouched because Podman/cloud routing needs them; martian logging, broadcast-ICMP, bogus-error and IPv6 RA settings are not set. | Partial / Deviation | The forwarding deviation is documented in the sysctl file header; on a host that runs no containers, set `net.ipv4.ip_forward=0`, `rp_filter=1` and the logging keys in `/etc/sysctl.d/`. |
| 3.3 Uncommon network protocols disabled (dccp, sctp, rds, tipc) | No `modprobe.d` blacklist shipped. | Gap | Same fix as 1.1 modules; one drop-in can cover both. |
| 3.4 Firewall: firewalld (or nftables) installed, enabled, default-deny, only required services, loopback allowed | firewalld enabled; `public` zone allows only `ssh` and `cockpit`, no intra-zone forwarding (`rootfs/etc/firewalld/zones/public.xml`); kickstart enables the same. Backend (nftables), default target, and loopback rules are base defaults, not explicitly pinned. Cockpit in the public zone is broader than a minimal CIS profile. | Partial | Verify `firewall-cmd --get-default-zone`, `--list-all` and the nftables backend on a booted host; drop Cockpit from `public` on untrusted networks. |
| 3.5 Wireless interfaces disabled | Server image; no wireless tooling installed explicitly, interfaces not explicitly disabled. | Verify | N/A on most VPS/bare-metal; confirm no `wpa_supplicant`/`NetworkManager-wifi` in the image. |
| IPv6 not used → disabled (where applicable) | IPv6 is left enabled with redirect/source-route hardening. | Deviation | Deliberate: dual-stack VPS deployments need it. Disable per-site if your policy requires. |

## 4. Logging and auditing

This is the weakest area today. Treat it as the top compliance gap.

| CIS area | Oxidation today | Status | Gap / operator action |
| --- | --- | --- | --- |
| 4.1 Audit daemon installed, enabled, `audit=1` boot parameter, backlog limit | `auditd` is not explicitly installed, enabled, or configured in `Containerfile`/rootfs (whether the base image inherits it is unverified - an image package inventory is still owed); no kernel audit boot args are set. SELinux AVC guidance assumes `ausearch` exists (`docs/security.md`), which is unverified. | Gap | Install and enable `auditd`, set `audit=1 audit_backlog_limit=8192` via bootc kargs, confirm AVCs are actually recorded. |
| 4.1 Audit rules: time, identity, network, MAC policy, login/logout, session initiation, permission/owner changes, failed access, mounts, deletions, sudoers, module loading, immutable config (`-e 2`) | No audit rules shipped. | Gap | Ship a rules file under `/etc/audit/rules.d/` adapted to the immutable layout (many classic paths are read-only `/usr` here; `/etc`, `/var` and sudoers matter most). |
| 4.1 Audit log storage: size, retention, disk-full action, separate partition | No audit log configuration; no separate `/var/log/audit` partition (see 1.1). | Gap | Configure `auditd.conf` rotation and `space_left`/`admin_space_left` actions so a full disk cannot silently stop auditing. |
| 4.2 System logging: journald persistent/compressed, rsyslog or forwarding, log file permissions, logrotate | journald is the base default; persistence, forwarding to a remote collector, and log permissions are not configured or verified. `/var/log` is cleared at image build (no build-host state ships). | Gap / Verify | Set `Storage=persistent` (and forwarding where required), verify `/var/log` permissions in a built image. |
| 4.3 Log rotation / retention policy | Base logrotate defaults, unverified. | Verify | Confirm rotation covers journald/audit/Cockpit logs at your retention. |

## 5. Access, authentication and authorization

| CIS area | Oxidation today | Status | Gap / operator action |
| --- | --- | --- | --- |
| 5.1 Cron/at restricted and permissions correct | Not configured; base defaults unverified. | Verify | Check `/etc/cron*` permissions and `cron.allow`/`at.allow` in a built image. |
| 5.2 SSH server: key-only, no root login, no empty passwords, `MaxAuthTries`, idle timeout, no X11/agent forwarding, `PermitUserEnvironment no`, `StrictModes`, login grace time | All of those are shipped in `rootfs/etc/ssh/sshd_config.d/01-oxidation.conf`: `PermitRootLogin no`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `AuthenticationMethods publickey`, `PermitEmptyPasswords no`, `MaxAuthTries 3`, `LoginGraceTime 30`, `ClientAliveInterval 300` × `ClientAliveCountMax 2` (unresponsive-client disconnect; some CIS profiles want `ClientAliveCountMax 1`, so this sub-control is arguably partial), `X11Forwarding no`, `AllowAgentForwarding no`, `PermitUserEnvironment no`, `StrictModes yes`. `sshd -T` was verified inside a built image (2026-12-21); first-boot behaviour still needs a booted VM. | Aligned (config) | Confirm effective config with `sshd -T` on the booted host; drop-ins from provisioning must not weaken the 01- file (first obtained value wins). |
| 5.2 SSH remaining sub-controls: `AllowUsers`/`AllowGroups`, `Banner`, `LogLevel VERBOSE`, `MaxSessions`, `MaxStartups`, approved MACs/ciphers/KexAlgorithms, `HostbasedAuthentication no`, `IgnoreRhosts yes`, `UsePAM yes` | Not set in the shipped drop-in; values are base/OpenSSH defaults. No allow-list (any provisioned key user may log in), no banner, default log level. | Partial | Set `AllowGroups wheel` (or a dedicated group), `LogLevel VERBOSE`, `MaxSessions`, and pin algorithms via crypto policy (1.9) rather than per-daemon lists. |
| 5.3 PAM: password quality (`pwquality`), faillock, password history, hashing rounds, `su` restricted to wheel | No PAM configuration shipped; base defaults unverified. SSH password auth is off and provisioned accounts are locked, which reduces exposure, but console/Cockpit password login is still possible if a password is set. | Gap / Verify | Configure `pwquality` + `faillock` + `pwhistory` before any password is set on a host; verify `pam_wheel` for `su`. |
| 5.4 User accounts: root locked/direct login disabled, password aging, inactive lock, system accounts nologin, default umask, shell timeout | Kickstart `rootpw --lock`, admin locked unless given a private hash. The image has cloud-init `disable_root: true`, `ssh_pwauth: false`, locked default user, host keys regenerated per instance (`rootfs/etc/cloud/cloud.cfg.d/99-oxidation.cfg`). Password aging/inactive-lock, umask (only `oxidation-agent` sets `UMask=0077`), and `TMOUT` are not configured. | Partial | Set aging/inactive defaults in `login.defs`, umask 027 in shell profiles, and `TMOUT` if your policy requires. |
| 5.5/5.6 sudo: password required, `use_pty`, log file, no NOPASSWD, sudoers permissions | The shipped cloud default requires a password for sudo and locks the account password. Only the separate VPS user-data examples opt into passwordless sudo. No sudoers hardening drop-in (`use_pty`, `logfile`) is shipped. Self-built `sudo-rs`/`su-rs` add two setuid binaries (tracked in the setuid baseline; `/usr/bin/sudo` remains the EL10 original). | Partial / Gap | Verify password-backed wheel access on a fresh install. Treat any VPS key granted passwordless sudo as root. Add a sudoers drop-in for `use_pty` + logging. |
| Provisioning surface (not a CIS section, affects several) | cloud-init datasource list is broad (`ConfigDrive, DigitalOcean, Hetzner, Vultr, OpenStack, Ec2, GCE, Azure, NoCloud, None`) so one image works across VPS providers. | Deviation | Trim `datasource_list` to the one metadata source you use, per the comment in the shipped file, so a stray metadata service cannot provision the host. |

## 6. System maintenance

| CIS area | Oxidation today | Status | Gap / operator action |
| --- | --- | --- | --- |
| 6.1 System file permissions (`/etc/passwd`, `shadow`, `group`, `gshadow`, backups) | Base image defaults; not explicitly set or verified. | Verify | `cis-check.sh` reports the modes; fix in the image if the base deviates. |
| 6.1 World-writable, unowned, and SUID/SGID files audited | Setuid/setgid inventory script with a committed 21-entry baseline; CI checks the shipped security config and scans for secrets (`tests/security-config.sh`). No scheduled world-writable/unowned scan on hosts. | Partial | Run `scripts/setuid-inventory.sh --baseline scripts/setuid-baseline.txt /` against built images; schedule the world-writable check or accept the immutable-`/usr` argument in writing. |
| 6.2 Local users/groups: no legacy `+` entries, no duplicate UID/GID/name, root PATH integrity, home directory permissions, dot-file checks | Not audited; provisioning creates one wheel user. | Verify | Check after provisioning, especially cloud-init-created accounts. |
| Package integrity (`rpm -Va` or equivalent) | Not scheduled; image integrity story is pinned digest + (planned) signed images + SBOM. | Partial | Verify published digests manually until host-side signature enforcement lands (`docs/supply-chain.md`). |

## Priority gap list

In the order an assessor would probably raise them:

1. **Auditing (4.1)** - no auditd, rules, or retention. Biggest gap.
2. **Partition/mount scheme (1.1)** - single root filesystem, no
   hardened mount options; needs a bootc-aware design.
3. **File integrity (1.3)** - no AIDE or equivalent monitoring of
   `/etc`/`/var`.
4. **PAM password policy (5.3)** - pwquality/faillock/history unset;
   matters the moment any console/Cockpit password exists.
5. **Logging persistence/forwarding (4.2)** and **time sync (2.1)** -
   unverified base defaults.
6. **SSH allow-list, banner, verbose logging (5.2/1.7)** - small
   drop-in changes.
7. **Module blacklists (1.1/3.3)**, **bootloader password (1.4)**,
   **crypto policy choice (1.9)**.
8. **Documented deviations to get signed off**, not silently fixed:
   Cockpit + rootful `podman.socket` enabled, IP forwarding left to
   Podman/firewalld, IPv6 left on,
   automatic updates on by default (opt-out in
   `/etc/oxidation/update.conf`).

Nothing in this document should be quoted as "CIS compliant" or
"CIS certified". The honest summary is: SELinux enforcing, key-only
SSH, a closed-by-default firewall, and a sysctl baseline are in the
image today; auditing, integrity monitoring, partition hardening, and
password policy are not.
