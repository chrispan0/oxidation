#!/bin/bash
# Regression checks for the shipped security configuration (rootfs +
# Containerfile). Fast, no VM, no network. Run in CI shellcheck job.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
need() { # need <file> <fixed-string> <label>: active line, complete value
  if awk -v needle="$2" '
      /^[[:space:]]*#/ { next }
      { line=$0; sub(/[[:space:]]+#.*$/, "", line);
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", line);
        if (line == needle) found=1 }
      END { exit !found }' "$1" 2>/dev/null; then echo "ok   $3"; else
    echo "FAIL $3: active '$2' not in $1" >&2; fail=1; fi
}
need_substr() {
  if grep -qF "$2" "$1"; then echo "ok   $3"; else
    echo "FAIL $3: '$2' not in $1" >&2; fail=1; fi
}
forbid() { # forbid <file> <fixed-string> <label>
  if grep -qF "$2" "$1"; then
    echo "FAIL $3: '$2' present in $1" >&2; fail=1; else echo "ok   $3"; fi
}

sshd=rootfs/etc/ssh/sshd_config.d/01-oxidation.conf
need "$sshd" "PermitRootLogin no" "sshd: no root login"
need "$sshd" "PasswordAuthentication no" "sshd: no password auth"
need "$sshd" "KbdInteractiveAuthentication no" "sshd: no kbd-interactive"
need "$sshd" "AuthenticationMethods publickey" "sshd: publickey only"

cloud=rootfs/etc/cloud/cloud.cfg.d/99-oxidation.cfg
need "$cloud" "ssh_pwauth: false" "cloud-init: ssh_pwauth off"
need "$cloud" "resize_rootfs: false" "cloud-init: no cc_resizefs on composefs root (degraded first boot)"
need "$cloud" "disable_root: true" "cloud-init: root disabled"
need "$cloud" "ssh_deletekeys: true" "cloud-init: host keys regenerated"
need "$cloud" "lock_passwd: true" "cloud-init: default user locked"
need "$cloud" 'sudo: ["ALL=(ALL) NOPASSWD:ALL"]' "cloud-init: locked key-only user can sudo (no password dead-end)"
forbid "$cloud" '"ALL=(ALL) PASSWD:ALL"' "cloud-init: no unsatisfiable password-required sudo for locked user"
need "$cloud" "datasource_list: [ ConfigDrive, DigitalOcean, Hetzner, Vultr, Oracle, OpenStack, Ec2, GCE, Azure, NoCloud, None ]" "cloud-init: Oracle datasource before OpenStack"

zone=rootfs/etc/firewalld/zones/public.xml
need "$zone" '<service name="ssh"/>' "firewall: ssh allowed"
forbid "$zone" "<forward" "firewall: no intra-zone forwarding"

guard_conf=rootfs/etc/oxidation/guard.conf
need "$guard_conf" "allow_tcp=22" "guard: ssh only by default"
need "$guard_conf" "forward=drop" "guard: forwarding dropped by default"
need "$guard_conf" "dhcp_client=on" "guard: DHCP replies pass for oxidation-net"
need "$guard_conf" "ssh_rate=10" "guard: SSH new-connection meter on"
guard_unit=rootfs/usr/lib/systemd/system/oxidation-guard.service
need "$guard_unit" "Type=oneshot" "guard: oneshot, no resident daemon"
need "$guard_unit" "CapabilityBoundingSet=CAP_NET_ADMIN" "guard: net admin only"
need "$guard_unit" "NoNewPrivileges=yes" "guard: NoNewPrivileges"
need "$guard_unit" "ProtectSystem=strict" "guard: ProtectSystem=strict"

sysctl=rootfs/usr/lib/sysctl.d/50-oxidation.conf
need "$sysctl" "kernel.kptr_restrict = 2" "sysctl: kptr_restrict"
need "$sysctl" "kernel.dmesg_restrict = 1" "sysctl: dmesg_restrict"
need "$sysctl" "kernel.unprivileged_bpf_disabled = 1" "sysctl: no unpriv BPF"
need "$sysctl" "kernel.yama.ptrace_scope = 1" "sysctl: ptrace_scope"
forbid "$sysctl" "net.ipv4.ip_forward" "sysctl: forwarding left to firewalld/podman"

for unit in oxidation-agent oxidation-web; do
  f="rootfs/usr/lib/systemd/system/$unit.service"
  need "$f" "DynamicUser=yes" "$unit: DynamicUser"
  need "$f" "ProtectSystem=strict" "$unit: ProtectSystem=strict"
  need "$f" "NoNewPrivileges=yes" "$unit: NoNewPrivileges"
  need "$f" "CapabilityBoundingSet=" "$unit: no capabilities"
  need "$f" "IPAddressAllow=localhost" "$unit: loopback only"
done

preset=rootfs/usr/lib/systemd/system-preset/80-oxidation.preset
need "$preset" "enable oxidation-agent.service" "preset: agent enabled"
need "$preset" "enable ntpd-rs.service" "preset: ntpd-rs enabled explicitly"
need "$preset" "disable chronyd.service" "preset: chronyd off (ntpd-rs replaces it)"
need "$preset" "enable oxidation-web.socket" "preset: Rust web UI socket is default admin surface"
need "$preset" "disable cockpit.socket" "preset: Cockpit backup, disabled by default"
need_substr installer/oxidation.ks.in "services --enabled=sshd,firewalld,oxidation-web.socket" "installer: web UI default, cockpit not enabled on ISO installs"
forbid installer/oxidation.ks.in "--service=cockpit" "installer: cockpit firewall service not opened"
need "$preset" "enable NetworkManager.service" "preset: NetworkManager enabled explicitly"
need "$preset" "disable wpa_supplicant.service" "preset: wpa_supplicant D-Bus activated only, not boot-enabled"
need_substr Containerfile "NetworkManager-wifi wpa_supplicant" "image: Wi-Fi supplicant + NM wifi plugin installed"
# Boot speed (docs/perf-boot.md; measured 2026-12-24: kdump.service
# 23.894s, cockpit-issue.service 3.820s, boot finished 33.7s).
need "$preset" "disable kdump.service" "preset: kdump off boot critical path"
need "$preset" "enable oxidation-kdump.timer" "preset: kdump armed by post-boot timer"
need "$preset" "enable oxidation-cockpit-issue.timer" "preset: cockpit banner refreshed by post-boot timer"
need rootfs/usr/lib/bootc/kargs.d/20-oxidation-kdump.toml 'kargs = ["crashkernel=8G-64G:256M,64G-:512M"]' "kdump: no reservation below 8 GiB RAM"
need_substr rootfs/usr/lib/systemd/system/kdump.service.d/10-oxidation.conf "kexec_crash_size" "kdump: unit conditions on reserved memory, not cmdline"
need_substr Containerfile "kexec-tools" "image: kexec-tools installed explicitly"
need_substr Containerfile "systemctl disable kdump.service" "image: base kdump enable symlink removed"
need_substr Containerfile "oxidation-kdump.timer oxidation-cockpit-issue.timer" "image: post-boot timers enabled"
forbid Containerfile "NetworkManager kdump.service" "image: kdump not in boot enable list"
need rootfs/usr/lib/systemd/system/oxidation-kdump.timer "OnBootSec=60s" "kdump timer: arms 60s after boot"
need rootfs/usr/lib/systemd/system/oxidation-kdump.timer "Unit=kdump.service" "kdump timer: starts kdump.service"
need rootfs/usr/lib/systemd/system/oxidation-cockpit-issue.timer "Unit=cockpit-issue.service" "cockpit-issue timer: starts cockpit-issue.service"
need rootfs/usr/lib/systemd/system/cockpit.socket.d/10-oxidation.conf "Wants=" "cockpit.socket: boot-time cockpit-issue pull reset"
need rootfs/usr/lib/systemd/system/cockpit-issue.service.d/10-oxidation.conf "ConditionPathExists=/run/cockpit/active.issue" "cockpit-issue: only if cockpit.socket started"
need rootfs/usr/lib/systemd/system/cloud-init.service.d/10-oxidation-early-sshd.conf "Before=" "cloud-init: Before list reset for early sshd"
need rootfs/usr/lib/systemd/system/cloud-init.service.d/10-oxidation-early-sshd.conf "Before=network-online.target sshd-keygen.service systemd-user-sessions.service" "cloud-init: other Before ordering kept, sshd dropped"
need rootfs/usr/lib/systemd/system/sshd.service.d/10-oxidation.conf "After=firewalld.service" "sshd: ordered after firewalld when present"
need rootfs/usr/lib/systemd/system/sshd.service.d/10-oxidation.conf "RestartSec=5s" "sshd: prompt retry, not upstream 42s"
need rootfs/usr/lib/systemd/system/qemu-guest-agent.service.d/10-oxidation.conf "ConditionVirtualization=|kvm" "qemu-guest-agent: KVM only"
need rootfs/usr/lib/systemd/system/qemu-guest-agent.service.d/10-oxidation.conf "ConditionVirtualization=|qemu" "qemu-guest-agent: QEMU only"
need_substr installer/oxidation.ks.in "bootloader --boot-drive=@@DISK@@ --timeout=1" "installer: 1s boot-menu timeout"
need_substr installer/oxidation.ks.in "crashkernel=8G-64G:256M,64G-:512M" "installer: crashkernel only >= 8 GiB"
need_substr installer/oxidation.ks.in "%addon com_redhat_kdump --disable" "installer: Anaconda kdump addon cannot re-add crashkernel=auto"
need_substr installer/oxidation.ks.in "services --disabled=cloud-init,cloud-init-local,cloud-config,cloud-final" "installer: cloud-init off on ISO profile, cloud image keeps it"
need_substr scripts/build-iso.sh "services --disabled=cloud-init,cloud-init-local,cloud-config,cloud-final" "public ISO: cloud-init off on ISO profile"
need_substr scripts/build-iso-rootless-proof.sh "services --disabled=cloud-init,cloud-init-local,cloud-config,cloud-final" "proof ISO: cloud-init off on ISO profile"
need rootfs/usr/lib/systemd/system/NetworkManager-wait-online.service.d/10-oxidation.conf "Environment=NM_ONLINE_TIMEOUT=20" "NM wait-online capped at 20s, not upstream 60s"
need "$preset" "enable oxidation-ca-trust.service" "preset: empty CA bundle self-heal on"
need "$preset" "disable bluetooth.service" "preset: bluetooth off on server default"
need_substr installer/oxidation.ks.in "update-ca-trust extract" "installer: empty CA bundle repaired in %post"
need_substr installer/oxidation.ks.in "ssh_host_*_key' -size 0 -delete" "installer: empty host keys deleted in %post"
need "$preset" "enable oxidation-etc-repair.service" "preset: etc-repair enabled"
need rootfs/usr/lib/systemd/system/oxidation-etc-repair.service "Before=cloud-init-local.service cloud-init.service sshd.service sysinit.target" "etc-repair: before cloud-init and sshd"
need_substr Containerfile "oxidation-etc-repair" "image: etc-repair enabled"
need_substr rootfs/usr/libexec/oxidation-etc-repair "update-ca-trust extract" "etc-repair: rebuilds empty CA bundle"
need_substr rootfs/usr/libexec/oxidation-etc-repair "ssh-keygen -A" "etc-repair: generates missing host keys"
need "$preset" "disable sssd.service" "preset: sssd off until domain join (no config shipped)"
need "$preset" "disable irqbalance.service" "preset: irqbalance off on VM/cloud default"
need "$preset" "disable bootc-fetch-apply-updates.timer" "preset: upstream bootc auto-apply/reboot timer off, oxidation staging is the update path"
need_substr Containerfile "sssd.service irqbalance.service bootc-fetch-apply-updates.timer" "image: idle-daemon strip enable symlinks removed"
need "$preset" "disable oxidation-web.service" "preset: web opt-in only"
need "$preset" "disable oxidation-web.service" "preset: web service socket-activated, not boot-started"
need "$preset" "enable oxidation-update-stage.timer" "preset: update staging timer on"
need "$preset" "disable oxidation-reboot-window.timer" "preset: reboot user-chosen, timer off"
need "$preset" "enable oxidation-telemetry.timer" "preset: telemetry timer on, inert unless opt-in"
need rootfs/usr/lib/systemd/system/oxidation-telemetry.service "ExecStart=/usr/bin/oxidation-telemetry send --apply --if-enabled --boot-success true" "telemetry service: opt-out is a no-op"
need_substr Containerfile "oxidation-telemetry.timer" "image: telemetry timer enabled"
need_substr Containerfile "features rustls" "image: telemetry client built with HTTPS"
upd=rootfs/etc/oxidation/update.conf
need "$upd" "auto_update=true" "update.conf: auto_update shipped on"
need "$upd" "auto_reboot=false" "update.conf: reboot user-chosen, shipped off"
need "$upd" "require_healthy=true" "update.conf: health gate on"
stage=rootfs/usr/lib/systemd/system/oxidation-update-stage.service
need "$stage" "ExecStart=/usr/bin/oxpkg auto-update --apply" "stage service: gated oxpkg auto-update"
need rootfs/usr/lib/systemd/system/oxidation-update-stage.timer "Persistent=true" "stage timer: persistent"
need_substr Containerfile "oxidation-update-stage.timer" "image: staging timer enabled"
forbid Containerfile "oxidation-reboot-window.timer" "image: reboot-window timer not enabled"
need_substr Containerfile "cloud-init-local" "image: cloud-init-local enabled"
need_substr Containerfile "ssh_host_" "image: host keys purged at build"
need_substr Containerfile "/etc/machine-id" "image: machine-id reset at build"
need_substr Containerfile "/etc/NetworkManager/system-connections/*.nmconnection" "image: baked NIC profiles purged at build"
forbid Containerfile "oxidation-proof" "image: no proof hostname baked in"
if [ -n "$(find rootfs -path '*NetworkManager/system-connections*' -type f -print -quit)" ]; then
  echo "FAIL rootfs contains a baked NetworkManager profile" >&2; fail=1
else echo "ok   rootfs: no baked NetworkManager profile"; fi
need rootfs/etc/hostname "oxidation" "image: installer-side default hostname is oxidation, not a proof name"
need_substr scripts/boot-test.sh "hostfwd=tcp:127.0.0.1:" "boot-test: forwards loopback"

# No baked-in host keys or private keys anywhere in the overlay/tree.
if [ -n "$(find rootfs -name 'ssh_host_*' -print -quit)" ]; then
  echo "FAIL rootfs contains SSH host key files" >&2; fail=1
else echo "ok   rootfs: no SSH host keys"; fi
# Secrets scan: report matching paths only, never values.
hits="$(grep -RIlE 'BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}' \
  --exclude-dir=.git --exclude=security-config.sh . || true)"
if [ -n "$hits" ]; then
  echo "FAIL possible secrets in: $hits" >&2; fail=1
else echo "ok   secrets scan: no matches"; fi

# Time sync: Canada's national NTP service only, no base-distro pool.
# Installed image runs ntpd-rs (Rust); the Anaconda installer overlay
# still uses chrony inside the installer environment only.
need rootfs/etc/ntpd-rs/ntp.toml 'address = "time.nrc.ca"' "ntpd-rs: time.nrc.ca (image)"
need installer/anaconda-branding/etc/chrony.conf "server time.nrc.ca iburst" "chrony: time.nrc.ca (installer)"
forbid rootfs/etc/ntpd-rs/ntp.toml "pool.ntp.org" "ntpd-rs: no NTP pool (image)"
forbid installer/anaconda-branding/etc/chrony.conf "pool.ntp.org" "chrony: no NTP pool (installer)"
forbid rootfs/etc/ntpd-rs/ntp.toml "almalinux" "ntpd-rs: no base-distro pool (image)"
need_substr Containerfile "ntpd-rs" "image: ntpd-rs installed and enabled explicitly"
need_substr Containerfile "dnf remove -y selinux-policy-devel chrony" "image: chrony removed, one clock daemon"
# Installer language fonts: scripts Anaconda lists must not render as
# missing-glyph boxes (Amharic/Ethiopic was the reported case).
for font_pkg in google-noto-sans-ethiopic-vf-fonts \
    google-noto-sans-arabic-vf-fonts google-noto-sans-hebrew-vf-fonts \
    google-noto-sans-thai-vf-fonts google-noto-sans-bengali-vf-fonts \
    google-noto-sans-tamil-vf-fonts google-noto-sans-khmer-vf-fonts; do
  need_substr Containerfile "$font_pkg" "image: installer font $font_pkg"
done

need_substr Containerfile "authselect select local with-faillock --force" "image: faillock PAM profile shipped, not inert"
need_substr Containerfile "rm -rf /var/lib/authselect/backups" "image: authselect build backups not baked into /var"
need rootfs/etc/security/faillock.conf "deny = 3" "faillock: lock after 3 failures"
need rootfs/etc/security/faillock.conf "unlock_time = 600" "faillock: unlock after 600s"
forbid rootfs/etc/security/faillock.conf "even_deny_root" "faillock: root break-glass not locked"
need rootfs/usr/lib/tmpfiles.d/oxidation-sudo.conf "d /run/sudo/ts 0700 root root -" "tmpfiles: /run/sudo/ts pre-created with pam_var_run_t label"
need rootfs/usr/lib/tmpfiles.d/oxidation-sudo.conf "d /run/faillock 0755 root root -" "tmpfiles: /run/faillock pre-created"

[ "$fail" -eq 0 ] && echo "security-config: all checks passed"
exit "$fail"
