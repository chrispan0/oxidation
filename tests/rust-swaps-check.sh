#!/bin/bash
# Guard the Rust-swaps safe defaults (docs/rust-swaps.md) in the source
# tree, so a future edit cannot silently revert a swap or drop a
# fallback. Image-level assertions live in scripts/check-rust-tools.sh.
set -u
cd "$(dirname "$0")/.." || exit 1
fail=0
need() { # file fixed-string label
  if grep -qF -- "$2" "$1" 2>/dev/null; then echo "ok   $3";
  else echo "FAIL $3 ($1 missing: $2)" >&2; fail=1; fi
}
forbid() {
  if grep -qF -- "$2" "$1" 2>/dev/null; then echo "FAIL $3 ($1 contains: $2)" >&2; fail=1;
  else echo "ok   $3"; fi
}
preset=rootfs/usr/lib/systemd/system-preset/80-oxidation.preset
need "$preset" "enable oxidation-web.socket" "preset: Rust web UI default"
need "$preset" "disable cockpit.socket" "preset: Cockpit backup disabled"
need "$preset" "enable ntpd-rs.service" "preset: ntpd-rs time sync"
need Containerfile "install -m 4755 -o root -g root /usr/libexec/oxidation-rust/sudo /usr/bin/sudo" "image: sudo-rs is /usr/bin/sudo"
need Containerfile "cp -a /usr/bin/sudo /usr/bin/sudo-c" "image: C sudo fallback preserved"
need Containerfile "case \"\$name\" in cp|mv|rm|df|stdbuf)" "image: GNU cp/mv/rm/df/stdbuf kept"
need Containerfile "/usr/libexec/gnu-coreutils" "image: GNU coreutils fallback dir"
need Containerfile "dnf remove -y selinux-policy-devel chrony python-unversioned-command" "image: chrony + python leaf removed"
need Containerfile "systemctl disable cockpit.socket" "image: cockpit.socket disabled explicitly"
forbid Containerfile "cockpit.socket cloud-init" "image: cockpit not in enable list"
need selinux/oxidation.fc "sudo_exec_t" "selinux: sudo fc reuses base type"
need selinux/oxidation.fc "oxidation_web_exec_t" "selinux: web exec label"
need selinux/oxidation.fc "oxidation_ntpd_exec_t" "selinux: ntpd exec label"
need selinux/oxidation.te "permissive oxidation_web_t" "selinux: web domain staged permissive (documented)"
need selinux/oxidation.te "permissive oxidation_ntpd_t" "selinux: ntpd domain staged permissive (documented)"
# Bounded exception covers exactly two domains; a third permissive
# domain must fail here, not slip in under the same excuse.
permissive_count=$(grep -c '^permissive ' selinux/oxidation.te)
if [ "$permissive_count" -eq 2 ]; then echo "ok   selinux: exactly two permissive domains (bounded exception)";
else echo "FAIL selinux: $permissive_count permissive domains, exception allows 2" >&2; fail=1; fi
need selinux/README.md "Bounded exception (2026-12-24" "selinux: permissive exception recorded with gate"
need rootfs/usr/lib/systemd/system/oxidation-web.socket "ListenStream=127.0.0.1:9091" "web socket: loopback only"
need rootfs/etc/ntpd-rs/ntp.toml 'address = "time.nrc.ca"' "ntpd-rs: time.nrc.ca"
need rootfs/etc/ntpd-rs/ntp.toml "minimum-agreeing-sources = 1" "ntpd-rs: single source may discipline clock"
forbid rootfs/etc/firewalld/zones/public.xml 'name="cockpit"' "firewall: cockpit not open by default"
need docs/rust-swaps.md "dnf5" "docs: dnf5 blocker recorded"
# Integration guards: russh beta stays opt-in beside OpenSSH
need "$preset" "disable oxidation-ssh-beta.socket" "preset: russh beta opt-in only"
need "$preset" "enable sshd.service" "preset: OpenSSH stays default on 22"
need Containerfile "semanage port -a -t oxidation_ssh_port_t -p tcp 2222" "image: ssh beta port labelled"
need Containerfile "semanage port -a -t oxidation_web_port_t -p tcp 9091" "image: web port labelled"
need selinux/oxidation.fc "oxidation_ssh_exec_t" "selinux: ssh beta exec label"
need selinux/oxidation.te "type oxidation_ssh_t;" "selinux: ssh beta own domain"
forbid rootfs/etc/firewalld/zones/public.xml "oxidation-ssh-beta" "firewall: 2222 not open by default"
[ "$fail" -eq 0 ] && echo "rust-swaps-check: all checks passed"
exit "$fail"
