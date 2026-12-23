# Rust swaps: Chris decisions (2026-12-23)

Direction from Chris, recorded verbatim in intent. A "yes" here is a
commitment to the staged track, not a claim that the swap has shipped.
Nothing in this file changes the Azure beta image: the Azure ISO is
frozen against these swaps (see staging below), and every swap lands
behind a fallback until its gate passes on a booted, SELinux-enforcing
system.

## Staging model (applies to every item)

- **Stage 0 - Azure freeze.** No `Containerfile`, package-set, or
  default-provider change for these swaps in the Azure beta. Docs,
  prototypes, and tests only.
- **Stage 1 - prototype / opt-in.** Ships side-by-side or behind an
  explicit opt-in (installer choice, config flag, alternate port or
  binary name). The incumbent stays installed and remains the default.
- **Stage 2 - default with fallback.** The Rust implementation becomes
  the default provider; the incumbent stays installed under its
  fallback name/path for at least one beta cycle, with a documented
  one-command switch back.
- **Stage 3 - fallback removal.** Only after a full beta cycle at
  Stage 2 with no regression reports, and only by a new decision.
  Nothing reaches Stage 3 on the strength of this file alone.

Rollback at every stage is the previous bootc deployment plus the
fallback provider; no swap may remove the only way back in (SSH,
sudo, network, time) in the same deployment that introduces it.

## The twelve decisions

| # | Area | Decision | Done today | Planned / gate |
|---|---|---|---|---|
| 1 | Cockpit | **Rust UI replaces Cockpit** | `oxidation-web` ships in the image (`/usr/libexec/oxidation-web`): dashboard, status/health/services/logs/update/storage/net APIs, bearer-token auth, mutations disabled by default | Parity matrix against the Cockpit workflows in real use (services, logs, update/rollback, users, network, storage), TLS story reviewed, then Cockpit leaves the image (Stage 2/3). Until then both ship and neither is described as the other |
| 2 | Installer GUI | **Rust GUI installer, next beta; held from Azure** | Loopback-only dry-run GUI prototype (`crates/oxidation-installer/src/gui.rs`, `installer/gui/index.html`) with GUI/TUI/answer-file parity tests; install action disabled | Live-ISO integration in the beta after Azure: same answer-file contract, explicit disk choice, destructive confirmation in words. Not an Azure gate, not in the Azure ISO |
| 3 | SSH | **Investigate Rust SSH, then yes; OpenSSH stays as backup; user chooses at install** | `crates/oxidation-ssh` policy prototype (key-only, modern algorithms, port 22 reserved for OpenSSH) plus [ssh-russh-evaluation.md](ssh-russh-evaluation.md); no Rust sshd binds a socket today | Real russh-based server at Stage 1 on an alternate port, installer choice `[ssh] provider = openssh \| rust \| both`, OpenSSH always installed as backup. Port 22 moves only after host-key, authorized-keys, SELinux, and fail-closed tests pass enforcing; OpenSSH removal is Stage 3 and needs its own decision |
| 4 | Init | **Keep systemd** | systemd is host PID 1; `oxidation-init` exists as a prototype | Supersedes the earlier "Rust PID 1 eventually" direction ([decisions.md](decisions.md) #3). `oxidation-init` is frozen as a container/research prototype; no host PID 1 promotion track. Effort goes to systemd units, not replacing systemd |
| 5 | libc | **musl yes, scoped** | Nothing musl-built ships today; Oxidation binaries build against EL10 glibc | musl static builds for Oxidation's own binaries and rescue/installer tools that need no PAM, NSS, or dlopen. glibc stays the system libc: replacing it would break RHEL compatibility, PAM (sudo-rs, sshd), and every EL10 binary. Gate: musl target in CI, binary-size/startup comparison, SELinux labels unchanged |
| 6 | Coreutils | **uutils yes** | `uutils-coreutils` is in the image; GNU coreutils is still the default provider | Provider switch in stages, tree-walking tools last (`cp`, `mv`, `rm`, then `chmod`/`chown`/`df`/`true`), following the Ubuntu oxidization lesson. Gate: scriptlet/POSIX edge-case suite, SELinux contexts, GNU kept as fallback provider (Stage 2) |
| 7 | sudo | **sudo-rs yes** | sudo-rs 0.2.16 built with `pam-login`, shipped side-by-side as `sudo-rs`/`su-rs`/`visudo-rs`; `/usr/bin/sudo` is still the EL10 original | Promotion to `/usr/bin/sudo` after SELinux-enforcing PAM, sudoers-syntax (including wildcard differences), and timestamp/lecture parity tests; C sudo kept as fallback (Stage 2). A broken sudo with no fallback is a lockout, so fallback removal is Stage 3 only |
| 8 | NTP | **Rust NTP yes** | No Rust NTP ships; chrony is not explicitly installed either (base-image time sync only, a known gap in [compliance-cis.md](compliance-cis.md)). `crates/oxidation-ntp` is a config/validation prototype | Statime (formerly ntpd-rs) is the candidate: pin the stable 1.9.x line, do not chase the 2.0 alpha rename. Stage 1 dual-run against chrony comparing offset/dispersion, NTS where available, chrony kept as fallback. Gate: `timedatectl` reports synchronized, no step backwards after boot, metrics exported |
| 9 | Network | **Rust network yes** | NetworkManager is the shipped network stack; `crates/oxidation-net` is a config/validation prototype (renders NetworkManager and systemd-networkd forms from one model, applies nothing) | No credible drop-in Rust NetworkManager replacement exists, so this is our own daemon track: netlink-based, wired server scope first (DHCPv4/v6, static, bond, VLAN, DNS), NetworkManager kept until parity, dead-man rollback timer on every apply so a bad config cannot strand a remote host. Wi-Fi is out of scope for a server image until a Rust supplicant story exists |
| 10 | Kernel | **Rust where upstream offers it; leave the rest** | `kernel/config.fragment` carries `CONFIG_RUST=y`; `kernel/oxidation-hello` module skeleton; shipped kernel is the EL10 base kernel, built without `CONFIG_RUST` | Adopt upstream Rust subsystem/modules/drivers as the base kernel enables them; keep the hello module building in CI as a canary. No kernel rewrite, no out-of-tree Rust driver carrying production traffic, everything else in the kernel is left alone |
| 11 | Boot splash | **Keep Plymouth** | Plymouth with the Oxidation theme ships and is verified rendering in QEMU ([boot-splash.md](boot-splash.md)) | No Rust splash replacement. Work is theme polish and the LUKS-prompt/resolution checklist only |
| 12 | Packaging | **Do not replace RPM/DNF** | RPM-native image, `oxpkg` wrapper, `dnf` in the build | Permanent: `oxpkg` stays an RPM-native wrapper around the image model ([decisions.md](decisions.md) #11). No new package format, no replacement solver, no Rust DNF clone |

## What this does not mean

- Azure does not gain or lose any of these components. If a swap
  cannot be staged without touching the Azure image, it waits.
- "Yes" is not a date. Each item moves stage by stage on its gate,
  and the gate evidence (booted system, SELinux enforcing, fallback
  exercised) is recorded here or in the linked doc before the stage
  is claimed.
- Keeping systemd, Plymouth, RPM/DNF, and glibc is a decision, not a
  failure of the Rust goal: the Rust surface is the services, tools,
  and admin experience Oxidation actually owns.

## Sources for the external candidates

- Statime / ntpd-rs rename and 2.0 alpha status:
  <https://trifectatech.org/blog/new-name-for-ntpd-rs-statime/> and
  <https://github.com/trifectatechfoundation/statime>
- uutils / sudo-rs as distribution defaults, with GNU fallbacks and
  tree-walking tools switched last:
  <https://ubuntu.com/server/docs/reference/other-tools/sudo-rs/>
