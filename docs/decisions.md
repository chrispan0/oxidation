# Decisions

Decisions made by Chris on 2026-12-21, with Azure beta direction and
later 2026-12-23 overrides superseding #3/#8/#10/#14 as noted there.
The 2026-12-23 Rust-swap decisions are recorded in
[rust-swaps.md](rust-swaps.md) and summarised in #19 below. This file records what was decided
and what it does and does not mean yet. A decision here is direction, not a
claim that the work has shipped: where a row says "eventually", "after
tests", or "later", the current state is the one named in the same row and
in the [README](../README.md). The earlier open-question list this file
used to hold (RPM format, PID 1, base, Cockpit vs Rust UI,
license/support/cadence) is superseded by the table below.

Immutable rootfs (image-mode `/usr`, merged `/etc`, persistent `/var`) was
approved earlier and stands.

## The decisions

| # | Area | Decision | What it means / current state |
|---|---|---|---|
| 1 | License | **Apache-2.0** | Full text in [`LICENSE`](../LICENSE); workspace `Cargo.toml` declares `license = "Apache-2.0"` and every crate inherits it. Upstream base components keep their own licenses. |
| 2 | Base and layer | **RHEL-compatible base + Rust layer** | Oxidation is a Rust-first layer on an EL10-family bootc base (AlmaLinux 10 today), aiming for RHEL compatibility. Not a RHEL rebuild, not RHEL-certified, and not a from-scratch distro. |
| 3 | Init / PID 1 | **Keep systemd (Chris, 2026-12-23)** | Supersedes "Rust PID 1 eventually". systemd is and stays host PID 1; `oxidation-init` is frozen as a container/research prototype with no host promotion track. See [rust-swaps.md](rust-swaps.md) #4. |
| 4 | Shells | **fish interactive, bash for scripts** | fish is the interactive shell experience; bash remains the scripting shell. System scripts and automation must not assume fish, and interactive niceties must not break POSIX/bash tooling. |
| 5 | sudo | **Promote sudo-rs after tests, C fallback kept** | sudo-rs ships for evaluation today and is not `/usr/bin/sudo`. It becomes the default only after parity tests pass (SELinux contexts, scriptlets, edge cases); the C sudo stays available as fallback until then, and as a documented fallback after. |
| 6 | Release channels | **Rolling dev, monthly stable, yearly LTS** | Three channels: a rolling development channel, a monthly stable cut, and a yearly long-term-support cut. This is the intended cadence once releases exist; no channel is published yet (see #16). |
| 7 | Architectures | **x86_64 primary, ARM64 supported** | ARM64 compatibility matters and is a supported target, not an afterthought; x86_64 is where development and testing land first. Features should not be designed x86-only without a recorded reason. |
| 8 | Installer | **GUI + TUI + answer file; GUI held to next beta** | One installer, three front ends sharing one core. Chris, 2026-12-23: the GUI front end is held until the next beta and is not an Azure gate; Azure uses the existing interactive/TUI/answer-file paths. The installer is dry-run only today. |
| 9 | Secure Boot | **Shim first, own keys later** | Boot through the distribution shim path first so installs work on stock Secure Boot firmware; move to Oxidation's own signing keys (UKI/TPM attestation work) only once that path is proven. Current state: a production public certificate exists and a test UKI signed with the production key booted under QEMU/OVMF via shim with the cert in MokList (2026-12-23, unsigned/no-MOK rejected); interactive MokManager enrollment, physical hardware, and a signed shipped artifact remain untested ([secure-boot.md](secure-boot.md)). |
| 10 | Auto-update | **Background staging, reboot user-chosen (Chris, 2026-12-23)** | `oxidation-update-stage.timer` stages daily (shipped `auto_update=true`); reboot is never forced: shipped `auto_reboot=false`, reboot-window timer disabled, staged deployment applies on the user's next reboot. Windowed auto-reboot is opt-in (config true plus enabling the timer). Missing/invalid config fails closed; local image origin stages nothing. Health checks pre/post-stage only, no post-boot watchdog ([update.md](update.md)). |
| 11 | Packaging | **RPM-native `oxpkg`** | `oxpkg` is RPM-native: an RPM-compatible wrapper around the image model. No new package format and no replacement solver. |
| 12 | Web admin UI | **Rust web UI replaces Cockpit eventually** | Cockpit (with the Oxidation plugin) is the admin UI today. The Rust web UI is the replacement track; Cockpit is dropped only when the Rust UI covers the workflows people actually use. |
| 13 | Kernel | **Custom kernel track** | A long-term track for an Oxidation kernel configuration and Rust kernel work (upstream Rust subsystem, modules, config fragment), on top of the upstream Linux kernel. This is not a kernel rewrite and not a v1 item; today's kernel is the base image's kernel. |
| 14 | Telemetry | **Ask during install, default no; no feedback form** | Installer asks (interactive prompt + answer-file `[telemetry] enabled=false`), explains the aggregate payload and turn-off (`oxidation-telemetry opt-out`). Yes records consent only: no default endpoint, nothing sent until `oxidation-telemetry opt-in --endpoint ...`. No feedback form is shipped or planned as a substitute. See [telemetry.md](telemetry.md). |
| 15 | Logo / brand | **Final: hexagon ring, one turquoise segment** | The mark is final: a flat two-tone ring of rust hexagons with exactly one turquoise segment and an empty centre, no gradients. Source of truth is [`brand/BRAND.md`](../brand/BRAND.md). |
| 16 | Public release | **Wait until ready** | No public release announcement until the system actually boots, installs, updates, and rolls back under test. Staging/pre-alpha labelling stays honest until then. |
| 17 | Audience | **Enterprise is the ideal; homelab, VPS, and students are the real first users** | Design standards aim at enterprise use (SELinux enforcing, signed images, staged updates, LTS), but the users who will actually run the early releases are homelabs, VPS operators, and students, so install size, docs, and defaults must work for them first. |
| 18 | Domain / monetization | **Later** | Domain and monetization decisions are deferred. Nothing in the current design should depend on a paid tier, and the Apache-2.0 license (#1) is not conditional on a future business model. |

| 19 | Rust swaps | **Twelve decisions, staged, Azure frozen** | Rust UI over Cockpit, GUI installer next beta (held from Azure), Rust SSH opt-in with OpenSSH backup and installer choice, keep systemd, musl for Oxidation binaries only, uutils, sudo-rs, Rust NTP (Statime), Rust network daemon track, kernel Rust only where upstream offers it, keep Plymouth, never replace RPM/DNF. Full table, staging model, and gates in [rust-swaps.md](rust-swaps.md). |

## How to use this file

- New work should cite the decision it implements (for example "per
  decisions #10, staging is automatic and reboot is user-chosen").
- Changing a decision means editing this file in the same change that
  changes the behaviour, with the date and the reason. Silent drift between
  this file and the image is a bug.
- "Eventually" rows (#12, #13) and the staged rows in #19 are tracks with parity gates, not
  schedules. The gates live in [roadmap.md](roadmap.md).
