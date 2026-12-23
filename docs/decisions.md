# Decisions

Decisions made by Chris on 2026-12-21, with the Azure beta direction
of 2026-12-23 superseding #10 (auto-update) as noted in that row. This file records what was decided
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
| 3 | Init / PID 1 | **Rust PID 1 eventually; systemd now** | systemd is host PID 1 today. `oxidation-init` is the long-term replacement track and must reach parity (cgroups, socket activation, journal, SELinux, watchdog) before it can be promoted. No date is promised. |
| 4 | Shells | **fish interactive, bash for scripts** | fish is the interactive shell experience; bash remains the scripting shell. System scripts and automation must not assume fish, and interactive niceties must not break POSIX/bash tooling. |
| 5 | sudo | **Promote sudo-rs after tests, C fallback kept** | sudo-rs ships for evaluation today and is not `/usr/bin/sudo`. It becomes the default only after parity tests pass (SELinux contexts, scriptlets, edge cases); the C sudo stays available as fallback until then, and as a documented fallback after. |
| 6 | Release channels | **Rolling dev, monthly stable, yearly LTS** | Three channels: a rolling development channel, a monthly stable cut, and a yearly long-term-support cut. This is the intended cadence once releases exist; no channel is published yet (see #16). |
| 7 | Architectures | **x86_64 primary, ARM64 supported** | ARM64 compatibility matters and is a supported target, not an afterthought; x86_64 is where development and testing land first. Features should not be designed x86-only without a recorded reason. |
| 8 | Installer | **GUI + TUI + answer file** | One installer, three front ends: a graphical installer, a terminal UI, and an unattended answer-file mode. The answer file is the contract the other two generate, so all three install the same system. The installer is dry-run only today. |
| 9 | Secure Boot | **Shim first, own keys later** | Boot through the distribution shim path first so installs work on stock Secure Boot firmware; move to Oxidation's own signing keys (UKI/TPM attestation work) only once that path is proven. Current state: a production public certificate exists and a test UKI signed with the production key booted under QEMU/OVMF via shim with the cert in MokList (2026-12-23, unsigned/no-MOK rejected); interactive MokManager enrollment, physical hardware, and a signed shipped artifact remain untested ([secure-boot.md](secure-boot.md)). |
| 10 | Auto-update | **On by default (Azure, 2026-12-23; supersedes opt-in)** | `oxidation-update-stage.timer` stages daily and `oxidation-reboot-window.timer` reboots into the staged deployment in the configured window (default 02:00-04:00 local), gated by shipped `auto_update=true`/`auto_reboot=true` in `/etc/oxidation/update.conf`. Opt out per half in that file or by disabling the timers; a missing/invalid config fails closed and a local image origin (local-ISO install) stages nothing. Health checks are pre/post-stage only: no post-boot watchdog yet, so a deployment that breaks after boot is not auto-rolled-back ([update.md](update.md)). |
| 11 | Packaging | **RPM-native `oxpkg`** | `oxpkg` is RPM-native: an RPM-compatible wrapper around the image model. No new package format and no replacement solver. |
| 12 | Web admin UI | **Rust web UI replaces Cockpit eventually** | Cockpit (with the Oxidation plugin) is the admin UI today. The Rust web UI is the replacement track; Cockpit is dropped only when the Rust UI covers the workflows people actually use. |
| 13 | Kernel | **Custom kernel track** | A long-term track for an Oxidation kernel configuration and Rust kernel work (upstream Rust subsystem, modules, config fragment), on top of the upstream Linux kernel. This is not a kernel rewrite and not a v1 item; today's kernel is the base image's kernel. |
| 14 | Telemetry | **Opt-in only** | No telemetry is collected by default, and none is collected before explicit consent. See the design constraints in [roadmap.md](roadmap.md#telemetry-opt-in-only-decisions-14). No telemetry exists today. |
| 15 | Logo / brand | **Final: hexagon ring, one turquoise segment** | The mark is final: a flat two-tone ring of rust hexagons with exactly one turquoise segment and an empty centre, no gradients. Source of truth is [`brand/BRAND.md`](../brand/BRAND.md). |
| 16 | Public release | **Wait until ready** | No public release announcement until the system actually boots, installs, updates, and rolls back under test. Staging/pre-alpha labelling stays honest until then. |
| 17 | Audience | **Enterprise is the ideal; homelab, VPS, and students are the real first users** | Design standards aim at enterprise use (SELinux enforcing, signed images, staged updates, LTS), but the users who will actually run the early releases are homelabs, VPS operators, and students, so install size, docs, and defaults must work for them first. |
| 18 | Domain / monetization | **Later** | Domain and monetization decisions are deferred. Nothing in the current design should depend on a paid tier, and the Apache-2.0 license (#1) is not conditional on a future business model. |

## How to use this file

- New work should cite the decision it implements (for example "per
  decisions #10, auto-update is on by default with an opt-out").
- Changing a decision means editing this file in the same change that
  changes the behaviour, with the date and the reason. Silent drift between
  this file and the image is a bug.
- "Eventually" rows (#3, #12, #13) are tracks with parity gates, not
  schedules. The gates live in [roadmap.md](roadmap.md).
