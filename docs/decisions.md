# Decisions

Decisions made by Chris on 2026-12-21, with Azure beta direction and
later 2026-12-23 overrides superseding #8/#10/#14 as noted there. This file records what was decided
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
| 8 | Installer | **GUI + TUI + answer file; GUI held to next beta** | One installer, three front ends sharing one core. Chris, 2026-12-23: the GUI front end is held until the next beta and is not an Azure gate; Azure uses the existing interactive/TUI/answer-file paths. The installer is dry-run only today. |
| 9 | Secure Boot | **Shim first, own keys later** | Boot through the distribution shim path first so installs work on stock Secure Boot firmware; move to Oxidation's own signing keys (UKI/TPM attestation work) only once that path is proven. Current state: a production public certificate exists and a test UKI signed with the production key booted under QEMU/OVMF via shim with the cert in MokList (2026-12-23, unsigned/no-MOK rejected); interactive MokManager enrollment, physical hardware, and a signed shipped artifact remain untested ([secure-boot.md](secure-boot.md)). |
| 10 | Auto-update | **Background staging, reboot user-chosen (Chris, 2026-12-23)** | `oxidation-update-stage.timer` stages daily (shipped `auto_update=true`); reboot is never forced: shipped `auto_reboot=false`, reboot-window timer disabled, staged deployment applies on the user's next reboot. Windowed auto-reboot is opt-in (config true plus enabling the timer). Missing/invalid config fails closed; local image origin stages nothing. Health checks pre/post-stage only, no post-boot watchdog ([update.md](update.md)). |
| 11 | Packaging | **RPM-native `oxpkg`; `oxpkg extra` for Pure extra tools (Chris, 2026-12-25)** | The appliance image stays RPM-native: `oxpkg` wraps rpm/dnf around the image model, no replacement solver. Superseding the earlier no-second-package-manager line for Pure only: `oxpkg extra` is a signed extra-tools package manager (Ed25519 index/manifests, content-addressed store, generation rollback, unsigned refused) that never touches the OS rootfs. See [oxpkg-extra.md](oxpkg-extra.md). |
| 12 | Web admin UI | **Rust web UI replaces Cockpit eventually** | Cockpit (with the Oxidation plugin) is the admin UI today. The Rust web UI is the replacement track; Cockpit is dropped only when the Rust UI covers the workflows people actually use. |
| 13 | Kernel | **Custom kernel track** | A long-term track for an Oxidation kernel configuration and Rust kernel work (upstream Rust subsystem, modules, config fragment), on top of the upstream Linux kernel. This is not a kernel rewrite and not a v1 item; today's kernel is the base image's kernel. |
| 14 | Telemetry | **Ask during install, default no; no feedback form** | Installer asks (interactive prompt + answer-file `[telemetry] enabled=false`), explains the aggregate payload and turn-off (`oxidation-telemetry opt-out`). Yes is the opt-in: installed system gets an enabled config for `https://telemetry.oxidation.me` and the shipped weekly timer sends; no writes a disabled config and nothing is ever sent. Manual `opt-in --endpoint ...` can choose another receiver. No feedback form is shipped or planned as a substitute. See [telemetry.md](telemetry.md). |
| 15 | Logo / brand | **Final: hexagon ring, one turquoise segment** | The mark is final: a flat two-tone ring of rust hexagons with exactly one turquoise segment and an empty centre, no gradients. Source of truth is [`brand/BRAND.md`](../brand/BRAND.md). |
| 16 | Public release | **Wait until ready** | No public release announcement until the system actually boots, installs, updates, and rolls back under test. Staging/pre-alpha labelling stays honest until then. |
| 17 | Audience | **Enterprise is the ideal; homelab, VPS, and students are the real first users** | Design standards aim at enterprise use (SELinux enforcing, signed images, staged updates, LTS), but the users who will actually run the early releases are homelabs, VPS operators, and students, so install size, docs, and defaults must work for them first. |
| 18 | Domain / monetization | **Later** | Domain and monetization decisions are deferred. Nothing in the current design should depend on a paid tier, and the Apache-2.0 license (#1) is not conditional on a future business model. |
| 19 | Backup scope | **User files only (Chris, 2026-12-25)** | Pure backup covers user files; no root-privilege path is added for whole-`/var` snapshots. Whole-system state is recovered by reinstall plus user-file restore, not by a privileged backup agent. |
| 20 | Outreach platform | **No Reddit; try Hacker News, dev.to, Lobsters (Chris, 2026-12-25)** | No further Reddit posting. Future launch outreach targets Hacker News, dev.to, or Lobsters instead, and still needs exact-text approval per platform before anything is posted. |
| 21 | Hardware testing | **Laptop or ptasvr (Chris, 2026-12-25)** | Bare-metal, Ventoy, and real Wi-Fi testing happens on Chris's laptop or ptasvr, laptop first where home services would be at risk. Simulated-air and QEMU proofs do not substitute for this. |
| 22 | Branch protection | **Protect `main` (Chris, 2026-12-25)** | A GitHub ruleset on `main` requires signed commits and the CI, fuzz, and security hard-gate checks, and blocks force pushes and deletion. Chris (`chrispan0`) is the bypass actor so the signed trunk-based flow and emergency fixes still work. See [ci.md](ci.md). |

## How to use this file

- New work should cite the decision it implements (for example "per
  decisions #10, staging is automatic and reboot is user-chosen").
- Changing a decision means editing this file in the same change that
  changes the behaviour, with the date and the reason. Silent drift between
  this file and the image is a bug.
- "Eventually" rows (#3, #12, #13) are tracks with parity gates, not
  schedules. The gates live in [roadmap.md](roadmap.md).
