# Self-built Rust tools (sudo-rs, starship, zoxide, bottom)

EPEL 10 already provides ripgrep, fd-find, bat, duf, git-delta, helix, lsd
and atuin (installed in the Containerfile). It does **not** provide
sudo-rs, starship, zoxide or bottom - verified missing in the built image
on 2026-12-20 - so those four are compiled from crates.io in the
Containerfile builder stage, against EL10 glibc (rust/cargo 1.97.1 from
AppStream; all four crates need rust <= 1.95).

## What ships

Versions checked on crates.io 2026-12-20 (max stable), pinned as
Containerfile `ARG`s, built with `cargo install --locked` (each crate's
published Cargo.lock) and stripped before copying into the final image:

| Crate | Version | Binary in image | Mode | Stripped size |
|---|---|---|---|---|
| sudo-rs | 0.2.16 | `/usr/bin/sudo-rs`, `/usr/bin/su-rs` | 4755 (setuid root) | 902,536 / 521,608 B |
| sudo-rs | 0.2.16 | `/usr/bin/visudo-rs` | 0755 | 660,840 B |
| starship | 1.28.1 | `/usr/bin/starship` | 0755 | 13,326,368 B |
| zoxide | 0.11.0 | `/usr/bin/zoxide` | 0755 | 1,201,408 B |
| bottom | 0.15.0 | `/usr/bin/btm` | 0755 | 5,293,952 B |

Total added payload: ~21.9 MB (~20.9 MiB) before layer compression.
Measured image size: 1.80 GB (`localhost/oxidation:dev`, before) ->
1.82 GB (`localhost/oxidation:rust-tools`, after). Starship is 61% of the
added bytes; dropping it (or building `--no-default-features`, which
loses the battery/notify modules) is the lever if size ever matters more
than the prompt. Bottom is built with default features (`deploy` =
battery + nvidia + zfs); the nvidia support dlopens NVML at runtime, so
the binary runs fine on machines without an NVIDIA driver.

Build cost, measured 2026-12-20 on the laptop (16 threads): full image
build 9m10s wall including the four `cargo install`s, with the workspace
and final-stage dnf layers cached. The tools live in their own builder
`RUN` layer after the workspace build, so bumping a tool version does not
rebuild Oxidation's own crates, and vice versa.

Build notes:

- `sudo-rs` needs `pam-devel` in the builder (links `libpam.so.0`,
  `libaudit.so.1` at runtime - both already in the final image) and is
  built `--features pam-login` so `sudo-rs -i` uses the `sudo-i` PAM
  service, matching Fedora/RHEL convention. `/etc/pam.d/sudo` and
  `/etc/pam.d/sudo-i` already ship with EL10's sudo package.
- Renamed argv0 works: `sudo-rs`, `su-rs` and `visudo-rs` all report
  `0.2.16` and run (same naming Fedora/Arch packages use). `sudoedit`
  is available as `sudo-rs -e`; no separate `sudoedit-rs` is installed.
- Shell integration is opt-in, not forced on anyone: add
  `starship init fish | source` / `zoxide init fish | source` (or the
  bash equivalents) to your shell config.

## sudo-rs: deliberately NOT /usr/bin/sudo (yet)

`/usr/bin/sudo` remains EL10's original sudo 1.9.17 (rpm-owned, setuid,
SELinux-labelled `sudo_exec_t`). sudo-rs is present for evaluation only.
Do not replace or symlink over `/usr/bin/sudo` until all of these pass on
a booted system with SELinux **enforcing**:

1. **SELinux label/transition.** Files copied from the builder stage get
   a generic label, not `sudo_exec_t`, and sudo-rs has no SELinux
   support of its own (no role/type transition like original sudo's
   `ROLE`/`TYPE` sudoers options). Needs an fcontext rule (or custom
   policy module) plus a test that a confined user transitions as
   intended and no AVCs fire on login, `sudo -i`, and `sudo -u`.
2. **PAM end-to-end.** Password auth, account/session modules, limits
   and faillock behaviour via `sudo`/`sudo-i` services, including a
   wrong-password and an expired-password case. (Container smoke test
   only proved root, no-password invocation: `sudo-rs -n id` and
   `su-rs -c id` succeed, and `visudo-rs -c -f /etc/sudoers` parses the
   shipped sudoers OK. That is not PAM proof.)
3. **sudoers parity.** sudo-rs reads `/etc/sudoers-rs` first if present,
   else `/etc/sudoers`; it intentionally omits some original-sudo
   features (e.g. LDAP sudoers, `sudo -E`, INTERCEPT). Audit any
   sudoers drop-ins we ship against that list before promotion.
4. **Audit/logging.** Confirm authpriv/journal records match what
   Cockpit and our agent expect from original sudo.

Promotion, when the above pass, is a deliberate separate change:
install as `/usr/bin/sudo` (+ `su`, `visudo`), add the SELinux fcontext,
keep the rpm sudo package installed one release as fallback, and note it
in the changelog. Until then `scripts/check-rust-tools.sh` fails if
`/usr/bin/sudo` stops being rpm-owned.

## Updating

1. Check crates.io for the new max stable version and its MSRV
   (`rust_version`); EL10's rust must be >= MSRV.
2. Bump the matching `ARG *_VERSION` in the Containerfile builder stage.
3. Rebuild (`scripts/build-image.sh`) and run
   `scripts/check-rust-tools.sh <image>`.
4. For sudo-rs bumps, re-read the upstream changelog for sudoers/PAM
   behaviour changes before shipping - it is a setuid binary.
