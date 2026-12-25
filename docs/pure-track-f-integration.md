# Track F integration notes (staging, delete on landing)

Base: `main` at `c8e6ada`. These commits stage on top; nothing
here is pushed and `main` is untouched by this track. Landing
is the integration queue's call, small signed commits, same
order as staged:

1. `feat(wpa): Rust WPA2-PSK supplicant...` — new crate
   `crates/oxidation-wpa`. Workspace `members = ["crates/*"]`
   picks it up with no root Cargo.toml change. Verified in
   staging with a harness mirroring workspace lints:
   `cargo test -p oxidation-wpa` 18/18, clippy clean,
   `oxidation-wpa probe` in a wired VM reports no wireless
   device (expected), `selftest` passes.
2. `docs(pure): WPA2 supplicant design and gates` —
   `docs/pure-wifi-wpa2.md`. On landing, also: replace the
   Wi-Fi gap section in `docs/pure-network-ssh.md` with a
   pointer here (iwd option closed by Chris decision), update
   the WiFi row in the `docs/pure.md` inventory to
   "oxidation-wpa alpha: handshake+codec done, transport/AP
   proof pending", and add a docs/README.md map row.
3. `feat(shell): brush as /bin/sh packaging + conformance` —
   `docs/pure-shell-brush.md`, `packaging/brush/build-brush.sh`,
   `scripts/brush-sh-conformance.sh`. On landing, also: close
   the `/bin/sh` decision in `docs/pure-libc.md`, update the
   Shell row in `docs/pure.md`. Rootfs wiring (symlink,
   /etc/shells) is the rootfs builder track's change; the
   brush version pin must be recorded when actually built —
   deliberately not asserted in staging.
4. `docs(pure): Intel firmware bundle, shim exception, SELinux
   gates` — three docs + firmware bundle script. On landing,
   also: Firmware and SELinux rows in `docs/pure.md`
   inventory, docs/README.md map rows.

Known gaps carried, not hidden: WPA transport
(AF_NETLINK/AF_PACKET via the existing `nix` pin) and AP/hwsim
proof; brush binary not built in staging (no pin asserted,
conformance script sanity-run against host `/bin/sh` only);
firmware bundle script fixture-tested only (no real
linux-firmware checkout, no bundle published); SELinux policy
itself not written (gate contract only); shim hashes not
pinned (no release artifact yet).

Delete this file in the landing commit that completes the
inventory/index updates above.
