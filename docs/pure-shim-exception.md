# Oxidation Pure: the shim C exception

Pure is a fully Rust userspace on a Linux kernel. There is
exactly one planned C binary in the boot path, and this page is
its exception record. If it is not listed here, it does not ship.

## The exception

**shim** (`shimx64.efi`, plus `MokManager.efi`): the small UEFI
first-stage bootloader signed by the Microsoft UEFI CA, so stock
Secure Boot firmware will run it. It verifies and chain-loads
the next stage (Oxidation's Rust bootloader/UKI, signed with
the Oxidation key enrolled via MOK) and carries the revocation
(SBAT) metadata.

Why it cannot be Rust: the value of shim is not its code, it is
Microsoft's signature over that code. A Rust rewrite would be a
different binary with no signature stock firmware trusts;
getting a new first-stage signed means the Microsoft shim
review/signing process, which is a multi-month external
dependency with its own audit requirements. Rewriting shim in
Rust and shipping it unsigned, or asking every user to disable
Secure Boot or enroll a custom PK, would make Pure less secure
and less installable for zero user benefit. So: upstream shim,
unmodified, as a named exception — the same posture every
mainstream distro takes.

## Scope limits (the exception is narrow on purpose)

- Only `shimx64.efi` + `MokManager.efi` from a pinned upstream
  shim release, hashes recorded in the release manifest. No
  local patches; a patched shim is a new exception decision.
- GRUB is **not** covered by this exception. The appliance used
  GRUB; Pure's bootloader is Rust (`oxidation-boot`/UKI track).
  If GRUB is ever proposed for Pure, it needs its own decision,
  and the default answer is no.
- Nothing else in userspace inherits this exception: no iwd
  (docs/pure-wifi-wpa2.md), no wpa_supplicant, no C shell
  (docs/pure-shell-brush.md), no C init. Kernel and musl/ring
  boundaries are inventoried separately in pure-libc.md; they
  are not "exceptions" granted by this page.
- Fleets that enroll their own PK/KEK/db do not need shim at
  all; the installer must support the no-shim path (UKI signed
  directly into `db`) so the exception is a compatibility
  bridge, not a permanent dependency for controlled hardware.

## Trust and update rules

- Shim version + sha256 pinned per release; SBAT level checked
  against known revocations before shipping (a revoked shim
  that firmware refuses is a bricked install).
- MOK enrollment is an explicit operator action with the
  Oxidation key fingerprint shown through an independent
  channel; first-boot automation must never silently enroll.
- Shim updates ride the normal signed-artifact pipeline and
  are called out in release notes as the C exception updating,
  so the exception stays visible instead of becoming furniture.

## Exit criteria

Revisit if/when: (a) Oxidation submits its own shim through
Microsoft signing (then the binary is still C, but ours —
exception narrows to "first stage is C by ecosystem design");
(b) a Rust first-stage gains a Microsoft signature path; or
(c) Pure drops stock-firmware Secure Boot support as a goal
(Chris decision, would be recorded here). Until then the honest
claim is: "Rust userspace; boot chain is Microsoft-signed shim
(C, upstream, unmodified) into a Rust bootloader/UKI."
