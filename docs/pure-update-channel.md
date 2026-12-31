# Oxidation Pure: update channels (design, 2026-12-25)

Status: design for the alpha queue. The A/B mechanism itself is
[pure-boot-update.md](pure-boot-update.md) (ed25519-signed
`manifest.txt`, inactive-slot write, `slot.conf` pending/tries,
`mark-good`, bootloader try-count rollback). This page is the
channel policy above that mechanism: what streams exist, who signs
what, how often updates appear, and what the machine does without
being asked. Nothing here is wired into a shipped image yet; the
shipped-image A/B proof (installed disk from the alpha bundle,
stage signed slot B, reboot, mark-good, tampered rejected, bad
slot rollback) is still owed and is not claimed by this page.

## Channels

Three channels, one mechanism. A channel is only a signed pointer
to a bundle; switching channels never changes the trust root.

| Channel | Audience | Contents | Promotion |
|---|---|---|---|
| `alpha` | Chris + invited testers, VM-first | Every integrated bundle that passes the QEMU proof suite | Manual, by Chris |
| `beta` | Public testers (2.0 Bronze) | Alpha bundles that survived one full A/B cycle on the previous beta plus a soak window | Manual, after soak |
| `stable` | Final 2.0 users | Beta bundles with no rollback reports in the soak window | Manual |

Rules:

- A machine follows exactly one channel, recorded in
  `/var/lib/oxidation/update-channel` (persistent var, survives
  rollback; default `beta` once beta exists, `alpha` before that).
  Changing channel is an explicit operator action
  (`oxidation-abupdate channel set <name>`, to be implemented),
  never a side effect of an update.
- Downgrade by channel switch is not offered: if the target
  channel's current bundle is older than the running slot, staging
  refuses and says so. Rollback to the previous slot is the
  downgrade path, and it only ever goes one slot back.
- No channel ever points at an unsigned or partially signed
  bundle. The pointer itself is inside the signed manifest, so a
  compromised mirror can withhold updates but cannot invent one.

## Signing

Two offline keys, as in pure-boot-update.md, never in CI:

1. **Update manifest key (ed25519).** Signs `manifest.txt` over
   every byte before the signature line; payloads are pinned by
   SHA-256 and size. The public key is baked into the installed
   system at `/etc/oxidation/update.pub`. `oxidation-abupdate
   apply` verifies signature and every payload hash/size before
   touching the disk; a tampered bundle or manifest is rejected
   untouched (staged proof, 2026-12-24/25).
2. **Secure Boot key.** Signs bootloader + kernel in the offline
   ceremony with Chris present. Alpha waits on his signing; until
   then alpha bundles are keyless and say so.

Key rotation: a new update public key ships inside a bundle signed
by the old key, is staged to the inactive slot like any payload,
and takes effect on mark-good. If the old key is compromised,
rotation by update is not trustworthy and the answer is reinstall
media signed under the new key; that limit is stated, not papered
over. `oxidation-abupdate keygen` exists for tests/forks only and
must never generate a release key on a networked machine.

Transport is untrusted by design (HTTPS fetch, OCI registry, USB
stick): the manifest signature is the trust. Fetch code therefore
needs no trust decisions, only size caps, timeouts, and
fail-closed parsing.

## Cadence

- `alpha`: as often as integration produces a proof-green bundle;
  no schedule promise.
- `beta`: at most weekly, plus out-of-band for a security fix.
- `stable`: monthly rollup, plus out-of-band security fixes.
  Security fixes are backported to the running stable slot line,
  not delivered as a forced channel jump.
- A channel pointer moves only when the bundle behind it has
  passed the same proof suite the alpha bundle passes (install,
  boot, update, rollback, tamper rejection). Cadence never
  overrides a red proof.

## What the machine does unasked

Carried over from the appliance policy (docs/update.md, Chris
2026-12-23): **background staging on by default, reboot is the
user's choice.**

- A daily check (jittered, persistent across downtime) fetches the
  channel pointer; if a newer signed bundle exists it is verified
  and staged into the inactive slot, and `slot.conf` is flipped to
  `pending=<inactive> tries=3`. Staging never reboots.
- The staged slot boots on the user's next manual reboot,
  whenever they choose it. No forced auto-reboot, ever, on any
  channel. An opt-in reboot window may exist later, shipped
  disabled, exactly as on the appliance.
- Opt out: `auto_update=false` in the update config stops staging.
  (In-guest apply/mark-good/rollback are not yet available to the
  admin account at all: today `oxidation-abupdate apply` runs
  host-side against the disk image or from installer/rescue
  media, and an init-owned staging path is the planned design.)
  A missing or invalid config fails closed (no staging), never
  guesses.
- An already-staged pending slot is never silently superseded by a
  newer bundle; the newer one waits until the pending slot is
  marked good or rolled back.
- After reboot into a pending slot, the health gate (agent
  `/healthz` 200, web `/healthz` 200, no failed services) runs
  `mark-good`. No mark-good inside the try budget means the
  bootloader rolls back to the previous slot with no userspace
  cooperation from the broken slot.

## Fail-closed summary

- Bad signature, bad hash, wrong size, older-than-running bundle,
  unknown channel, invalid config: stage nothing, change nothing,
  report why.
- Power cut before the `slot.conf` flip: old slot boots. After
  the flip: try-count covers it.
- `/var` is never written by staging. `/var` schema migrations
  must be backward-compatible one release, because rollback boots
  old code against new state.
- The running slot is never modified. Manual rollback is flipping
  the default entry back; the old slot stays intact until the
  next update overwrites it.

## Still owed (not claimed)

- Shipped-image proof: installed disk from the alpha bundle path,
  signed update to slot B, reboot + mark-good, tampered bundle
  rejected, bad slot rollback, all on the integrated image rather
  than the staged proof harness.
- Fetch transport (HTTPS/rustls) and the daily staging timer in
  Pure init (the init-owned staging path); today there is no
  in-guest staging for the admin account, and
  `oxidation-abupdate apply` runs host-side against the disk
  image or from installer/rescue media.
- Initrd integrity under Secure Boot (signed UKI vs bootloader
  manifest verification) — decision in pure-boot-update.md.
- Chris's signing ceremony for alpha; until then keyless only.
