# End-of-life and supported versions

**DRAFT - awaiting Chris approval. Not in effect. No supported release of
Oxidation OS exists.** Everything below is a proposal. The current
position is in [SECURITY.md](../SECURITY.md) and
[SUPPORT.md](../SUPPORT.md).

## Upstream dates this depends on

Oxidation builds on AlmaLinux 10 bootc, pinned by digest
([base-image.md](base-image.md)). From the
[AlmaLinux release notes](https://wiki.almalinux.org/release-notes/),
checked 2026-12-22:

| AlmaLinux 10 | Date |
|---|---|
| Active support | until 31 May 2030 |
| Security support | until 31 May 2035 |
| Each minor release | EOL when the next minor is released |

Re-check these before approving and before each major release.

## Terms (proposal)

- **Major stream:** all `vX.*` releases, built on one AlmaLinux major.
- **Minor stream:** all `vX.Y.*` releases.
- **Supported:** receives security rebuilds and advisories. It is not a
  service-level agreement. Reporting targets in SECURITY.md remain
  targets.

## Proposed policy

### Before 1.0

Best effort, no support promise, no EOL dates. Any release may be
replaced without a fix for the previous one.

### From the first stable release

- Only the **latest minor stream** is supported (single maintainer).
- Security fixes ship in the latest minor stream.
- The previous minor gets **no grace window** until the publish gate
  supports backports (see below); after that, a 90-day window for
  critical and high security fixes only, best effort, is proposed.
- A major stream reaches EOL **no later than** the security EOL of its
  AlmaLinux base (31 May 2035 for AlmaLinux 10). Oxidation may end it
  earlier with notice. Past 31 May 2030 upstream is security-only, so
  Oxidation can promise no more than security rebuilds after that date.
- A digest pin to an older AlmaLinux minor does not extend its support.
  Staying current means rebuilding on the newer minor.
- Major stream EOL is announced **at least 6 months** ahead, in the
  repository and in the release notes.

**The grace window cannot be delivered with today's pipeline.** The
publish gate refuses commits that are not reachable from `main`, so a
patch from a release branch cannot be published. It also moves `latest`
on every stable tag, so publishing `v1.0.1` after `v1.1.0` would point
`latest` at the older minor. Approving a grace window means changing
`scripts/publish-gate-check.sh` first; otherwise choose no window.

### What EOL means

- No more security rebuilds or new images for that stream.
- No more advisories for it. The final advisory says so.
- Tags and digests stay pullable but **unsupported** (proposal). A
  compromised or dangerous image may still be removed.
- Installed hosts keep running and receive nothing new. A mutable tag a
  host tracks stops moving.

### Upgrade and rollback

The intended path is `bootc upgrade` within a tag, or `bootc switch` to
the supported tag, then reboot. `bootc rollback` queues the previous
deployment for the next reboot.

**None of this has been tested on a booted Oxidation host.** Rollback is
limited to the previous deployment, does not undo changes to `/var`, and
may not undo changes an application made to its own data. Rolling back
to an EOL image returns the host to an unsupported state. Upgrades across
major streams are not promised.

### Exceptions

Extensions or early EOL (for example, loss of the maintainer or an
upstream change) are decided by the key owner, published in the
repository with the reason and new date, and never applied silently.

## Decisions for Chris

Approve all defaults, or amend by number.

| # | Decision | Recommended default |
|---|---|---|
| 1 | Support before 1.0 | None; best effort |
| 2 | Supported streams from 1.0 | Latest minor only |
| 3 | Previous-minor grace window | **None until the publish gate supports backports**, then 90 days |
| 4 | Major stream EOL ceiling | AlmaLinux security EOL (2035-05-31 for base 10) |
| 5 | EOL notice for a major stream | At least 6 months |
| 6 | Tags and images after EOL | Stay pullable, marked unsupported |
| 7 | Cross-major upgrade promise | None until tested |
| 8 | Who grants exceptions | Key owner, published with reason |

Approval: not given.
