# End-of-life and supported versions

**Approved by Chris on 2026-12-22.** The Azure releases (`v1.0.0`,
`v1.1.0`) are betas, not stable releases, so no supported stream and
no two-year clock has started yet. The clock starts at the first
public stable release of a minor stream.
[SECURITY.md](../SECURITY.md) lists supported streams and their EOL dates.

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

Re-check these dates before each major release.

## Terms

- **Major stream:** all `vX.*` releases, built on one AlmaLinux major.
- **Minor stream:** all `vX.Y.*` releases.
- **Supported:** receives security rebuilds and advisories. It is not a
  service-level agreement. Reporting targets in SECURITY.md remain
  targets.

## Support policy

### Before 1.0

Best effort, no support promise, no EOL dates. Any release may be
replaced without a fix for the previous one.

### From the first stable release

- Each stable minor stream (`vX.Y.*`) receives security rebuilds and
  advisories for **two years from its first public stable release**.
  Patch releases do not reset the clock. A newer minor does not end
  support for an older stream within its window.
- A major stream reaches EOL no later than the security EOL of its
  AlmaLinux base (31 May 2035 for AlmaLinux 10). That ceiling can shorten
  a minor stream's window. Past 31 May 2030, AlmaLinux 10 is in
  security-only support. A digest pin to a superseded AlmaLinux minor
  does not extend upstream support. Supported Oxidation streams must
  rebuild on a supported AlmaLinux minor.
- Record each stream's EOL date in [SECURITY.md](../SECURITY.md) before
  announcing it. Announce major stream EOL at least six months ahead
  in the repository and release notes.

### Pipeline readiness

The two-year windows can overlap. The previous proposal's latest-minor
restriction and 90-day grace window are superseded. The current
`scripts/publish-gate-check.sh` requires tagged commits to be reachable
from `origin/main`, which blocks an unmerged release-branch backport.
Every stable tag also moves `latest`, so an older-stream patch can
repoint it. Before opening a second supported stream, prove that a
backport can publish to its own stream while leaving `latest` on the
newest stream.

### What EOL means

- No more security rebuilds or new images for that stream.
- No more advisories for it. The final advisory says so.
- Tags and digests stay pullable but **unsupported**. A
  compromised or dangerous image may still be removed.
- Installed hosts keep running and receive nothing new. A mutable tag a
  host tracks stops moving.

### Upgrade and rollback

The intended path is `bootc upgrade` within a tag, or `bootc switch` to
the supported tag, then reboot. With auto-updates on by default, a host
following a supported moving tag stages security rebuilds daily and
applies on the user's next reboot (reboot is user-chosen; windowed
auto-reboot is opt-in); a host that
opted out, follows a digest/exact tag, or has a local image origin
receives nothing automatically and must update manually. At EOL the
tag stops moving, so auto-update hosts silently stop receiving fixes:
moving to a supported stream is an operator action (`bootc switch`),
announced at least six months ahead as above. `bootc rollback` queues
the previous deployment for the next reboot.

**The signed release path for this has not been tested.** An unsigned
local KVM lab proved upgrade and rollback on older commits
([scope](release-gates.md#local-upgrade-and-rollback-proof)); that does
not prove an EOL-stream switch from a published image. Rollback is
limited to the previous deployment, does not undo changes to `/var`, and
may not undo changes an application made to its own data. Rolling back
to an EOL image returns the host to an unsupported state. Upgrades across
major streams are not promised.

### Exceptions

Extensions or early EOL (for example, loss of the maintainer or an
upstream change) are decided by the key owner, published in the
repository with the reason and new date, and never applied silently.
