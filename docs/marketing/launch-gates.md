# Advertising launch gates

Chris's rule: teaser prep now, popularity push only once usable, wait
to release until everything is ready. These gates say what "ready"
means in public. The exact technical blockers behind Gate B are
tracked in [../release-gates.md](../release-gates.md).

## Gate A, before any teaser post goes out

- [ ] README status line is accurate that day, including test count if
      quoted.
- [ ] No download link, badge, or button points at something that does
      not work.
- [ ] Apache-2.0 license file present and correct.
- [ ] Security policy and a private reporting route in the repo.
- [ ] Issue templates live, so teaser traffic lands somewhere useful.
- [ ] Banner and social preview use the final logo, flat two-tone, no
      gradients.
- [ ] Someone who is not Chris reads the teaser copy once for claims we
      cannot back.

## Gate B, before calling it usable or offering a download

- [ ] qcow2 image boots clean from a fresh download, verified by someone
      other than the build machine.
- [ ] ISO installer works end to end, GUI and TUI, plus answer file if
      we claim it.
- [ ] Atomic update and rollback demonstrated on the real bootc path,
      not the plain ext4 VM.
- [ ] SELinux enforcing proven on the shipped image, with denials
      checked, not just set.
- [ ] GHCR image and Docker Hub mirror published at the same digest,
      signed in both registries, verification steps documented.
- [ ] Secure Boot path proven, shim through to our own keys, on real or
      virtual firmware with Secure Boot on.
- [ ] Telemetry is opt-in with a real endpoint and a plain explanation,
      or every mention of it comes out.
- [ ] Install docs a stranger can follow without asking Chris a
      question.
- [ ] Known limits page published, same honest list as the README.

## Gate C, before the popularity push

- [ ] Demo video recorded from the shipped image, every beat verified.
- [ ] HN and Reddit drafts updated with same-day numbers and boot
      status.
- [ ] Chris has a free half day to answer comments. Do not post and go
      to class.
- [ ] No feedback form (Chris, 2026-12-23); replies in the launch
      thread / pinned issue only.
- [ ] A pinned issue or discussion for "what would make you try this" so
      answers do not scatter.

## Claims to avoid

| Do not say | Say instead |
|---|---|
| A Rust operating system, or fully Rust | A RHEL compatible distro with a Rust management layer |
| Rust kernel, or kernel rewritten in Rust | Kernel is still C, replacement path documented |
| Memory safe end to end | Zero `unsafe` in our Rust code |
| Production ready, enterprise ready | Pre-release, not for production yet |
| Drop-in RHEL replacement | RHEL compatible, and here is what that covers |
| SELinux enforcing, as a current fact | SELinux enforcing by design, proof in progress |
| Atomic and immutable, as a proven fact today | Atomic and immutable by design on a bootc base |
| Secure Boot ready | Secure Boot is a launch gate, not done yet |
| Faster than Alma, RHEL, or anything else | No speed claim until there is a benchmark to show |
| Anything implying Red Hat or AlmaLinux approval | Built on an AlmaLinux 10 bootc base, not affiliated with Red Hat or AlmaLinux |
| Download it today, while Gate B is open | No download yet, it has not earned one |
| Zero vulnerabilities, unhackable, secure by default as a blanket claim | Here is the security model, here is how to report a problem |

One more rule that covers the rest: if a claim needs the words
"basically" or "essentially" to be true, it does not go in the copy.
