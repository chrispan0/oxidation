# Oxidation OS teaser copy

Status: draft for a pre-release teaser. Nothing here is a launch post.
Do not post the HN or Reddit drafts until the launch gates in
[launch-gates.md](launch-gates.md) pass.

Positioning, one line: **RHEL compatible. Rust where I control it.
Honest about where I do not.**

## Taglines, ranked

1. RHEL compatible. Rust where I control it.
2. A server distro with Rust plastered over the parts that matter.
3. Atomic updates, SELinux by design, and no fake kernel rewrite claims.
4. Built on AlmaLinux 10 bootc. Managed in Rust.
5. The honest Rust server distro. Pre-release, building in public.

Use 1 on the banner, 2 in posts where Chris's voice should come through.

## README banner blurb

Banner: `brand/teaser-banner.svg`, 1280x640, Charcoal `#0E1514`, Bone
text, hexagon ring with one Verdigris `#2E8B7A` segment and an empty
center, Rust `#C75124` accent. Flat two-tone only, no gradients.
Alt text: "Oxidation OS. RHEL compatible. Rust where I control it."

> **Oxidation OS**
>
> RHEL compatible. Rust where I control it.
>
> A server distro built on an AlmaLinux 10 bootc base, with a Rust
> management layer on top: web UI, `oxctl`, `oxpkg`, agent, installer,
> and init supervisor. Atomic and immutable by design, SELinux enforcing
> by design, and written with zero `unsafe` in our Rust code.
>
> Pre-release. No download yet. I am building it in public and I will not
> call it ready until the boot, install, and update path actually prove
> out.

Status line directly under the blurb:

> Status: active development, not for production. The kernel, glibc,
> systemd, and OpenSSH are still C. Anyone telling you their distro is
> all Rust is selling you something.

## X post, teaser only

> Building Oxidation: a RHEL compatible server distro with Rust plastered
> over the parts I actually control. Web UI, CLI, package tooling,
> installer, agent.
>
> Kernel is still C. No fake rewrite claims. No download yet, it has not
> earned one.
>
> github.com/chrispan0/oxidation

Optional follow-up in the same thread:

> Base is AlmaLinux 10 bootc, so atomic and immutable by design, SELinux
> enforcing by design. Current VM is plain ext4 with SELinux permissive,
> so I am not claiming the proof I do not have yet. That is the work in
> front of me.

## LinkedIn post

> I have been building a server distro called Oxidation.
>
> It is RHEL compatible, built on an AlmaLinux 10 bootc base, with the
> management layer written in Rust: the web UI, `oxctl`, `oxpkg`, the
> agent, the installer, and the init supervisor. Zero `unsafe` in our
> Rust code.
>
> What it is not: a Rust kernel. The kernel, glibc, systemd, and OpenSSH
> are still C, and the stock kernel cannot load Rust modules. I would
> rather say that up front than dress it up.
>
> It is pre-release and there is no download yet. Boot image proof, a
> signed release, and Secure Boot are still on my list before I ask
> anyone to run it. For now I am building in public and I would genuinely
> like feedback from people who run RHEL family systems.
>
> github.com/chrispan0/oxidation

## HN draft, for later, do not post yet

Title options:

- Show HN: Oxidation, a RHEL compatible server distro with a Rust
  management layer
- Show HN: I am plastering Rust over a bootc server distro, honestly

Body:

> Hi HN, I am Chris, a student in Ontario building a server distro
> called Oxidation.
>
> The idea is simple. Take an AlmaLinux 10 bootc base for the atomic,
> immutable foundation, keep RHEL compatibility, and write everything I
> actually control in Rust: web UI, `oxctl`, `oxpkg`, agent, installer,
> and an init supervisor. Our Rust code uses zero `unsafe`.
>
> What I am not claiming: this is not a Rust kernel, and it is not
> memory safe end to end. The kernel, glibc, systemd, and OpenSSH are
> still C. The stock kernel cannot load Rust modules. SELinux enforcing
> is the design target, and my current test VM runs permissive on plain
> ext4, so that proof is still ahead of me.
>
> Where it stands: [update test count and what boots, on the day of
> posting]. What is blocking a real release: a proven qcow2 and ISO
> install path, signed images, and Secure Boot from shim to our own keys.
>
> I am posting because I want the hard feedback before I call it usable.
> If you run RHEL family systems, what would you need to see before you
> would try a distro like this on a homelab box?

Posting notes: only after the launch gates pass. Update the test count
and boot status that morning, never reuse stale numbers. Be in the
comments for the first few hours and answer the "why not just use Alma
or Fedora bootc" question head on, because it will be the first one
asked.

## Reddit draft, for later, do not post yet

For r/linux, r/selfhosted, or r/rust. Check each subreddit self-promo
rule first, post to one at a time, and do not crosspost the same text on
the same day.

Title: I am building a RHEL compatible server distro with a Rust
management layer, and I am not going to pretend the kernel is Rust

> Oxidation is my server distro project. AlmaLinux 10 bootc base, atomic
> and immutable by design, SELinux enforcing by design, and the parts I
> control are Rust: web UI, `oxctl`, `oxpkg`, agent, installer, init
> supervisor. Zero `unsafe` in our code.
>
> Honest limits, since this subreddit will find them anyway: kernel,
> glibc, systemd, and OpenSSH are still C. No Rust kernel modules on a
> stock kernel. My current VM is plain ext4 and SELinux permissive, so
> the bootc and enforcing proof is still in front of me. No download yet
> for exactly that reason.
>
> Repo is public if you want to poke at it:
> github.com/chrispan0/oxidation
>
> What I actually want to know: if you run a homelab or a small VPS
> fleet, what breaks your trust in a new distro fastest?
