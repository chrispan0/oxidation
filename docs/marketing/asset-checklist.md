# Teaser asset checklist

Brand rule for every asset: flat two-tone, no gradients anywhere.
Rust `#C75124`, Verdigris `#2E8B7A`, Charcoal `#0E1514`, Bone
`#F4E9DC`. Hexagon ring logo, one Verdigris segment, empty center.

## Brand assets

- [x] Teaser / social banner, 1280x640: `brand/teaser-banner.svg`
- [ ] Logo lockup, horizontal and stacked, SVG plus PNG on transparent
- [ ] README banner using the same art direction
- [ ] Favicon and avatar crop of the hexagon mark, readable at 32px
- [ ] Colour sheet in the repo so future assets do not drift
- [ ] Terminal theme for recordings: brand colours, large font, no
      personal hostnames, IPs, or usernames on screen

## Screenshots, capture list

Capture at 1600x1000, clean demo data only, name files `01-` through
`08-` in `docs/marketing/screenshots/`.

1. Boot or login screen with Oxidation branding, no AlmaLinux leftovers
   visible.
2. Rust web UI dashboard, the hero shot.
3. Cockpit view, clearly labelled as Cockpit so nobody thinks we wrote
   it.
4. `oxctl` status output in a clean terminal.
5. `oxpkg` doing something real, install or search, readable output.
6. Installer first screen. Only once the GUI installer actually runs end
   to end.
7. Agent or init supervisor status view.
8. The honest limits card, same wording as the README status line.

Rule for every shot: if the leg behind it has not been verified
working, the screenshot does not go out. A pretty screen over a broken
path is how trust dies.

Console caveat, verified 2026-12-21: the current VM console is flooded
with SELinux AVC audit spam in permissive mode. Do not use a raw
console screenshot for a teaser. Use Cockpit or a clean terminal shot
of oxctl status instead, or switch to a fresh tty and verify the
frame before publishing.

## Demo video storyboard, 60 to 90 seconds

Record only after the launch gates pass. One take per beat, captions
burned in, no music with lyrics, Chris voiceover or clean text cards.

- 0:00 to 0:05, hook. Logo, one line on screen: "RHEL compatible. Rust
  where I control it." Voice: "This is Oxidation, the server distro I am
  building."
- 0:05 to 0:15, boot. Fresh VM boots to a branded login. Voice:
  "AlmaLinux 10 bootc base, atomic and immutable by design."
- 0:15 to 0:30, web UI. Dashboard, one real action, result visible.
  Voice: "The management layer is Rust, including this web UI."
- 0:30 to 0:45, CLI. `oxctl` status, then `oxpkg` installing or
  querying something real. Voice: "Same story on the command line. Zero
  unsafe in our Rust code."
- 0:45 to 0:58, installer or update. Install flow or an atomic update
  and rollback, whichever is proven. Voice: "Install it, update it, roll
  it back. That path has to work before I ask you to try it."
- 0:58 to 1:12, honest limits card. Plain text, held long enough to
  read. Voice: "The kernel, glibc, systemd, and OpenSSH are still C. I
  am not going to pretend otherwise."
- 1:12 to 1:25, close. Repo URL on screen. Voice: "It is pre-release,
  building in public. Star it, watch it, and tell me what would make you
  trust it on your hardware."

Cut anything that does not demo cleanly on the day. A 60 second video
with five proven beats beats a 90 second video with one faked one.
