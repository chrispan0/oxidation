# Oxidation OS — Brand Kit

Version 0.1 · 2026-12-20 · Staging

Oxidation is a Rust-first server Linux distribution: RHEL-compatible, atomic,
SELinux enforcing, fast to boot. The brand should feel like well-kept industrial
metal — oxidized copper, machined edges, honest materials — not neon gamer
chrome and not corporate blue.

## Logo

| File | Use |
|---|---|
| `brand/logo.svg` | Primary mark. Hand-authored vector, geometric **O**. Use everywhere it can render. |
| `brand/logo.webp` | Generated raster concept art. Reference / social / hero imagery only; do not ship as the product mark until redrawn as vector. |

### The mark

- A geometric **O** ring with a deliberate break at upper right: the
  update/rollback gap. The system is a closed loop you can always step back
  through.
- Gradient runs **rust orange → verdigris teal**: iron oxide becoming copper
  patina. Oxidation as protection, not decay — the layer that forms is the
  layer that guards what's underneath, like SELinux and atomic images.
- Three rivet nodes on the ring: **stable / staged / rollback** states.
- A diamond core with a dark centre: the Rust core of the userspace.

### Clear space and minimum size

- Clear space on all sides: height of the diamond core (about 19% of mark width).
- Minimum size: 16 px digital (favicon), 6 mm print. Below 32 px, use the
  simplified favicon variant (ring + core only, no rivets, no inner shadow).
- Wordmark lockup: mark left, "Oxidation" in the display face, "OS" in
  Verdigris, baseline aligned to the bottom of the ring. Horizontal lockup is
  default; stacked lockup for square avatars and boot splash.

### Don'ts

- Don't recolour the gradient to a single hue, stretch, rotate, add drop
  shadows, outlines, or bevels.
- Don't place the full-colour mark on Rust, Copper, or Verdigris backgrounds —
  use the Bone or Charcoal mono variant (to be exported from the SVG).
- Don't set the wordmark in a substitute font or letterspace it by hand.
- Don't use `logo.webp` in the installer, boot splash, or docs header.

## Colour palette

| Name | Hex | Role |
|---|---|---|
| Charcoal | `#0E1514` | Primary background, terminal, boot splash |
| Slate | `#1B2422` | Panels, cards on Charcoal |
| Bone | `#F4E9DC` | Primary text on dark, light background |
| Rust | `#C75124` | Primary accent, destructive/warning-adjacent actions |
| Ember | `#E07A3A` | Hover states, highlights, charts series 1 |
| Oxide Brown | `#7A2E14` | Gradient anchor, pressed states |
| Verdigris | `#2E8B7A` | Secondary accent, success, links on dark |
| Patina | `#57C7B2` | Focus rings, active states, charts series 2 |
| Deep Patina | `#1D5C50` | Gradient anchor, success text on light |
| Ash | `#8A9490` | Muted text, borders on dark |

Contrast notes: Bone on Charcoal and Patina on Charcoal pass WCAG AA for body
text. Rust on Charcoal is large-text/UI only. Verdigris on Bone is large-text
only; use Deep Patina for body links on light. Never encode status by colour
alone — pair with icon and label (SELinux denials, update states).

## Typography

Open fonts only, packaged in the image so installer, Cockpit plugin, and docs
match:

| Use | Font | Licence | Notes |
|---|---|---|---|
| Display / wordmark | **Space Grotesk** | OFL 1.1 | Geometric, technical, pairs with the O. Headings and wordmark only. |
| UI / body | **Inter** | OFL 1.1 | Installer, Cockpit plugin, docs body. |
| Mono / terminal / logs | **JetBrains Mono** | OFL 1.1 | Code, `oxctl` output, boot messages. Fallback: DejaVu Sans Mono. |

Scale (web/docs): 12 / 14 / 16 / 20 / 24 / 32 / 44. Body 16, line-height 1.55.
Headings Space Grotesk 600, letter-spacing -0.01em. Mono 13–14 in UI.

## Voice

- Plain, direct, operator-to-operator. Short sentences. Numbers and caveats up
  front.
- Say what will happen before it happens, especially reboots, rollbacks, and
  SELinux denials: "Update staged. Reboot to apply. Rollback stays available
  for 14 days."
- No hype words ("blazing", "revolutionary"), no exclamation marks in system
  UI, no blame in errors. Errors name the cause and the next action.
- Product name is **Oxidation OS** on first mention, **Oxidation** after.
  CLI is `oxctl`, package tool is `oxpkg`, always lowercase mono.
- Canadian spelling in prose (behaviour, licence as noun) is fine; code and
  config keys follow upstream conventions.

## Usage rules

- **Installer:** Charcoal background, mark centred above the wizard card,
  Bone text, Verdigris primary button, Rust only for destructive confirms.
- **Cockpit plugin / web UI:** Slate panels on Charcoal, Patina focus rings,
  Ash borders. Respect `prefers-color-scheme`; light theme is Bone background,
  Charcoal text, Deep Patina links.
- **Docs:** Bone background default, Space Grotesk headings, code blocks
  Charcoal with Bone mono text.
- **Social / avatars:** stacked lockup on Charcoal, mark at 62% of canvas.
- **Merch/print:** mono Bone or Charcoal mark preferred; full gradient only
  on Charcoal or Bone stock.

## Wallpaper spec

- Master: 5120×2880 PNG + SVG source in `brand/wallpaper/`, sRGB.
- Exports: 3840×2160, 2560×1440, 1920×1080, 3440×1440 (ultrawide),
  2732×2048 (tablet), 1170×2532 (phone, mark upper-third).
- Composition: Charcoal field, subtle brushed-metal/patina texture at ≤8%
  opacity, mark lower-right at 18% of width, no text. Safe zone: keep mark
  clear of dock/taskbar edges by 4% of canvas.
- Ship as `oxidation-wallpaper` package, set as default in the first-boot
  wizard, never forced after.

## Boot splash spec

- Plymouth theme `oxidation`: Charcoal `#0E1514` background, centred mark
  (SVG rendered to PNG at build time, 256×256 @1x and 512×512 @2x),
  wordmark below in Space Grotesk.
- Progress: thin Verdigris bar under the wordmark, no spinner. Boot messages
  in JetBrains Mono 13, Ash, bottom-left, only when `quiet` is removed.
- LUKS prompt: Bone text, Patina focus ring, Rust only on failed attempt.
- Must render identically on UEFI framebuffer at 1024×768 minimum; test in
  QEMU at 800×600, 1920×1080, and HiDPI scale 2.
- Fallback: if Plymouth fails, plain Charcoal with Bone mono text — never a
  vendor logo.

## Favicon and icon sizes plan

Generate from `brand/logo.svg` at build time (resvg or inkscape in CI),
committed exports only for the sizes below:

| Size | File | Use |
|---|---|---|
| 16×16 | `favicon-16.png` | Browser tab (simplified variant) |
| 32×32 | `favicon-32.png` | Browser tab retina (simplified variant) |
| 48×48 | `favicon-48.png` | Windows shortcut, docs |
| 180×180 | `apple-touch-icon.png` | iOS home screen, Charcoal background, 20% padding |
| 192×192 | `icon-192.png` | PWA / Cockpit plugin |
| 512×512 | `icon-512.png` | PWA splash, app stores |
| 1024×1024 | `icon-1024.png` | Press kit, social avatar master |
| multi | `favicon.ico` | 16+32+48 bundle for legacy |
| vector | `favicon.svg` | Modern browsers, `prefers-color-scheme` aware |

Simplified variant (≤32 px): ring and diamond core only, gradient flattened
to Rust→Verdigris two-stop, rivets and inner shadow removed, stroke weights
increased 1.5×. Also export mono Bone and mono Charcoal SVGs for print,
etching, and single-colour contexts.

## Asset checklist (next steps)

- [ ] Mono Bone / mono Charcoal SVG variants
- [ ] Simplified favicon SVG + generated PNG/ICO set in CI
- [ ] Wordmark lockups (horizontal, stacked) as SVG
- [ ] Wallpaper masters and exports
- [ ] Plymouth theme package
- [ ] Press kit zip: logos, palette, fonts list, screenshots
