# Oxidation OS — Brand Kit

Version 0.3 · 2026-12-20 · Staging

Oxidation is a Rust-first server Linux distribution: RHEL-compatible, atomic,
SELinux enforcing, fast to boot. The brand should feel like well-kept industrial
metal — oxidized copper, machined edges, honest materials — not neon gamer
chrome and not corporate blue.

## Two-tone rule

**Flat two-tone only. No gradients anywhere** — not in the logo, installer,
Cockpit plugin, docs, wallpaper, boot splash, social, or merch.

- The mark is exactly two colours: **Rust `#C75124`** hexagonal segments + one **Turquoise/Verdigris
  `#2E8B7A`** segment, empty center, on **Charcoal `#0E1514`** (or reversed on Bone).
- No gradient fills, gradient text, glows, drop shadows, bevels, or
  photographic textures in brand assets.
- Why: two flat colours reproduce identically at favicon size, in one-colour
  print, embroidery, etching, stickers, and terminal. Marketing stays simple
  and recognizable.
- Tints/shades are not new brand colours. For UI hierarchy use Bone/Charcoal
  at reduced opacity for muted text and borders; never introduce a third hue.

## Logo

| File | Use |
|---|---|
| `brand/logo.svg` | Primary mark. Hand-authored flat vector, geometric **O**. Use everywhere it can render. |
| `brand/logo.webp` | Generated raster version of the simple two-tone mark. Social / hero / reference imagery. |

### The mark

- A geometric **O** ring of eight flat hexagonal segments in Rust: modular
  packages/images forming one closed, atomic system.
- Exactly one hexagon, upper right, in flat Turquoise/Verdigris: the staged
  update / patina layer, the one segment that changes while the ring holds.
- Empty center. No diamond, square, rivets, inner shadow, or gradient.

### Clear space and minimum size

- Clear space on all sides: width of one hexagonal segment (about 25% of mark width).
- Minimum size: 16 px digital (favicon), 6 mm print. The mark is already
  simple enough to use unchanged at favicon size.
- Wordmark lockup: mark left, "Oxidation" in the display face, "OS" in
  Verdigris, baseline aligned to the bottom of the ring. Horizontal lockup is
  default; stacked lockup for square avatars and boot splash.
- Mono variants: all-Bone on Charcoal, or all-Charcoal on Bone, for
  single-colour print, etching, and embroidery.

### Don'ts

- Don't add gradients, shadows, outlines, bevels, or a third colour.
- Don't recolour Rust or Verdigris, stretch, or rotate the mark.
- Don't place the two-tone mark on Rust or Verdigris backgrounds — use the
  Bone or Charcoal mono variant.
- Don't set the wordmark in a substitute font or letterspace it by hand.

## Colour palette

Four colours total. That is the whole palette.

| Name | Hex | Role |
|---|---|---|
| Charcoal | `#0E1514` | Primary background, terminal, boot splash, text on light |
| Bone | `#F4E9DC` | Primary text on dark, light background |
| Rust | `#C75124` | Logo ring, primary accent, destructive/warning-adjacent actions |
| Verdigris (Turquoise) | `#2E8B7A` | Logo turquoise segment, secondary accent, success, links, focus |

Contrast notes: Bone on Charcoal passes WCAG AA for body text. Rust and
Verdigris on Charcoal are large-text/UI only. On Bone, use Charcoal for body
text and Verdigris/Rust for large text and UI accents only. Never encode
status by colour alone — pair with icon and label (SELinux denials, update
states). Muted text and borders: Bone or Charcoal at reduced opacity, flat.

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
  Flat colours only.
- **Cockpit plugin / web UI:** Charcoal panels, Bone text, Verdigris focus
  rings. Respect `prefers-color-scheme`; light theme is Bone background,
  Charcoal text. No gradients in either theme.
- **Docs:** Bone background default, Space Grotesk headings, code blocks
  Charcoal with Bone mono text.
- **Social / avatars:** stacked lockup on Charcoal, mark at 62% of canvas.
- **Merch/print:** two-tone mark as-is, or mono Bone/Charcoal. Two screens
  maximum for screen printing — that is the point of the two-tone rule.

## Wallpaper spec

- Master: 5120×2880 PNG + SVG source in `brand/wallpaper/`, sRGB.
- Exports: 3840×2160, 2560×1440, 1920×1080, 3440×1440 (ultrawide),
  2732×2048 (tablet), 1170×2532 (phone, mark upper-third).
- Composition: flat Charcoal field, mark lower-right at 18% of width, no
  text, no texture, no gradient. Safe zone: keep mark clear of dock/taskbar
  edges by 4% of canvas.
- Ship as `oxidation-wallpaper` package, set as default in the first-boot
  wizard, never forced after.

## Boot splash spec

- Plymouth theme `oxidation`: flat Charcoal `#0E1514` background, centred
  mark (SVG rendered to PNG at build time, 256×256 @1x and 512×512 @2x),
  wordmark below in Space Grotesk.
- Progress: thin flat Verdigris bar under the wordmark, no spinner. Boot
  messages in JetBrains Mono 13, Bone at reduced opacity, bottom-left, only
  when `quiet` is removed.
- LUKS prompt: Bone text, Verdigris focus ring, Rust only on failed attempt.
- Must render identically on UEFI framebuffer at 1024×768 minimum; test in
  QEMU at 800×600, 1920×1080, and HiDPI scale 2.
- Fallback: if Plymouth fails, plain Charcoal with Bone mono text — never a
  vendor logo.

## Favicon and icon sizes plan

Generate from `brand/logo.svg` at build time (resvg or inkscape in CI),
committed exports only for the sizes below. Same flat mark at every size —
no simplified variant needed.

| Size | File | Use |
|---|---|---|
| 16×16 | `favicon-16.png` | Browser tab |
| 32×32 | `favicon-32.png` | Browser tab retina |
| 48×48 | `favicon-48.png` | Windows shortcut, docs |
| 180×180 | `apple-touch-icon.png` | iOS home screen, Charcoal background, 20% padding |
| 192×192 | `icon-192.png` | PWA / Cockpit plugin |
| 512×512 | `icon-512.png` | PWA splash, app stores |
| 1024×1024 | `icon-1024.png` | Press kit, social avatar master |
| multi | `favicon.ico` | 16+32+48 bundle for legacy |
| vector | `favicon.svg` | Modern browsers, `prefers-color-scheme` aware |

Also export mono Bone and mono Charcoal SVGs for print, etching, and
single-colour contexts.

## Asset checklist (next steps)

- [ ] Mono Bone / mono Charcoal SVG variants
- [ ] Generated PNG/ICO favicon set in CI
- [ ] Wordmark lockups (horizontal, stacked) as SVG
- [ ] Wallpaper masters and exports
- [ ] Plymouth theme package
- [ ] Press kit zip: logos, palette, fonts list, screenshots
