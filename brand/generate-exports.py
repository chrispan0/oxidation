#!/usr/bin/env python3
"""Regenerate Oxidation brand exports from brand/logo.svg.

Flat two-tone only, no gradients: Rust #C75124, Turquoise #2E8B7A,
Charcoal #0E1514, Bone #F4E9DC. Uses Pillow only (no rsvg/inkscape needed):
polygons are parsed from logo.svg and drawn supersampled, then downscaled.
Run from anywhere: python3 brand/generate-exports.py
"""
import re, shutil
from pathlib import Path
from PIL import Image, ImageDraw

BRAND = Path(__file__).resolve().parent
CHARCOAL = (0x0E, 0x15, 0x14, 255)
BONE = (0xF4, 0xE9, 0xDC, 255)

svg = (BRAND / "logo.svg").read_text()
POLYS = []  # (fill_rgb, [(x, y), ...]) in 512x512 viewBox space
for fill, points in re.findall(r'<polygon fill="(#[0-9A-Fa-f]{6})" points="([^"]+)"', svg):
    rgb = tuple(int(fill[i:i+2], 16) for i in (1, 3, 5)) + (255,)
    pts = [tuple(float(v) for v in p.split(",")) for p in points.split()]
    POLYS.append((rgb, pts))
assert len(POLYS) == 8, f"expected 8 hexagon segments, got {len(POLYS)}"

def render(w, h, mark_box, background=CHARCOAL, supersample=4):
    """Draw the mark into mark_box=(x, y, size) on a w x h canvas."""
    ss = supersample
    img = Image.new("RGBA", (w * ss, h * ss), background)
    d = ImageDraw.Draw(img)
    x, y, size = mark_box
    scale = size / 512.0
    for rgb, pts in POLYS:
        d.polygon([((x + px * scale) * ss, (y + py * scale) * ss) for px, py in pts], fill=rgb)
    return img.resize((w, h), Image.LANCZOS) if ss > 1 else img

def icon(size, name, mark_fraction=1.0):
    m = size * mark_fraction
    off = (size - m) / 2
    render(size, size, (off, off, m)).convert("RGB").save(BRAND / name)
    print(name, f"{size}x{size}")

# Favicon / icon set (sizes from BRAND.md)
shutil.copyfile(BRAND / "logo.svg", BRAND / "favicon.svg"); print("favicon.svg")
for s in (16, 32, 48):
    icon(s, f"favicon-{s}.png")
icon(180, "apple-touch-icon.png", mark_fraction=0.8)  # extra padding, charcoal bg
for s in (192, 512, 1024):
    icon(s, f"icon-{s}.png")
Image.open(BRAND / "favicon-48.png").save(
    BRAND / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
print("favicon.ico 16+32+48")

# Mono variants: all-Bone on Charcoal, all-Charcoal on Bone
for name, bg, fg in [("logo-mono-bone.svg", "#0E1514", "#F4E9DC"),
                     ("logo-mono-charcoal.svg", "#F4E9DC", "#0E1514")]:
    out = re.sub(r'(<rect[^>]*fill=")#[0-9A-Fa-f]{6}(")', rf"\g<1>{bg}\g<2>", svg)
    out = re.sub(r'(<polygon fill=")#[0-9A-Fa-f]{6}(")', rf"\g<1>{fg}\g<2>", out)
    out = re.sub(r"<desc[^>]*>[^<]*</desc>",
                 f"<desc>Mono variant: hexagon ring in {fg} on {bg}. Flat, no gradients.</desc>", out)
    (BRAND / name).write_text(out); print(name)

# Wallpaper: flat Charcoal, mark lower-right at 18% of width, 4% safe zone.
wp = BRAND / "wallpaper"; wp.mkdir(exist_ok=True)
W, H = 5120, 2880
m = W * 0.18; x = W - W * 0.04 - m; y = H - W * 0.04 - m
polys = "\n".join(
    '    <polygon fill="#%02X%02X%02X" points="%s"/>' % (
        rgb[0], rgb[1], rgb[2], " ".join(f"{px},{py}" for px, py in pts))
    for rgb, pts in POLYS)
(wp / "wallpaper.svg").write_text(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-labelledby="title">
  <title id="title">Oxidation OS wallpaper: flat charcoal, hexagon ring lower right, no gradient</title>
  <rect width="{W}" height="{H}" fill="#0E1514"/>
  <g transform="translate({x:.1f},{y:.1f}) scale({m/512:.4f})">
{polys}
  </g>
</svg>
'''); print("wallpaper/wallpaper.svg", f"{W}x{H}")
for w, h in [(3840, 2160), (1920, 1080)]:
    mm = w * 0.18
    render(w, h, (w - w * 0.04 - mm, h - w * 0.04 - mm, mm),
           supersample=2).convert("RGB").save(wp / f"wallpaper-{w}x{h}.png")
    print(f"wallpaper/wallpaper-{w}x{h}.png")

# Plymouth splash mark: transparent background, splash supplies Charcoal.
pl = BRAND / "plymouth" / "oxidation"; pl.mkdir(parents=True, exist_ok=True)
for s in (256, 512):
    render(s, s, (0, 0, s), background=(0, 0, 0, 0)).save(pl / f"logo-{s}.png")
    print(f"plymouth/oxidation/logo-{s}.png")
# Flat progress bar: turquoise fill on bone-at-25%-alpha track, 480x4.
Image.new("RGBA", (480, 4), (0x2E, 0x8B, 0x7A, 255)).save(pl / "progress-fill.png")
Image.new("RGBA", (480, 4), (0xF4, 0xE9, 0xDC, 64)).save(pl / "progress-track.png")
print("plymouth/oxidation/progress-{fill,track}.png")
