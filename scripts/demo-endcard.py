#!/usr/bin/env python3
"""The shared demo GIF end card — the zen-mesh OSS standard.

One card per product GIF: white background, the product's enso logo,
the product name, the Built-by/tagline line, an optional install
command, and zen-mesh.io. The layout is IDENTICAL across products; only
the name, the logo asset, and the install line differ.

Usage:
  python3 scripts/demo-endcard.py --name "Zen Cleaner" \
      --logo docs/assets/zen-cleaner-logo.png --out endcard.png \
      [--install "kubectl zen-cleaner scan"] [--width 1080 --height 640]

Dependencies: Pillow (pip install pillow).
"""
import argparse

from PIL import Image, ImageDraw, ImageFont

INK = (26, 26, 26)
GREY = (68, 68, 68)
SOFT = (102, 102, 102)

def _font(size, bold=False):
    path = "/usr/share/fonts/truetype/dejavu/DejaVuSans%s.ttf" % ("-Bold" if bold else "")
    try:
        return ImageFont.truetype(path, size)
    except Exception:
        return ImageFont.load_default()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, help="the product display name")
    ap.add_argument("--logo", required=True, help="the product logo asset (PNG)")
    ap.add_argument("--out", required=True, help="the output PNG path")
    ap.add_argument("--install", default="", help="the product install command (optional line)")
    ap.add_argument("--width", type=int, default=1080)
    ap.add_argument("--height", type=int, default=640)
    args = ap.parse_args()

    img = Image.new("RGB", (args.width, args.height), "white")
    d = ImageDraw.Draw(img)
    c = args.width // 2

    # the logo: ~20% of the card height, centered above the name
    logo_h = int(args.height * 0.21)
    logo = Image.open(args.logo).convert("RGBA")
    scale = logo_h / logo.height
    logo = logo.resize((int(logo.width * scale), logo_h), Image.LANCZOS)
    img.paste(logo, (c - logo.width // 2, int(args.height * 0.115)), logo)

    # the product name, the built-by line, the install line, the domain —
    # the vertical rhythm is fixed so every product's card reads the same
    y_name = int(args.height * 0.52)
    y_tag = int(args.height * 0.635)
    y_install = int(args.height * 0.75)
    y_domain = int(args.height * 0.845)

    d.text((c, y_name), args.name, font=_font(int(args.height * 0.09), True), fill=INK, anchor="mm")
    d.text((c, y_tag), "Built by Zen Mesh · Contributions welcome", font=_font(int(args.height * 0.041)), fill=GREY, anchor="mm")
    if args.install:
        d.text((c, y_install), args.install, font=_font(int(args.height * 0.034)), fill=INK, anchor="mm")
    d.text((c, y_domain), "zen-mesh.io", font=_font(int(args.height * 0.037)), fill=SOFT, anchor="mm")

    img.save(args.out)
    print("end card written:", args.out)

if __name__ == "__main__":
    main()
