"""Trims every picture to the same visual weight, over its own soft shadow, and
puts all of them in one strip of small icons, in the order given.
usage: crop.py <raw dir> <out dir> <size> <strength> <blur%> names..."""

import math
import os
import sys

from PIL import Image, ImageChops, ImageFilter


def ss(t):
    """From 0 to 1, gently at both ends."""
    u = max(0.0, min(1.0, t))
    return u * u * (3 - 2 * u)


d, out, size, k, blur = (
    sys.argv[1],
    sys.argv[2],
    int(sys.argv[3]),
    float(sys.argv[4]),
    float(sys.argv[5]),
)
QUALITY = 55  # At this size nobody can tell it from the original.
ICON, ZOOM = 208, 1.12  # Pixels per icon, and how far an icon looks closer than its picture.
# For a picture that looks too large beside the others: a number above 1 makes it smaller.
NUDGE = {}
os.makedirs(out, exist_ok=True)
strip = Image.new("RGBA", (ICON * len(sys.argv[6:]), ICON))
for at, n in enumerate(sys.argv[6:]):
    o = Image.open(f"{d}/raw/{n}.png").convert("RGBA")
    sh = Image.open(f"{d}/raw/{n}_shadow.png").convert("RGBA").getchannel("A")
    sh = sh.filter(ImageFilter.GaussianBlur(sh.width * blur / 100)).resize(o.size, Image.BICUBIC)
    o0 = o.width
    a = o.getchannel("A")
    x0, y0, x1, y1 = a.getbbox()
    w, h = x1 - x0, y1 - y0
    mass = math.sqrt(sum(i * c for i, c in enumerate(a.histogram())) / 255)
    side = (0.62 * max(w, h) + 0.5 * mass) * 1.5 * NUDGE.get(n, 1)
    side = max(side, max(w, h) * 1.2)
    cx, cy = (x0 + x1) / 2 + side * 0.025, (y0 + y1) / 2 + side * 0.03
    box = tuple(round(v) for v in (cx - side / 2, cy - side / 2, cx + side / 2, cy + side / 2))
    o, sh = o.crop(box), sh.crop(box)
    m = Image.new("L", (256, 256))
    m.putdata(
        [
            round(255 * ss((min(x, 255 - x) - 4) / 74) * ss((min(y, 255 - y) - 4) / 74))
            for y in range(256)
            for x in range(256)
        ]
    )
    m = m.resize(o.size, Image.BICUBIC)
    sh = ImageChops.multiply(sh.point(lambda v: min(255, round(v * k))), m)
    base = Image.new("RGBA", o.size, (18, 8, 44, 0))
    base.putalpha(sh)
    base.alpha_composite(o)
    small = base.resize((round(ICON * ZOOM),) * 2, Image.LANCZOS)
    edge = (small.width - ICON) // 2
    strip.paste(small.crop((edge, edge, edge + ICON, edge + ICON)), (at * ICON, 0))
    base = base.resize((size, size), Image.LANCZOS)
    base.save(f"{out}/{n}.avif", quality=QUALITY, subsampling="4:4:4", speed=4)
    base.save(f"{out}/{n}.png")
    inside = min(box) >= 0 and max(box) <= o0
    kilobytes = os.path.getsize(f"{out}/{n}.avif") / 1000
    print(
        f"{n:12s} object fills {max(w, h) / side:.2f} of the frame, frame inside picture: "
        f"{inside}, cut from {box[2] - box[0]} px, {kilobytes:.0f} KB",
        flush=True,
    )
strip.save(f"{out}/dock.avif", quality=QUALITY, subsampling="4:4:4", speed=4)
strip.save(f"{out}/dock.png")
kilobytes = os.path.getsize(f"{out}/dock.avif") / 1000
print(f"dock         {strip.width} x {strip.height}, {kilobytes:.0f} KB")
