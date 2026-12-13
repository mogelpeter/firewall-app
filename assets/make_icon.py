"""Generates assets/icon.ico, icon.png and icon.rgba (64x64 raw RGBA for the window icon). Needs Pillow."""
from PIL import Image, ImageDraw

S = 1024


def draw():
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    # shield only, on a transparent background, filling the canvas
    cx, top, bot, w = S // 2, int(S * 0.02), int(S * 0.98), int(S * 0.82)
    h = bot - top
    l, r = cx - w // 2, cx + w // 2
    shoulder, mid, low = top + int(h * 0.08), top + int(h * 0.51), top + int(h * 0.84)
    pts = [(l, shoulder), (cx, top), (r, shoulder), (r, mid), (cx + w // 4, low), (cx, bot),
           (cx - w // 4, low), (l, mid)]
    d.polygon(pts, fill=(139, 92, 246, 255))
    # "blocked" bar
    x0, x1, y0, y1 = cx - w // 4, cx + w // 4, top + int(h * 0.64), top + int(h * 0.26)
    d.line([(x0, y0), (x1, y1)], fill=(255, 255, 255, 255), width=int(S * 0.12))
    return im


big = draw()
sizes = [16, 24, 32, 48, 64, 128, 256]
big.resize((256, 256), Image.LANCZOS).save("assets/icon.ico", sizes=[(s, s) for s in sizes])
big.resize((192, 192), Image.LANCZOS).save("assets/icon.png")
open("assets/icon.rgba", "wb").write(big.resize((64, 64), Image.LANCZOS).tobytes())
