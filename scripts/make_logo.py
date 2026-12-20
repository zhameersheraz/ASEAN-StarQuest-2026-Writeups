"""Turn the ASEAN StarQuest CTF logo into the site's mark and icons.

Source: assets/asean-logo-src.png (white background, astronaut helmet over the wordmark).
Outputs:
  assets/asean-logo.png         full logo, transparent background
  assets/asean-mark.png         helmet only, transparent, 128x128 (header mark)
  assets/favicon.png            64x64 white chip + helmet
  assets/apple-touch-icon.png   180x180 white + helmet
"""

import os
from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "assets")
SRC = os.path.join(OUT, "asean-logo-src.png")

# rows 22..155 are the helmet, 164..197 the wordmark; 156..163 is the gap
HELMET_ROWS = (0, 160)


def cut_out(img):
    """Drop the white background, un-premultiplying edge pixels."""
    img = img.convert("RGBA")
    px = img.load()
    w, h = img.size
    for y in range(h):
        for x in range(w):
            r, g, b, _ = px[x, y]
            m = min(r, g, b)
            # near-white pixels are background noise, not content
            a = (246 - m) / 210.0
            if a <= 0:
                px[x, y] = (0, 0, 0, 0)
                continue
            a = min(a, 1.0)
            if a < 1.0:
                inv = (1 - a) * 255
                r = int(max(0, min(255, (r - inv) / a)))
                g = int(max(0, min(255, (g - inv) / a)))
                b = int(max(0, min(255, (b - inv) / a)))
            px[x, y] = (r, g, b, int(round(a * 255)))
    return img


def fit(img, box):
    sw, sh = img.size
    k = min(box[0] / sw, box[1] / sh)
    return img.resize((max(1, round(sw * k)), max(1, round(sh * k))), Image.LANCZOS)


def main():
    src = Image.open(SRC).convert("RGB")
    w, h = src.size
    full = cut_out(src)
    full.crop(full.getbbox()).save(os.path.join(OUT, "asean-logo.png"), optimize=True)

    helmet = cut_out(src.crop((0, HELMET_ROWS[0], w, HELMET_ROWS[1])))
    helmet = helmet.crop(helmet.getbbox())
    print("helmet:", helmet.size)

    # header mark, transparent, supersampled
    s = 512
    canvas = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    sh = fit(helmet, (int(s * 0.92), int(s * 0.92)))
    canvas.alpha_composite(sh, ((s - sh.width) // 2, (s - sh.height) // 2))
    canvas.resize((128, 128), Image.LANCZOS).save(os.path.join(OUT, "asean-mark.png"), optimize=True)

    # favicon: white rounded chip so the dark helmet reads on any tab
    for size, radius, name, bg in ((64, 14, "favicon.png", (255, 255, 255, 255)),):
        s = size * 6
        c = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        ImageDraw.Draw(c).rounded_rectangle((0, 0, s - 1, s - 1), radius=radius * 6, fill=bg)
        sh = fit(helmet, (int(s * 0.78), int(s * 0.78)))
        c.alpha_composite(sh, ((s - sh.width) // 2, (s - sh.height) // 2))
        c.resize((size, size), Image.LANCZOS).save(os.path.join(OUT, name), optimize=True)

    s = 720
    c = Image.new("RGBA", (s, s), (255, 255, 255, 255))
    sh = fit(helmet, (int(s * 0.76), int(s * 0.76)))
    c.alpha_composite(sh, ((s - sh.width) // 2, (s - sh.height) // 2))
    c.resize((180, 180), Image.LANCZOS).save(os.path.join(OUT, "apple-touch-icon.png"), optimize=True)
    print("wrote asean-logo.png, asean-mark.png, favicon.png, apple-touch-icon.png")


if __name__ == "__main__":
    main()
