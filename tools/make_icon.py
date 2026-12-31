"""Draw the xl-unlock icon and save it as a multi-size .ico (16 to 256 px).

Original artwork: a teal rounded tile with a spreadsheet grid and an open
padlock (the shackle lifted), for "unlock the workbook". Small sizes drop the
grid and show the open padlock alone, so they stay readable.

Usage:  python tools/make_icon.py
Writes xl_unlock.ico and docs/icon_preview.png. Needs Pillow.
"""
import os

from PIL import Image, ImageDraw

SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]
S = 1024
TOP, BOTTOM = (20, 160, 120), (14, 92, 78)        # green-teal, like a spreadsheet
WHITE, INK, ACCENT = (255, 255, 255), (16, 54, 46), (255, 183, 47)


def open_padlock(d, cx, cy, w, body, hole):
    """An open padlock w wide, centred on (cx, cy): the shackle is lifted and swung."""
    h, t = w * 0.74, w * 0.16
    top = cy - h * 0.12
    r = w * 0.32
    # Shackle, open: left post short, right arm raised and rotated outwards
    d.arc((cx - r * 1.7, top - r * 1.7, cx + r * 0.3, top + r * 0.3), 150, 330, fill=body, width=round(t))
    d.rectangle((cx - r - t * 0.5, top - r * 0.2, cx - r + t * 0.5, top + t), fill=body)
    # Body
    d.rounded_rectangle((cx - w / 2, top, cx + w / 2, top + h), radius=w * 0.12, fill=body)
    k, ky = w * 0.11, top + h * 0.40
    d.ellipse((cx - k, ky - k, cx + k, ky + k), fill=hole)
    d.rectangle((cx - k * 0.5, ky, cx + k * 0.5, ky + h * 0.30), fill=hole)


def draw(target):
    small = target <= 32
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gradient = Image.new("RGB", (1, S))
    for y in range(S):
        gradient.putpixel((0, y), tuple(round(a + (b - a) * y / S) for a, b in zip(TOP, BOTTOM)))
    mask = Image.new("L", (S, S), 0)
    pad = 0 if small else 40
    ImageDraw.Draw(mask).rounded_rectangle((pad, pad, S - pad, S - pad), radius=S * 0.21, fill=255)
    img.paste(gradient.resize((S, S)), (0, 0), mask)
    d = ImageDraw.Draw(img)
    if small:
        open_padlock(d, S / 2, S * 0.54, S * 0.60, WHITE, INK)
    else:
        # Spreadsheet grid, faint, behind the padlock
        left, top, cell = S * 0.26, S * 0.26, S * 0.12
        grid = tuple(min(c + 40, 255) for c in TOP)
        for i in range(5):
            y = top + i * cell
            d.line((left, y, left + 4 * cell, y), fill=grid, width=round(S * 0.012))
            xx = left + i * cell
            d.line((xx, top, xx, top + 4 * cell), fill=grid, width=round(S * 0.012))
        open_padlock(d, S * 0.52, S * 0.52, S * 0.40, WHITE, ACCENT)
    return img.resize((target, target), Image.LANCZOS)


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    images = {s: draw(s) for s in SIZES}
    images[256].save(os.path.join(root, "xl_unlock.ico"), format="ICO",
                     sizes=[(s, s) for s in SIZES],
                     append_images=[images[s] for s in SIZES if s != 256])
    preview = Image.new("RGBA", (520, 276), WHITE + (255,))
    ImageDraw.Draw(preview).rectangle((276, 138, 520, 276), fill=(32, 32, 36, 255))
    preview.alpha_composite(images[256], (10, 10))
    xpix = 288
    for s in (16, 24, 32, 48, 64):
        preview.alpha_composite(images[s], (xpix, 69 - s // 2))
        preview.alpha_composite(images[s], (xpix, 207 - s // 2))
        xpix += s + 11
    preview.save(os.path.join(root, "docs", "icon_preview.png"))


if __name__ == "__main__":
    main()
