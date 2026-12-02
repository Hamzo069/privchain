"""Regenerates the app icon (logo C "Block-P"): packaging/assets/privchain.ico/.png and privchain/static/icon.png.
Needs Pillow (dev only). Geometry mirrors the inline SVG mark in privchain/static/index.html (viewBox 64x64)."""
from pathlib import Path

from PIL import Image, ImageDraw

TILE, WHITE = (0x14, 0x80, 0x7A, 255), (255, 255, 255, 255)
# 3x4 grid of blocks forming a "P"; the missing cell (1,1) is the bowl of the P
CELLS = [(0, 0), (1, 0), (2, 0), (0, 1), (2, 1), (0, 2), (1, 2), (2, 2), (0, 3)]


def draw(size: int = 1024) -> Image.Image:
    k = size / 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((0, 0, size - 1, size - 1), radius=round(14 * k), fill=TILE)
    for cx, cy in CELLS:
        x, y = 16 + cx * 11, 9 + cy * 11
        h = 13 if cy == 3 else 10  # the stem foot is a bit longer
        d.rounded_rectangle((x * k, y * k, (x + 10) * k - 1, (y + h) * k - 1), radius=2 * k, fill=WHITE)
    return img


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    img = draw()
    img.save(root / "packaging" / "assets" / "privchain.ico",
             sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    img.resize((256, 256), Image.LANCZOS).save(root / "packaging" / "assets" / "privchain.png")
    img.resize((64, 64), Image.LANCZOS).save(root / "privchain" / "static" / "icon.png")
    print("written icons")
