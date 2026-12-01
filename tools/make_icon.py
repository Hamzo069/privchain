"""Regenerates packaging/assets/privchain.ico (and a PNG preview). Needs Pillow (dev only)."""
from pathlib import Path

from PIL import Image, ImageDraw

S = 1024
TEAL, WHITE = (15, 118, 110, 255), (255, 255, 255, 255)


def draw() -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((32, 32, S - 32, S - 32), radius=200, fill=TEAL)
    # three blocks on a diagonal, linked by a thick chain line
    centers = [(300, 724), (512, 512), (724, 300)]
    d.line(centers, fill=WHITE, width=70)
    for cx, cy in centers:
        r = 120
        d.rounded_rectangle((cx - r, cy - r, cx + r, cy + r), radius=44, fill=WHITE)
        d.rounded_rectangle((cx - r + 52, cy - r + 52, cx + r - 52, cy + r - 52), radius=18, fill=TEAL)
    return img


if __name__ == "__main__":
    out = Path(__file__).resolve().parent.parent / "packaging" / "assets"
    img = draw()
    img.save(out / "privchain.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    img.resize((256, 256), Image.LANCZOS).save(out / "privchain.png")
    print("written", out)
