#!/usr/bin/env python3
"""Tạo app.ico: khiên xanh lá + chổi trắng (dọn rác an toàn).

Chạy: python tools/make_icon.py
Cần Pillow (chỉ dùng lúc tạo icon, app chính không cần).
"""
from pathlib import Path

from PIL import Image, ImageDraw

SIZES = [16, 24, 32, 48, 64, 128, 256]
GREEN = (22, 163, 74, 255)
GREEN_DARK = (21, 128, 61, 255)
WHITE = (255, 255, 255, 255)
HANDLE = (245, 197, 66, 255)


def draw(size: int) -> Image.Image:
    scale = 4
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # Khiên
    shield = [(s * 0.50, s * 0.04), (s * 0.88, s * 0.16), (s * 0.88, s * 0.48),
              (s * 0.50, s * 0.96), (s * 0.12, s * 0.48), (s * 0.12, s * 0.16)]
    d.polygon(shield, fill=GREEN)
    inner = [(s * 0.50, s * 0.13), (s * 0.79, s * 0.22), (s * 0.79, s * 0.46),
             (s * 0.50, s * 0.86), (s * 0.21, s * 0.46), (s * 0.21, s * 0.22)]
    d.polygon(inner, fill=GREEN_DARK)
    # Cán chổi chéo
    d.line([(s * 0.66, s * 0.20), (s * 0.44, s * 0.58)],
           fill=HANDLE, width=max(2, int(s * 0.07)))
    # Đầu chổi trắng
    broom = [(s * 0.30, s * 0.52), (s * 0.52, s * 0.60),
             (s * 0.58, s * 0.80), (s * 0.36, s * 0.78),
             (s * 0.26, s * 0.66)]
    d.polygon(broom, fill=WHITE)
    for i in range(4):
        x = s * (0.33 + i * 0.06)
        d.line([(x, s * 0.66), (x - s * 0.02, s * 0.78)],
               fill=GREEN, width=max(1, int(s * 0.018)))
    return img.resize((size, size), Image.LANCZOS)


def main():
    out = Path(__file__).resolve().parent.parent / "app.ico"
    images = [draw(size) for size in SIZES]
    images[-1].save(out, format="ICO",
                    sizes=[(size, size) for size in SIZES],
                    append_images=images[:-1])
    with Image.open(out) as ico:
        print(f"Đã tạo {out} ({out.stat().st_size} bytes), "
              f"các kích thước: {sorted(ico.info.get('sizes', []))}")


if __name__ == "__main__":
    main()
