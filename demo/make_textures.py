"""Write laid-paper, envelope, and blotter textures used by the bench."""

from __future__ import annotations

import math
import random
from pathlib import Path

from PIL import Image, ImageChops, ImageEnhance, ImageFilter

DEMO = Path(__file__).resolve().parent
REFS = Path(__file__).resolve().parents[2] / "_shots" / "phishlens" / "refs"
LAID_CROP = (1800, 400, 2800, 1400)


def _noise(rng: random.Random, w: int, h: int, scale: float) -> list[list[float]]:
    gw = max(2, int(w / scale) + 2)
    gh = max(2, int(h / scale) + 2)
    grid = [[rng.random() for _ in range(gw)] for _ in range(gh)]
    out = [[0.0] * w for _ in range(h)]
    for y in range(h):
        gy = y / scale
        y0 = int(gy)
        fy = gy - y0
        fy = fy * fy * (3 - 2 * fy)
        for x in range(w):
            gx = x / scale
            x0 = int(gx)
            fx = gx - x0
            fx = fx * fx * (3 - 2 * fx)
            n00 = grid[y0][x0]
            n10 = grid[y0][x0 + 1]
            n01 = grid[y0 + 1][x0]
            n11 = grid[y0 + 1][x0 + 1]
            out[y][x] = (n00 * (1 - fx) + n10 * fx) * (1 - fy) + (n01 * (1 - fx) + n11 * fx) * fy
    return out


def _tint(gray: Image.Image, dark: tuple[int, int, int], light: tuple[int, int, int]) -> Image.Image:
    lut = []
    for channel in range(3):
        lut.extend(
            int(dark[channel] + (light[channel] - dark[channel]) * i / 255) for i in range(256)
        )
    return Image.merge("RGB", [gray.point(lut[c * 256 : (c + 1) * 256]) for c in range(3)])


def _lift_laid(gray: Image.Image) -> Image.Image:
    """Keep chain and wire marks, drop the museum lighting wash."""
    slow = gray.filter(ImageFilter.GaussianBlur(18))
    detail = ImageChops.subtract(gray, slow, scale=1, offset=128)
    detail = ImageEnhance.Contrast(detail).enhance(2.15)
    mixed = Image.blend(gray, detail, 0.62)
    mixed = ImageEnhance.Contrast(mixed).enhance(1.42)
    mixed = ImageEnhance.Sharpness(mixed).enhance(1.45)
    return mixed


def _grade(im: Image.Image, cream: tuple[int, int, int], kraft: bool) -> Image.Image:
    gray = _lift_laid(im.convert("L"))
    if kraft:
        mix = _tint(gray, (104, 76, 42), (196, 160, 108))
        mix = ImageEnhance.Contrast(mix).enhance(1.42)
    else:
        mix = _tint(gray, (150, 128, 88), cream)
        mix = ImageEnhance.Contrast(mix).enhance(1.55)
        mix = ImageEnhance.Color(mix).enhance(1.08)
    mix = ImageEnhance.Sharpness(mix).enhance(1.18)
    return mix


def photographic_sheet(path: Path, cream: tuple[int, int, int], kraft: bool) -> bool:
    src = REFS / "laid-mark.jpg"
    if not src.is_file():
        return False
    sheet = Image.open(src).convert("RGB").crop(LAID_CROP)
    sheet = sheet.resize((1280, 1280), Image.Resampling.LANCZOS)
    sheet = _grade(sheet, cream, kraft)
    sheet = sheet.filter(ImageFilter.UnsharpMask(radius=1.05, percent=85, threshold=2))
    sheet.save(path, "JPEG", quality=86, optimize=True, progressive=True)
    return True


def laid_sheet(path: Path, base: tuple[int, int, int], seed: int, chain: int) -> None:
    w, h = 1280, 1280
    rng = random.Random(seed)
    pulp = _noise(rng, w, h, 78)
    fiber = _noise(rng, w, h, 2.6)
    hair = _noise(rng, w, h, 1.4)
    img = Image.new("RGB", (w, h))
    px = img.load()
    wire = 5.15
    chain_px = chain * 2
    for y in range(h):
        wave = 0.62 * math.sin(y * 0.017) + 0.28 * math.sin(y * 0.051)
        for x in range(w):
            wy = (y + wave + 0.42 * math.sin(x * 0.0074)) % wire
            wire_dark = 0.0
            if wy < 0.72:
                wire_dark = 34 + 10 * (0.72 - wy)
            elif wy < 1.35:
                wire_dark = 14
            elif wy > wire - 0.55:
                wire_dark = -7
            cx = (x + 0.9 * math.sin(y * 0.0065)) % chain_px
            chain_dark = 0.0
            if cx < 1.35:
                chain_dark = 26
            elif cx < 2.6:
                chain_dark = 11
            n = (
                (pulp[y][x] - 0.5) * 3
                + (fiber[y][x] - 0.5) * 14
                + (hair[y][x] - 0.5) * 11
            )
            speck = -22 if rng.random() < 0.0044 else 0
            strand = -13 if rng.random() < 0.0022 else 0
            r = base[0] + n - wire_dark - chain_dark + speck + strand
            g = base[1] + n * 0.96 - wire_dark * 0.92 - chain_dark * 0.88 + speck + strand
            b = base[2] + n * 0.78 - wire_dark * 0.7 - chain_dark * 0.62 + speck * 0.45
            px[x, y] = (
                max(0, min(255, int(r))),
                max(0, min(255, int(g))),
                max(0, min(255, int(b))),
            )
    img.save(path, "JPEG", quality=86, optimize=True, progressive=True)


def blotter_sheet(path: Path) -> None:
    w, h = 512, 512
    rng = random.Random(28)
    pulp = _noise(rng, w, h, 1.8)
    felt = _noise(rng, w, h, 7.5)
    img = Image.new("RGB", (w, h))
    px = img.load()
    for y in range(h):
        for x in range(w):
            n = (pulp[y][x] - 0.5) * 18 + (felt[y][x] - 0.5) * 10
            fleck = 12 if rng.random() < 0.055 else 0
            px[x, y] = (
                max(0, min(255, int(24 + n * 0.32 + fleck * 0.18))),
                max(0, min(255, int(64 + n + fleck))),
                max(0, min(255, int(42 + n * 0.52 + fleck * 0.28))),
            )
    img.save(path, "PNG", optimize=True)


def main() -> None:
    letter = DEMO / "laid-letter.jpg"
    envelope = DEMO / "laid-envelope.jpg"
    if not photographic_sheet(letter, (226, 210, 174), False):
        laid_sheet(letter, (228, 214, 180), 1746, 108)
    if not photographic_sheet(envelope, (196, 160, 108), True):
        laid_sheet(envelope, (198, 172, 124), 1846, 102)
    blotter_sheet(DEMO / "blotter.png")
    for stale in ("laid-letter.png", "laid-envelope.png"):
        old = DEMO / stale
        if old.is_file():
            old.unlink()
    print("wrote laid-letter.jpg, laid-envelope.jpg, blotter.png")


if __name__ == "__main__":
    main()
