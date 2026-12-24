"""Cut poured wax seals from the Wikimedia reference photographs."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFilter

DEMO = Path(__file__).resolve().parent
REFS = Path(r"C:\Users\mslow\Projects\flagship\_shots\phishlens\refs")
OUT = 320


def _wax_mask(im: Image.Image) -> Image.Image:
    rgb = im.convert("RGB")
    r, g, b = rgb.split()
    rg = ImageChops.subtract(r, g)
    rb = ImageChops.subtract(r, b)
    mask_r = r.point(lambda v: 255 if v > 72 else 0)
    mask_g = g.point(lambda v: 255 if v < 138 else 0)
    mask_b = b.point(lambda v: 255 if v < 138 else 0)
    mask_rg = rg.point(lambda v: 255 if v > 26 else 0)
    mask_rb = rb.point(lambda v: 255 if v > 18 else 0)
    mask = ImageChops.multiply(mask_r, mask_g)
    mask = ImageChops.multiply(mask, mask_b)
    mask = ImageChops.multiply(mask, mask_rg)
    mask = ImageChops.multiply(mask, mask_rb)
    mask = mask.filter(ImageFilter.MaxFilter(5))
    mask = mask.filter(ImageFilter.MinFilter(3))
    mask = mask.filter(ImageFilter.GaussianBlur(0.8))
    return mask


def _keep_largest(mask: Image.Image) -> Image.Image:
    hard = mask.point(lambda v: 255 if v > 48 else 0)
    w, h = hard.size
    px = hard.load()
    seen = [[False] * w for _ in range(h)]
    best = []
    for y in range(h):
        for x in range(w):
            if px[x, y] < 128 or seen[y][x]:
                continue
            stack = [(x, y)]
            seen[y][x] = True
            blob = []
            while stack:
                cx, cy = stack.pop()
                blob.append((cx, cy))
                for nx, ny in ((cx + 1, cy), (cx - 1, cy), (cx, cy + 1), (cx, cy - 1)):
                    if 0 <= nx < w and 0 <= ny < h and not seen[ny][nx] and px[nx, ny] >= 128:
                        seen[ny][nx] = True
                        stack.append((nx, ny))
            if len(blob) > len(best):
                best = blob
    out = Image.new("L", (w, h), 0)
    op = out.load()
    src = mask.load()
    for x, y in best:
        op[x, y] = src[x, y]
    return out


def _largest_blob_box(mask: Image.Image, pad: int = 18) -> tuple[int, int, int, int]:
    hard = mask.point(lambda v: 255 if v > 48 else 0)
    box = hard.getbbox()
    if not box:
        raise SystemExit("no wax found")
    w, h = mask.size
    l, t, r, b = box
    return (max(0, l - pad), max(0, t - pad), min(w, r + pad), min(h, b + pad))


def _cut(src: Path, crop: tuple[int, int, int, int] | None = None, solid: bool = False) -> Image.Image:
    im = Image.open(src).convert("RGBA")
    if crop:
        im = im.crop(crop)
    mask = _wax_mask(im)
    if solid:
        mask = _keep_largest(mask)
    box = _largest_blob_box(mask)
    piece = im.crop(box)
    alpha = mask.crop(box)
    piece.putalpha(alpha)
    piece.thumbnail((OUT - 10, OUT - 10), Image.Resampling.LANCZOS)
    canvas = Image.new("RGBA", (OUT, OUT), (0, 0, 0, 0))
    x = (OUT - piece.size[0]) // 2
    y = (OUT - piece.size[1]) // 2
    canvas.paste(piece, (x, y), piece)
    return canvas


def _missing_from_cover(src: Path, crop: tuple[int, int, int, int]) -> Image.Image:
    im = Image.open(src).convert("RGBA")
    piece = im.crop(crop)
    wax = _keep_largest(_wax_mask(piece))
    near = wax.filter(ImageFilter.MaxFilter(47))
    gray = piece.convert("L")
    local = gray.filter(ImageFilter.GaussianBlur(16))
    lift = ImageChops.subtract(gray, local)
    fibers = lift.point(lambda v: 255 if v > 10 else (180 if v > 6 else 0))
    not_wax = wax.point(lambda v: 0 if v > 36 else 255)
    fibers = ImageChops.multiply(ImageChops.multiply(fibers, near), not_wax)
    fibers = fibers.filter(ImageFilter.MaxFilter(3))
    fibers = fibers.filter(ImageFilter.GaussianBlur(0.45))
    hole = wax.filter(ImageFilter.MinFilter(11))
    scar = hole.filter(ImageFilter.GaussianBlur(9)).point(lambda v: int(v * 0.42))
    rim = wax.filter(ImageFilter.MaxFilter(7))
    rim = ImageChops.subtract(rim, wax.filter(ImageFilter.MinFilter(7)))
    crumbs = rim.point(lambda v: 230 if v > 24 else 0)
    crumbs = crumbs.filter(ImageFilter.GaussianBlur(0.35))
    torn = ImageChops.lighter(fibers, crumbs)
    alpha = ImageChops.lighter(torn, scar)
    photo = piece.convert("RGB")
    kraft = Image.new("RGB", piece.size, (168, 132, 86))
    scar_rgb = Image.new("RGB", piece.size, (132, 98, 62))
    out = Image.composite(photo, kraft, torn)
    out = Image.composite(scar_rgb, out, scar.point(lambda v: 255 if v > 28 else 0))
    out = Image.composite(photo, out, crumbs)
    out = out.convert("RGBA")
    out.putalpha(alpha)
    box = alpha.point(lambda v: 255 if v > 16 else 0).getbbox()
    if not box:
        raise SystemExit("no torn paper around the seal")
    pad = 12
    l, t, rgt, bot = box
    w, h = out.size
    out = out.crop((max(0, l - pad), max(0, t - pad), min(w, rgt + pad), min(h, bot + pad)))
    out.thumbnail((OUT - 8, OUT - 8), Image.Resampling.LANCZOS)
    canvas = Image.new("RGBA", (OUT, OUT), (0, 0, 0, 0))
    x = (OUT - out.size[0]) // 2
    y = (OUT - out.size[1]) // 2
    canvas.paste(out, (x, y), out)
    return canvas


def _postmark() -> Image.Image:
    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ink = Image.new("L", (size, size), 0)
    px = ink.load()
    cx = cy = 127.5
    for y in range(size):
        for x in range(size):
            dx = x - cx
            dy = y - cy
            r = (dx * dx + dy * dy) ** 0.5
            wobble = 1.6 * ((x * 13 + y * 7) % 11) / 11.0
            ring = 0
            if 108 + wobble < r < 118 - wobble * 0.4:
                ring = 210
            elif 96 < r < 101:
                ring = 140
            elif 86 < r < 89:
                ring = 90
            if ring:
                n = ((x * 17 + y * 31) ^ (x * y)) & 255
                if n < 36:
                    ring = max(0, ring - 130)
                elif ((x + y * 3) % 89) < 5:
                    ring = max(0, ring - 160)
                px[x, y] = ring
    ink = ink.filter(ImageFilter.GaussianBlur(0.5))
    color = Image.new("RGBA", (size, size), (96, 36, 24, 255))
    img.paste(color, (0, 0), ink)
    return img


def _preview(seal: Image.Image, dest: Path) -> None:
    paper_path = DEMO / "laid-envelope.jpg"
    if not paper_path.is_file():
        paper_path = DEMO / "laid-envelope.png"
    paper = Image.open(paper_path).convert("RGBA").resize((OUT, OUT))
    preview_dir = Path(r"C:\Users\mslow\Projects\flagship\_shots\phishlens")
    Image.alpha_composite(paper, seal).save(preview_dir / dest.name)


def main() -> None:
    cover = Image.open(REFS / "wax-cover.jpg")
    cw, ch = cover.size
    crop = (cw // 2 - 540, ch // 2 - 560, cw // 2 + 580, ch // 2 + 500)
    intact = _cut(REFS / "wax-cover.jpg", crop, solid=True)
    rag = Image.open(REFS / "wax-rag.jpg")
    rw, rh = rag.size
    broken = _cut(
        REFS / "wax-rag.jpg",
        (int(rw * 0.14), int(rh * 0.34), int(rw * 0.70), int(rh * 0.96)),
    )
    missing = _missing_from_cover(REFS / "wax-cover.jpg", crop)
    mark = _postmark()
    intact.save(DEMO / "wax-ok.png", "PNG", optimize=True)
    broken.save(DEMO / "wax-broken.png", "PNG", optimize=True)
    missing.save(DEMO / "wax-missing.png", "PNG", optimize=True)
    mark.save(DEMO / "postmark.png", "PNG", optimize=True)
    _preview(intact, Path("wax-ok-preview.png"))
    _preview(broken, Path("wax-broken-preview.png"))
    _preview(missing, Path("wax-missing-preview.png"))
    print("wrote photographic wax seals and postmark ring")


if __name__ == "__main__":
    main()
