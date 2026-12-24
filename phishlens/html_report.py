"""Build a self-contained offline lens report from the demo assets."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

DEMO = Path(__file__).resolve().parent.parent / "demo"

CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; font-src 'none'; connect-src 'none'; object-src 'none'; "
    "base-uri 'none'; form-action 'none'"
)


def _read(name: str) -> str:
    return (DEMO / name).read_text(encoding="utf-8")


def _inline_css_images(css: str) -> str:
    def repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name.startswith("#") or name.startswith("data:"):
            return match.group(0)
        path = DEMO / name
        if not path.is_file():
            return match.group(0)
        mime = "image/png" if path.suffix.lower() == ".png" else "image/jpeg"
        data = base64.b64encode(path.read_bytes()).decode("ascii")
        return f'url("data:{mime};base64,{data}")'

    return re.sub(r"url\(([^)]+)\)", repl, css)


def render_html_report(raw_message: str, source: str = "message") -> str:
    """Return one HTML file that runs the lens on a single message, offline."""
    page = _read("index.html")
    css = _inline_css_images(_read("lens.css"))
    slowly = _read("slowly.js")
    engine = _read("engine.js")
    lens = _read("lens.js")
    payload = json.dumps({"source": source, "raw": raw_message}, ensure_ascii=True)
    page = page.replace(
        'content="default-src \'none\'; script-src \'self\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data:; font-src \'none\'; connect-src \'none\'; object-src \'none\'; base-uri \'none\'; form-action \'none\'"',
        f'content="{CSP}"',
    )
    page = page.replace('<link rel="icon" href="icon.svg">', "")
    page = page.replace('<link rel="stylesheet" href="lens.css">', f"<style>\n{css}\n</style>")
    page = page.replace('<script src="slowly.js"></script>', f"<script>\n{slowly}\n</script>")
    page = page.replace('<script src="engine.js"></script>', f"<script>\n{engine}\n</script>")
    page = page.replace(
        '<script src="cases.js"></script>',
        f"<script>window.PHISHLENS_REPORT = {payload};</script>",
    )
    page = page.replace('<script src="lens.js"></script>', f"<script>\n{lens}\n</script>")
    page = page.replace('href="showcase.html"', 'href="#stage"')
    page = page.replace("<title>PhishLens: the lens</title>",
                        f"<title>PhishLens report: {source}</title>")
    return page
