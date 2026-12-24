"""Copy the shared engine and kit into demo/ and check they match the source."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = Path(__file__).resolve().parent
KIT_SLOWLY = Path(r"C:\Users\mslow\Projects\flagship\_kit\slowly.js")
COPIES = (
    (ROOT / "extensions" / "shared" / "engine.js", DEMO / "engine.js"),
    (KIT_SLOWLY if KIT_SLOWLY.is_file() else DEMO / "slowly.js", DEMO / "slowly.js"),
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    for src, dest in COPIES:
        if src.resolve() != dest.resolve():
            shutil.copyfile(src, dest)
        if digest(src) != digest(dest):
            raise SystemExit(f"{dest} does not match {src}")
    print("demo copies match source")


if __name__ == "__main__":
    main()
