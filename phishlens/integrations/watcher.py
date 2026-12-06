"""Local folder and Maildir watcher for newly dropped .eml / message files.

Runs entirely offline with zero network calls. Optional sidecar files are always
defanged before being written.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..defang import defang_text
from ..headers import NotHeadersError
from ..inbox import InspectedMessage, discover_message_files, inspect_file
from ..report import (
    header_report_to_dict,
    render_batch_report,
    render_header_report,
    render_json,
)
from ..verdict import LIKELY_PHISHING, LOOKS_SAFE, SUSPICIOUS

VERDICT_ORDER = {
    LOOKS_SAFE: 0,
    SUSPICIOUS: 1,
    LIKELY_PHISHING: 2,
}

MIN_VERDICT_ALIASES = {
    "safe": LOOKS_SAFE,
    "looks_safe": LOOKS_SAFE,
    "suspicious": SUSPICIOUS,
    "phishing": LIKELY_PHISHING,
    "likely_phishing": LIKELY_PHISHING,
}


@dataclass(frozen=True)
class WatchEvent:
    path: Path
    messages: tuple[InspectedMessage, ...]
    sidecar: Path | None = None


def parse_min_verdict(value: str) -> str:
    key = value.strip().lower().replace(" ", "_").replace("-", "_")
    if key not in MIN_VERDICT_ALIASES:
        raise ValueError(f"Unknown verdict filter: {value!r} (use safe, suspicious, or phishing)")
    return MIN_VERDICT_ALIASES[key]


def write_sidecar(
    source_path: Path,
    messages: list[InspectedMessage],
    *,
    sidecar_dir: Path | None = None,
    fmt: str = "json",
) -> Path:
    """Write a defanged JSON or text verdict sidecar for an inspected file."""
    target_dir = sidecar_dir if sidecar_dir is not None else source_path.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    ext = ".phishlens.json" if fmt == "json" else ".phishlens.txt"
    out_path = target_dir / f"{source_path.name}{ext}"

    if fmt == "json":
        if len(messages) == 1:
            content = render_json(header_report_to_dict(messages[0].report, source=messages[0].source))
        else:
            content = render_json([
                header_report_to_dict(m.report, source=m.source) for m in messages
            ])
    else:
        if len(messages) == 1:
            content = render_header_report(messages[0].report)
        else:
            content = defang_text(render_batch_report([(m.source, m.report) for m in messages]))

    out_path.write_text(content + "\n", encoding="utf-8")
    return out_path


def scan_once(
    directory: str | Path,
    seen: dict[str, tuple[int, int]],
    *,
    recursive: bool = True,
    write_sidecars: bool = False,
    sidecar_dir: str | Path | None = None,
    sidecar_format: str = "json",
    min_verdict: str = LOOKS_SAFE,
) -> tuple[list[WatchEvent], list[tuple[str, str]]]:
    """Scan newly added or updated email files in directory once."""
    root = Path(directory)
    out_dir = Path(sidecar_dir) if sidecar_dir is not None else None
    should_write = write_sidecars or out_dir is not None
    threshold = VERDICT_ORDER[min_verdict]

    events: list[WatchEvent] = []
    errors: list[tuple[str, str]] = []

    for path in discover_message_files(root, recursive=recursive):
        try:
            stat = path.stat()
        except OSError as err:
            errors.append((str(path), str(err)))
            continue
        fingerprint = (stat.st_mtime_ns, stat.st_size)
        key = str(path.resolve())
        if seen.get(key) == fingerprint:
            continue

        try:
            messages = inspect_file(path)
        except (NotHeadersError, OSError, ValueError) as err:
            seen[key] = fingerprint
            errors.append((str(path), str(err)))
            continue

        seen[key] = fingerprint
        matched = [m for m in messages if VERDICT_ORDER[m.report.verdict.level] >= threshold]
        if not matched:
            continue

        sidecar_path = None
        if should_write:
            sidecar_path = write_sidecar(
                path,
                matched,
                sidecar_dir=out_dir,
                fmt=sidecar_format,
            )
        events.append(WatchEvent(path=path, messages=tuple(matched), sidecar=sidecar_path))

    return events, errors


def watch_folder(
    directory: str | Path,
    *,
    once: bool = False,
    interval: float = 2.0,
    recursive: bool = True,
    write_sidecars: bool = False,
    sidecar_dir: str | Path | None = None,
    sidecar_format: str = "json",
    min_verdict: str = LOOKS_SAFE,
    on_event: Callable[[WatchEvent], None] | None = None,
    max_cycles: int | None = None,
) -> tuple[list[WatchEvent], list[tuple[str, str]]]:
    """Watch a folder or Maildir for new .eml / mail files."""
    seen: dict[str, tuple[int, int]] = {}
    all_events: list[WatchEvent] = []
    all_errors: list[tuple[str, str]] = []
    cycles = 0

    while True:
        events, errors = scan_once(
            directory,
            seen,
            recursive=recursive,
            write_sidecars=write_sidecars,
            sidecar_dir=sidecar_dir,
            sidecar_format=sidecar_format,
            min_verdict=min_verdict,
        )
        all_events.extend(events)
        all_errors.extend(errors)
        if on_event is not None:
            for event in events:
                on_event(event)
        cycles += 1
        if once or (max_cycles is not None and cycles >= max_cycles):
            break
        try:
            time.sleep(interval)
        except KeyboardInterrupt:
            break

    return all_events, all_errors
