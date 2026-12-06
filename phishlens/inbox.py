"""Read-only inspection of .eml, .mbox, raw message files, and Maildir folders.

Zero network activity, zero file writes, zero lock files. Every message is
parsed in memory and passed directly to the lexical header and URL analyzer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .headers import HeaderReport, NotHeadersError, analyze_headers

MAX_MESSAGE_BYTES = 10_000_000
MAX_MBOX_BYTES = 50_000_000
MAIL_EXTENSIONS = frozenset({".eml", ".mbox", ".mbx"})
SIDECAR_SUFFIXES = (".phishlens.json", ".phishlens.txt")

# RFC 4155 mbox envelope line: "From sender@domain Day Mon DD HH:MM:SS YYYY" (or similar).
_MBOX_FROM_RE = re.compile(r"^From \S+ .+$")


@dataclass(frozen=True)
class InspectedMessage:
    source: str
    index: int
    report: HeaderReport


def is_sidecar(path: Path) -> bool:
    name = path.name.lower()
    return any(name.endswith(suffix) for suffix in SIDECAR_SUFFIXES)


def split_mbox(raw_text: str) -> list[str]:
    """Split an mbox archive into individual RFC 5322 messages without locking."""
    normalized = raw_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    first_non_empty = next((i for i, line in enumerate(lines) if line.strip()), None)
    if first_non_empty is None:
        return []
    if not _MBOX_FROM_RE.match(lines[first_non_empty]):
        return [normalized]

    messages: list[str] = []
    current: list[str] = []
    for i, line in enumerate(lines[first_non_empty:], start=first_non_empty):
        prev_blank = (i == first_non_empty) or (lines[i - 1] == "")
        if prev_blank and _MBOX_FROM_RE.match(line):
            if current:
                body = "\n".join(current).strip("\n")
                if body:
                    messages.append(body)
                current = []
            continue
        # Unescape mboxo/mboxrd ">From " lines inside message text.
        if line.startswith(">") and line.lstrip(">").startswith("From "):
            line = line[1:]
        current.append(line)

    if current:
        body = "\n".join(current).strip("\n")
        if body:
            messages.append(body)
    return messages


def read_raw_message(path: Path, max_bytes: int = MAX_MESSAGE_BYTES) -> str:
    """Read a message file in read-only mode with a hard byte cap."""
    with open(path, "rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"{path} exceeds the {max_bytes // 1_000_000} MB safety limit")
    return raw.decode("utf-8", errors="replace")


def inspect_file(path: str | Path) -> list[InspectedMessage]:
    """Inspect a single .eml, .mbox, or raw email file in memory."""
    file_path = Path(path)
    is_mbox = file_path.suffix.lower() in (".mbox", ".mbx")
    cap = MAX_MBOX_BYTES if is_mbox else MAX_MESSAGE_BYTES
    text = read_raw_message(file_path, max_bytes=cap)

    chunks = split_mbox(text)
    if not chunks:
        raise NotHeadersError(f"No email messages were found in {file_path}.")

    results: list[InspectedMessage] = []
    multi = is_mbox or len(chunks) > 1
    for idx, chunk in enumerate(chunks, 1):
        report = analyze_headers(chunk)
        label = f"{file_path}#message-{idx}" if multi else str(file_path)
        results.append(InspectedMessage(source=label, index=idx, report=report))
    return results


def _is_maildir(directory: Path) -> bool:
    return (directory / "new").is_dir() or (directory / "cur").is_dir()


def discover_message_files(directory: str | Path, recursive: bool = True) -> list[Path]:
    """Find email files in a Maildir (new/cur) or standard directory (.eml/.mbox)."""
    root = Path(directory)
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    found: list[Path] = []
    if _is_maildir(root):
        for sub in ("new", "cur"):
            subdir = root / sub
            if not subdir.is_dir():
                continue
            for entry in sorted(subdir.iterdir()):
                if entry.is_file() and not entry.name.startswith(".") and not is_sidecar(entry):
                    found.append(entry)
        return sorted(found)

    iterator = root.rglob("*") if recursive else root.iterdir()
    for entry in sorted(iterator):
        if not entry.is_file():
            continue
        if any(part.startswith(".") for part in entry.relative_to(root).parts):
            continue
        if is_sidecar(entry):
            continue
        if entry.suffix.lower() in MAIL_EXTENSIONS:
            found.append(entry)
    return sorted(found)


def scan_directory(
    directory: str | Path,
    recursive: bool = True,
) -> tuple[list[InspectedMessage], list[tuple[str, str]]]:
    """Scan all discovered email files in a Maildir or folder."""
    results: list[InspectedMessage] = []
    errors: list[tuple[str, str]] = []
    for path in discover_message_files(directory, recursive=recursive):
        try:
            results.extend(inspect_file(path))
        except (NotHeadersError, OSError, ValueError) as err:
            errors.append((str(path), str(err)))
    return results, errors
