"""Command-line interface for PhishLens.

Supports pasted headers/URLs, direct .eml/.mbox/Maildir inspection, local folder
watching, and an opt-in read-only IMAP checker. Core analysis runs offline in
memory and defangs every URL and domain in output.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from .headers import NotHeadersError, analyze_headers
from .inbox import InspectedMessage, inspect_file, scan_directory
from .report import (
    header_report_to_dict,
    render_batch_report,
    render_header_report,
    render_json,
    render_url_report,
    url_report_to_dict,
)
from .samples import SAMPLES
from .urls import analyze_text

MAX_INPUT_CHARS = 5_000_000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishlens",
        description="Analyze email headers, .eml/.mbox files, Maildir folders, or URLs "
                    "and get a plain-English verdict. Core analysis is offline and defanged.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--headers", nargs="?", const="-", metavar="FILE",
                      help="file containing pasted email headers (and optional body); "
                           "use '-' or omit FILE to read from stdin")
    mode.add_argument("--url", nargs="+", metavar="URL",
                      help="one or more URLs, or pasted HTML links such as "
                           "'<a href=\"...\">text</a>'; use '-' to read from stdin")
    mode.add_argument("--demo", action="store_true",
                      help="show a built-in phishing sample and a legitimate sample")
    parser.add_argument("--json", action="store_true",
                        help="emit defanged JSON output instead of plain text")

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_report = subparsers.add_parser(
        "report",
        help="write a self-contained HTML lens report for one .eml file")
    p_report.add_argument("path", metavar="FILE",
                          help="path to a .eml or raw RFC 5322 email file")
    p_report.add_argument("--html", action="store_true", required=True,
                          help="write the lens view as one offline HTML file")
    p_report.add_argument("-o", "--output", metavar="FILE", default=None,
                          help="output path (default: FILE with .html suffix)")

    p_inspect = subparsers.add_parser(
        "inspect",
        help="inspect one or more .eml, .mbox, or raw message files directly")
    p_inspect.add_argument("paths", nargs="+", metavar="FILE",
                           help="path(s) to .eml, .mbox, or raw RFC 5322 email files")
    p_inspect.add_argument("--json", action="store_true", dest="as_json",
                           help="emit defanged JSON output")

    p_scan = subparsers.add_parser(
        "scan-dir",
        help="scan a Maildir (new/cur) or folder of .eml/.mbox files offline")
    p_scan.add_argument("directory", metavar="DIR",
                        help="Maildir or folder containing .eml/.mbox files")
    p_scan.add_argument("--no-recursive", action="store_true",
                        help="only scan the top-level directory (ignored for Maildir)")
    p_scan.add_argument("--json", action="store_true", dest="as_json",
                        help="emit defanged JSON output")

    p_watch = subparsers.add_parser(
        "watch",
        help="watch a local Maildir or folder for newly dropped .eml files")
    p_watch.add_argument("directory", metavar="DIR",
                         help="Maildir or folder to watch")
    p_watch.add_argument("--once", action="store_true",
                         help="run one scan pass and exit immediately")
    p_watch.add_argument("--interval", type=float, default=2.0,
                         help="polling interval in seconds (default: 2.0)")
    p_watch.add_argument("--no-recursive", action="store_true",
                         help="only scan top-level directory")
    p_watch.add_argument("--write-sidecars", action="store_true",
                         help="write defanged verdict sidecars alongside scanned files")
    p_watch.add_argument("--sidecar-dir", metavar="DIR", default=None,
                         help="write defanged verdict sidecars into DIR")
    p_watch.add_argument("--sidecar-format", choices=("json", "text"), default="json",
                         help="sidecar format: json or text (default: json)")
    p_watch.add_argument("--min-verdict", default="safe",
                         choices=("safe", "suspicious", "phishing"),
                         help="minimum verdict to alert/emit (default: safe)")
    p_watch.add_argument("--json", action="store_true", dest="as_json",
                         help="emit defanged JSON output")

    p_imap = subparsers.add_parser(
        "imap",
        help="opt-in local read-only IMAP checker (uses BODY.PEEK[], never marks read)")
    p_imap.add_argument("--host", required=True, help="IMAP server hostname (TLS on port 993)")
    p_imap.add_argument("--port", type=int, default=993, help="IMAP TLS port (default: 993)")
    p_imap.add_argument("--user", required=True, help="IMAP username / email address")
    p_imap.add_argument("--mailbox", default="INBOX", help="mailbox name (default: INBOX)")
    p_imap.add_argument("--limit", type=int, default=10,
                        help="maximum recent messages to inspect (default: 10)")
    p_imap.add_argument("--unread-only", action="store_true",
                        help="inspect only UNSEEN messages (without marking them read)")
    p_imap.add_argument("--password-env", default="PHISHLENS_IMAP_PASSWORD",
                        help="environment variable holding the IMAP password/app-password "
                             "(default: PHISHLENS_IMAP_PASSWORD)")
    p_imap.add_argument("--json", action="store_true", dest="as_json",
                        help="emit defanged JSON output")

    return parser


def _read(source: str, stdin) -> str:
    if source == "-":
        text = stdin.read(MAX_INPUT_CHARS + 1)
    else:
        with open(source, encoding="utf-8", errors="replace") as handle:
            text = handle.read(MAX_INPUT_CHARS + 1)
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError("input is larger than 5 MB; paste only the headers and message text")
    return text


def run_headers(text: str, as_json: bool = False) -> str:
    report = analyze_headers(text)
    if as_json:
        return render_json(header_report_to_dict(report))
    return render_header_report(report)


def run_urls(items: list[str], as_json: bool = False) -> str:
    reports = [r for item in items for r in analyze_text(item)]
    if not reports:
        raise ValueError("no URL was given")
    if as_json:
        payload = url_report_to_dict(reports[0]) if len(reports) == 1 else [
            url_report_to_dict(r) for r in reports
        ]
        return render_json(payload)
    return "\n\n".join(render_url_report(r) for r in reports)


def run_demo(as_json: bool = False) -> str:
    if as_json:
        return render_json([
            header_report_to_dict(analyze_headers(text), source=label)
            for label, text in SAMPLES
        ])
    parts = ["PhishLens demo: two built-in SAMPLE emails, analyzed exactly like pasted headers."]
    for label, text in SAMPLES:
        parts += ["", "#" * 78, f"# {label}", "#" * 78, "", run_headers(text)]
    return "\n".join(parts)


def _format_inspected(messages: list[InspectedMessage], errors: list[tuple[str, str]],
                      as_json: bool) -> str:
    if as_json:
        payload = {
            "count": len(messages),
            "messages": [header_report_to_dict(m.report, source=m.source) for m in messages],
        }
        if errors:
            payload["errors"] = [{"source": src, "error": err} for src, err in errors]
        return render_json(payload)
    output = render_batch_report([(m.source, m.report) for m in messages])
    if errors:
        err_lines = ["", f"Skipped {len(errors)} unreadable or non-email file(s):"]
        for src, err in errors:
            err_lines.append(f"  - {src}: {err}")
        output = output + "\n" + "\n".join(err_lines)
    return output


def run_report(path: str, output: str | None = None) -> str:
    from pathlib import Path

    from .html_report import render_html_report
    from .inbox import read_raw_message

    source = Path(path)
    raw = read_raw_message(source)
    html = render_html_report(raw, source=source.name)
    dest = Path(output) if output else source.with_suffix(".html")
    dest.write_text(html, encoding="utf-8")
    return f"Wrote offline lens report to {dest}"


def run_inspect(paths: list[str], as_json: bool = False) -> str:
    messages: list[InspectedMessage] = []
    for path in paths:
        messages.extend(inspect_file(path))
    if as_json:
        if len(messages) == 1:
            return render_json(header_report_to_dict(messages[0].report, source=messages[0].source))
        return render_json({
            "count": len(messages),
            "messages": [header_report_to_dict(m.report, source=m.source) for m in messages],
        })
    return render_batch_report([(m.source, m.report) for m in messages])


def run_scan_dir(directory: str, recursive: bool = True, as_json: bool = False) -> str:
    messages, errors = scan_directory(directory, recursive=recursive)
    return _format_inspected(messages, errors, as_json=as_json)


def run_watch(args, stdout) -> str | None:
    from .integrations.watcher import parse_min_verdict, watch_folder

    min_verdict = parse_min_verdict(args.min_verdict)
    as_json = bool(args.as_json or args.json)

    if args.once:
        events, errors = watch_folder(
            args.directory,
            once=True,
            recursive=not args.no_recursive,
            write_sidecars=args.write_sidecars,
            sidecar_dir=args.sidecar_dir,
            sidecar_format=args.sidecar_format,
            min_verdict=min_verdict,
        )
        if as_json:
            payload = {
                "count": sum(len(e.messages) for e in events),
                "events": [
                    {
                        "path": str(e.path),
                        "sidecar": str(e.sidecar) if e.sidecar else None,
                        "messages": [
                            header_report_to_dict(m.report, source=m.source) for m in e.messages
                        ],
                    }
                    for e in events
                ],
            }
            if errors:
                payload["errors"] = [{"source": s, "error": err} for s, err in errors]
            return render_json(payload)

        all_messages = [m for e in events for m in e.messages]
        out = _format_inspected(all_messages, errors, as_json=False)
        sidecars = [str(e.sidecar) for e in events if e.sidecar]
        if sidecars:
            out += "\n\nSidecars written:\n" + "\n".join(f"  - {s}" for s in sidecars)
        return out

    def emit(event) -> None:
        if as_json:
            payload = {
                "path": str(event.path),
                "sidecar": str(event.sidecar) if event.sidecar else None,
                "messages": [
                    header_report_to_dict(m.report, source=m.source) for m in event.messages
                ],
            }
            print(render_json(payload), file=stdout, flush=True)
        else:
            block = render_batch_report([(m.source, m.report) for m in event.messages])
            if event.sidecar:
                block += f"\nSidecar: {event.sidecar}"
            print(block, file=stdout, flush=True)

    watch_folder(
        args.directory,
        once=False,
        interval=args.interval,
        recursive=not args.no_recursive,
        write_sidecars=args.write_sidecars,
        sidecar_dir=args.sidecar_dir,
        sidecar_format=args.sidecar_format,
        min_verdict=min_verdict,
        on_event=emit,
    )
    return None


def run_imap(args, imap_factory=None) -> str:
    from .integrations.imap_client import fetch_and_analyze_imap

    password = os.environ.get(args.password_env, "")
    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass(f"IMAP password for {args.user}@{args.host}: ")
        else:
            raise ValueError(
                f"IMAP password not set. Export {args.password_env} or run interactively.")
    messages, errors = fetch_and_analyze_imap(
        host=args.host,
        port=args.port,
        user=args.user,
        password=password,
        mailbox=args.mailbox,
        limit=args.limit,
        unread_only=args.unread_only,
        imap_factory=imap_factory,
    )
    return _format_inspected(messages, errors, as_json=bool(args.as_json or args.json))


def main(argv: list[str] | None = None, stdin=None, stdout=None, stderr=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    if hasattr(stdout, "reconfigure"):
        stdout.reconfigure(errors="replace")
    try:
        if args.command == "report":
            output = run_report(args.path, args.output)
        elif args.command == "inspect":
            output = run_inspect(args.paths, as_json=bool(args.as_json or args.json))
        elif args.command == "scan-dir":
            output = run_scan_dir(args.directory, recursive=not args.no_recursive,
                                  as_json=bool(args.as_json or args.json))
        elif args.command == "watch":
            output = run_watch(args, stdout)
            if output is None:
                return 0
        elif args.command == "imap":
            output = run_imap(args)
        elif args.demo:
            output = run_demo(as_json=args.json)
        elif args.url:
            items = [_read("-", stdin) if u == "-" else u for u in args.url]
            output = run_urls(items, as_json=args.json)
        elif args.headers is not None:
            output = run_headers(_read(args.headers, stdin), as_json=args.json)
        elif not stdin.isatty() and (piped := _read("-", stdin)).strip():
            output = run_headers(piped, as_json=args.json)
        else:
            parser.print_help(stdout)
            return 2
    except NotHeadersError as err:
        print(f"phishlens: {err} To check a single link, use --url.", file=stderr)
        return 2
    except (OSError, ValueError, RuntimeError) as err:
        print(f"phishlens: {err}", file=stderr)
        return 2
    print(output, file=stdout)
    return 0
