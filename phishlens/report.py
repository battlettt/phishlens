"""Render reports as plain text. Every report passes through a final defang step."""

from __future__ import annotations

import json
import textwrap

from . import domains
from .defang import defang_domain, defang_email, defang_text
from .headers import HeaderReport
from .urls import UrlReport
from .verdict import Verdict

WIDTH = 78
FOOTER = ("PhishLens only read the text you pasted. It did not open any links, contact any "
          "server, look up any domain, or save anything.")


def _wrap(text: str, indent: str, first: str | None = None) -> list[str]:
    return textwrap.wrap(text, WIDTH, initial_indent=first if first is not None else indent,
                         subsequent_indent=indent, break_long_words=True, break_on_hyphens=False)


def _title(text: str) -> list[str]:
    return [text, "=" * len(text)]


def _verdict_lines(verdict: Verdict) -> list[str]:
    return [f"VERDICT: {verdict.level}", *_wrap(verdict.summary, "")]


def _reasons(verdict: Verdict, heading: str = "Why (most serious first):") -> list[str]:
    lines = ["", heading]
    if not verdict.reasons:
        lines.append("  No warning signs found.")
    for n, f in enumerate(verdict.reasons, 1):
        prefix = f"  {n}. "
        indent = " " * len(prefix)
        lines += _wrap(f"[{f.severity.upper()}] {f.title}", indent, prefix)
        lines += _wrap(f.detail, indent)
    return lines


def _notes(verdict: Verdict) -> list[str]:
    if not verdict.notes:
        return []
    lines = ["", "Also noted (not counted as warning signs):"]
    for f in verdict.notes:
        lines += _wrap(f"{f.title}. {f.detail}", "    ", "  - ")
    return lines


def _advice(verdict: Verdict) -> list[str]:
    lines = ["", "What to do:"]
    for tip in verdict.advice:
        lines += _wrap(tip, "    ", "  - ")
    return lines


def render_header_report(report: HeaderReport) -> str:
    v = report.verdict
    lines = _title("PhishLens: email header analysis") + [""] + _verdict_lines(v)

    lines += ["", "Sender details (as pasted):"]
    sender = report.from_addr
    if sender:
        shown = (f'"{sender.display}" <{defang_email(sender.address)}>' if sender.display
                 else defang_email(sender.address))
        lines.append(f"  From:         {shown}")
    for reply in report.reply_to:
        lines.append(f"  Reply-To:     {defang_email(reply.address)}")
    if report.return_path:
        lines.append(f"  Return-Path:  {defang_email(report.return_path)}")
    if report.message_id:
        lines.append(f"  Message-ID:   {defang_email(report.message_id)}")
    hop = report.first_hop
    if hop:
        name = hop.helo or hop.ip or "unknown"
        extra = [f"network name {hop.rdns}"] if hop.rdns and hop.rdns != hop.helo else []
        if hop.ip and hop.ip != name:
            extra.append(f"IP {hop.ip}")
        lines.append(f"  First server: {name}" + (f" ({', '.join(extra)})" if extra else ""))
    lines.append(f"  Servers seen: {len(report.hops)} Received line(s)")
    if report.subject:
        lines += _wrap(report.subject, "                ", "  Subject:      ")

    lines += ["", "Authentication checks (from the pasted Authentication-Results):"]
    for name in ("SPF", "DKIM", "DMARC"):
        check = report.auth[name]
        lines.append(f"  {name + ':':<7}{check.status}")
        lines += _wrap(check.explanation, "         ")

    lines += _reasons(v)
    if report.links:
        lines += ["", f"Links found in the message ({len(report.links)}):"]
        for n, link in enumerate(report.links, 1):
            lines += _link_block(link, n)
    lines += _notes(v) + _advice(v) + [""] + _wrap(FOOTER, "")
    return defang_text("\n".join(lines))


def _link_block(link: UrlReport, n: int) -> list[str]:
    lines = _wrap(link.defanged, "     ", f"  {n}. ")
    if link.display_text:
        lines += _wrap(f'Shown as: "{link.display_text}"', "     ")
    lines.append(f"     Link verdict: {link.verdict.level}")
    for f in link.verdict.reasons:
        lines += _wrap(f.title, "         ", f"       - [{f.severity.upper()}] ")
    return lines


def render_url_report(link: UrlReport) -> str:
    v = link.verdict
    lines = _title("PhishLens: link analysis") + [""]
    lines += _wrap(link.defanged, "              ", "Link:         ")
    if link.host:
        ascii_host = domains.to_ascii(link.host)
        unicode_host = domains.to_unicode(link.host)
        site = ascii_host if ascii_host == unicode_host else f"{ascii_host} (displays as {unicode_host})"
        lines += _wrap(site, "              ", "Real site:    ")
    if link.display_text:
        lines += _wrap(f'"{link.display_text}"', "              ", "Shown as:     ")
    lines += [""] + _verdict_lines(v) + _reasons(v) + _notes(v) + _advice(v)
    lines += [""] + _wrap(FOOTER, "")
    return defang_text("\n".join(lines))


def _finding_to_dict(finding) -> dict:
    return {
        "severity": finding.severity,
        "title": defang_text(finding.title),
        "detail": defang_text(finding.detail),
    }


def _verdict_to_dict(verdict: Verdict) -> dict:
    return {
        "level": verdict.level,
        "points": verdict.points,
        "summary": defang_text(verdict.summary),
        "reasons": [_finding_to_dict(f) for f in verdict.reasons],
        "notes": [_finding_to_dict(f) for f in verdict.notes],
        "advice": [defang_text(tip) for tip in verdict.advice],
    }


def url_report_to_dict(link: UrlReport) -> dict:
    ascii_host = domains.to_ascii(link.host) if link.host else ""
    unicode_host = domains.to_unicode(link.host) if link.host else ""
    return {
        "url": link.defanged,
        "host": defang_domain(ascii_host) if ascii_host else "",
        "unicode_host": defang_domain(unicode_host) if unicode_host else "",
        "display_text": defang_text(link.display_text) if link.display_text else None,
        "verdict": _verdict_to_dict(link.verdict),
    }


def header_report_to_dict(report: HeaderReport, source: str | None = None) -> dict:
    hop = report.first_hop
    first_hop = None
    if hop:
        first_hop = {
            "helo": defang_domain(hop.helo) if hop.helo else "",
            "rdns": defang_domain(hop.rdns) if hop.rdns else "",
            "ip": defang_domain(hop.ip) if hop.ip else "",
            "by": defang_domain(hop.by) if hop.by else "",
        }
    sender = report.from_addr
    payload = {
        "verdict": _verdict_to_dict(report.verdict),
        "sender": {
            "from_display": defang_text(sender.display) if sender and sender.display else "",
            "from_address": defang_email(sender.address) if sender and sender.address else "",
            "reply_to": [defang_email(r.address) for r in report.reply_to],
            "return_path": defang_email(report.return_path) if report.return_path else "",
            "message_id": defang_email(report.message_id) if report.message_id else "",
            "subject": defang_text(report.subject) if report.subject else "",
            "first_hop": first_hop,
            "hops_count": len(report.hops),
        },
        "auth": {
            name: {
                "status": report.auth[name].status,
                "explanation": defang_text(report.auth[name].explanation),
            }
            for name in ("SPF", "DKIM", "DMARC")
            if name in report.auth
        },
        "links": [url_report_to_dict(link) for link in report.links],
    }
    if source is not None:
        payload["source"] = source
    return payload


def render_json(data) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


def render_batch_report(items: list[tuple[str, HeaderReport]]) -> str:
    if not items:
        return "PhishLens: no messages found to analyze."
    if len(items) == 1:
        source, report = items[0]
        header = f"Source: {source}"
        return f"{header}\n\n{render_header_report(report)}"
    parts = [f"PhishLens: analyzed {len(items)} message(s)."]
    for idx, (source, report) in enumerate(items, 1):
        parts += [
            "",
            "#" * WIDTH,
            f"# Message {idx} of {len(items)}: {source} [{report.verdict.level}]",
            "#" * WIDTH,
            "",
            render_header_report(report),
        ]
    return "\n".join(parts)
