"""Opt-in read-only local IMAP checker using Python standard library imaplib.

This module is strictly opt-in and only imported when a user runs `phishlens imap`.
It opens the mailbox in read-only EXAMINE mode (`readonly=True`), fetches raw
message bytes with `BODY.PEEK[]` so read status is never modified, closes the
connection, and then passes the raw messages into the zero-network `analyze_headers`
engine. Nothing is stored on disk and no links are ever fetched.
"""

from __future__ import annotations

import imaplib
import ssl
from typing import Any, Callable

from ..headers import NotHeadersError, analyze_headers
from ..inbox import InspectedMessage


def _default_imap_factory(host: str, port: int) -> imaplib.IMAP4_SSL:
    context = ssl.create_default_context()
    return imaplib.IMAP4_SSL(host, port, ssl_context=context)


def _extract_raw_bytes(fetch_data: list[Any]) -> bytes:
    for item in fetch_data:
        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
            return bytes(item[1])
    return b""


def fetch_raw_messages(
    *,
    host: str,
    user: str,
    password: str,
    port: int = 993,
    mailbox: str = "INBOX",
    limit: int = 10,
    unread_only: bool = False,
    imap_factory: Callable[[str, int], Any] | None = None,
) -> list[tuple[str, bytes]]:
    """Fetch raw RFC 5322 messages over read-only IMAP using BODY.PEEK[]."""
    factory = imap_factory or _default_imap_factory
    conn = factory(host, port)
    raw_messages: list[tuple[str, bytes]] = []
    try:
        conn.login(user, password)
        status, _ = conn.select(mailbox, readonly=True)
        if status != "OK":
            raise RuntimeError(f"Could not open mailbox {mailbox!r} in read-only mode")

        criterion = "UNSEEN" if unread_only else "ALL"
        status, search_data = conn.search(None, criterion)
        if status != "OK" or not search_data or not search_data[0]:
            return []

        msg_ids = search_data[0].split()
        if limit > 0:
            msg_ids = msg_ids[-limit:]

        for msg_id in reversed(msg_ids):
            id_text = msg_id.decode("ascii", errors="replace") if isinstance(msg_id, bytes) else str(msg_id)
            status, fetched = conn.fetch(msg_id, "(BODY.PEEK[])")
            if status != "OK" or not fetched:
                continue
            payload = _extract_raw_bytes(fetched)
            if payload:
                raw_messages.append((f"imap:{mailbox}#{id_text}", payload))
    finally:
        try:
            conn.logout()
        except Exception:
            pass
    return raw_messages


def fetch_and_analyze_imap(
    *,
    host: str,
    user: str,
    password: str,
    port: int = 993,
    mailbox: str = "INBOX",
    limit: int = 10,
    unread_only: bool = False,
    imap_factory: Callable[[str, int], Any] | None = None,
) -> tuple[list[InspectedMessage], list[tuple[str, str]]]:
    """Fetch messages read-only, disconnect, then run offline analysis in memory."""
    raw_messages = fetch_raw_messages(
        host=host,
        user=user,
        password=password,
        port=port,
        mailbox=mailbox,
        limit=limit,
        unread_only=unread_only,
        imap_factory=imap_factory,
    )
    results: list[InspectedMessage] = []
    errors: list[tuple[str, str]] = []
    for idx, (source, payload) in enumerate(raw_messages, 1):
        try:
            report = analyze_headers(payload.decode("utf-8", errors="replace"))
            results.append(InspectedMessage(source=source, index=idx, report=report))
        except (NotHeadersError, ValueError) as err:
            errors.append((source, str(err)))
    return results, errors
