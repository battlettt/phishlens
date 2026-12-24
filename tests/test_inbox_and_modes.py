"""Tests for direct .eml/.mbox inspection, scan-dir, local watch, and opt-in IMAP."""

from __future__ import annotations

import base64
import io
import json
import os
import re
import socket
import tempfile
from pathlib import Path

from phishlens.cli import main
from phishlens.inbox import inspect_file, scan_directory, split_mbox
from phishlens.integrations import imap_client
from phishlens.integrations.watcher import scan_once
from phishlens.samples import LEGITIMATE_SAMPLE, PHISHING_SAMPLE
from phishlens.verdict import LIKELY_PHISHING, LOOKS_SAFE, SUSPICIOUS

LIVE_LINK = re.compile(
    r"(?i)\b(?:https?|ftp)://|\bwww\.[a-z]|[a-z0-9-]\.(?:com|net|org|top|ly|example)\b"
)


def run_cli(argv, stdin_text=""):
    out = io.StringIO()
    err = io.StringIO()
    code = main(argv, stdin=io.StringIO(stdin_text), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def make_multipart_eml() -> str:
    html_body = (
        '<html><body><p>Please verify your account at '
        '<a href="http://paypal.com.verify-login.top/signin">https://www.paypal.com/signin</a>.'
        "</p></body></html>"
    )
    b64_html = base64.b64encode(html_body.encode("utf-8")).decode("ascii")
    return (
        "Received: from vps.random-mailer.top (unknown [198.51.100.88]) by mx.example.org; "
        "Mon, 2 Nov 2026 12:00:00 +0000\n"
        "Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=bounce@random-mailer.top; "
        "dkim=none; dmarc=fail (p=reject) header.from=paypal.com\n"
        "Return-Path: <bounce@random-mailer.top>\n"
        'From: "PayPal Billing" <service@paypal.com>\n'
        "To: user@example.org\n"
        "Subject: Action required on your PayPal account\n"
        "Message-ID: <mime123@random-mailer.top>\n"
        "MIME-Version: 1.0\n"
        'Content-Type: multipart/alternative; boundary="bnd-phishlens"\n'
        "\n"
        "--bnd-phishlens\n"
        'Content-Type: text/plain; charset="utf-8"\n'
        "\n"
        "Check your account via https://bit.ly/99verify\n"
        "--bnd-phishlens\n"
        'Content-Type: text/html; charset="utf-8"\n'
        "Content-Transfer-Encoding: base64\n"
        "\n"
        f"{b64_html}\n"
        "--bnd-phishlens--\n"
    )


# --- .eml and .mbox inspection ------------------------------------------------

def test_inspect_multipart_eml_extracts_headers_and_encoded_html_links():
    with tempfile.TemporaryDirectory() as tmp:
        eml_path = Path(tmp) / "suspicious.eml"
        eml_path.write_text("\ufeff" + make_multipart_eml(), encoding="utf-8")

        results = inspect_file(eml_path)
        assert len(results) == 1
        report = results[0].report
        assert report.verdict.level == LIKELY_PHISHING
        urls = [link.url for link in report.links]
        assert "http://paypal.com.verify-login.top/signin" in urls
        assert "https://bit.ly/99verify" in urls

        code, out, err = run_cli(["inspect", str(eml_path)])
        assert code == 0, err
        assert "VERDICT: LIKELY PHISHING" in out
        assert not LIVE_LINK.search(out)

        code_j, out_j, err_j = run_cli(["inspect", str(eml_path), "--json"])
        assert code_j == 0, err_j
        assert not LIVE_LINK.search(out_j)
        data = json.loads(out_j)
        assert data["verdict"]["level"] == LIKELY_PHISHING
        assert len(data["links"]) == 2
        assert data["auth"]["DMARC"]["status"] == "FAIL"


def test_inspect_mbox_archive_parses_multiple_messages_without_writing():
    mbox_text = (
        "From bounce@mailer-notify.top Mon Nov  2 16:14:09 2026\n"
        + PHISHING_SAMPLE.rstrip("\n")
        + "\n\n"
        "From bounces+1234567@sgmail.github.com Mon Nov  2 09:02:13 2026\n"
        + LEGITIMATE_SAMPLE.rstrip("\n")
        + "\n>From escaped line in body\n"
    )
    chunks = split_mbox(mbox_text)
    assert len(chunks) == 2
    assert "\nFrom escaped line in body" in chunks[1]

    with tempfile.TemporaryDirectory() as tmp:
        mbox_path = Path(tmp) / "inbox.mbox"
        mbox_path.write_text(mbox_text, encoding="utf-8")
        before = set(os.listdir(tmp))

        code, out, err = run_cli(["inspect", str(mbox_path), "--json"])
        assert code == 0, err
        assert set(os.listdir(tmp)) == before  # no lock or temp files created
        assert not LIVE_LINK.search(out)

        payload = json.loads(out)
        assert payload["count"] == 2
        levels = [m["verdict"]["level"] for m in payload["messages"]]
        assert levels == [LIKELY_PHISHING, LOOKS_SAFE]


# --- scan-dir (folder and Maildir) --------------------------------------------

def test_scan_dir_handles_maildir_layout_and_skips_tmp_and_sidecars():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "new").mkdir()
        (root / "cur").mkdir()
        (root / "tmp").mkdir()

        (root / "new" / "1730560001.M1P1.host").write_text(PHISHING_SAMPLE, encoding="utf-8")
        # Windows cannot store ':' in a filename; Maildir flags then live after '!'.
        cur_name = "1730560002.M2P2.host!2,S" if os.name == "nt" else "1730560002.M2P2.host:2,S"
        (root / "cur" / cur_name).write_text(LEGITIMATE_SAMPLE, encoding="utf-8")
        (root / "tmp" / "partial.eml").write_text(PHISHING_SAMPLE, encoding="utf-8")
        (root / "new" / "ignore.phishlens.json").write_text("{}", encoding="utf-8")
        (root / "new" / ".hidden").write_text(PHISHING_SAMPLE, encoding="utf-8")

        messages, errors = scan_directory(root)
        assert errors == []
        assert len(messages) == 2
        assert {m.report.verdict.level for m in messages} == {LIKELY_PHISHING, LOOKS_SAFE}

        code, out, err = run_cli(["scan-dir", str(root), "--json"])
        assert code == 0, err
        assert not LIVE_LINK.search(out)
        data = json.loads(out)
        assert data["count"] == 2


def test_scan_dir_recursive_and_non_recursive_folder():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sub = root / "nested"
        sub.mkdir()
        (root / "a.eml").write_text(LEGITIMATE_SAMPLE, encoding="utf-8")
        (sub / "b.eml").write_text(PHISHING_SAMPLE, encoding="utf-8")
        (root / "bad.eml").write_text("not an email at all", encoding="utf-8")

        code_rec, out_rec, _ = run_cli(["scan-dir", str(root), "--json"])
        assert code_rec == 0
        rec = json.loads(out_rec)
        assert rec["count"] == 2
        assert len(rec["errors"]) == 1

        code_flat, out_flat, _ = run_cli(["scan-dir", str(root), "--no-recursive", "--json"])
        assert code_flat == 0
        flat = json.loads(out_flat)
        assert flat["count"] == 1
        assert flat["messages"][0]["verdict"]["level"] == LOOKS_SAFE


# --- watch (--once, incremental drops, sidecars, filtering) -------------------

def test_watch_once_writes_defanged_json_and_text_sidecars():
    with tempfile.TemporaryDirectory() as tmp:
        drop_dir = Path(tmp) / "drop"
        sidecar_dir = Path(tmp) / "verdicts"
        drop_dir.mkdir()
        (drop_dir / "phish.eml").write_text(PHISHING_SAMPLE, encoding="utf-8")
        (drop_dir / "legit.eml").write_text(LEGITIMATE_SAMPLE, encoding="utf-8")

        code, out, err = run_cli([
            "watch", str(drop_dir), "--once",
            "--sidecar-dir", str(sidecar_dir),
            "--sidecar-format", "json",
            "--min-verdict", "suspicious",
            "--json",
        ])
        assert code == 0, err
        assert not LIVE_LINK.search(out)

        data = json.loads(out)
        assert data["count"] == 1
        event = data["events"][0]
        assert event["messages"][0]["verdict"]["level"] == LIKELY_PHISHING
        sidecar_path = Path(event["sidecar"])
        assert sidecar_path.exists()
        sidecar_text = sidecar_path.read_text(encoding="utf-8")
        assert not LIVE_LINK.search(sidecar_text)
        assert json.loads(sidecar_text)["verdict"]["level"] == LIKELY_PHISHING

        # Also test text sidecar output.
        text_dir = Path(tmp) / "verdicts_txt"
        code_t, out_t, err_t = run_cli([
            "watch", str(drop_dir), "--once",
            "--sidecar-dir", str(text_dir),
            "--sidecar-format", "text",
        ])
        assert code_t == 0, err_t
        assert not LIVE_LINK.search(out_t)
        txt_sidecar = text_dir / "phish.eml.phishlens.txt"
        assert txt_sidecar.exists()
        txt_content = txt_sidecar.read_text(encoding="utf-8")
        assert "VERDICT: LIKELY PHISHING" in txt_content
        assert not LIVE_LINK.search(txt_content)


def test_watch_incremental_scan_only_processes_newly_dropped_files():
    with tempfile.TemporaryDirectory() as tmp:
        drop_dir = Path(tmp)
        (drop_dir / "first.eml").write_text(LEGITIMATE_SAMPLE, encoding="utf-8")
        seen = {}

        events1, errors1 = scan_once(drop_dir, seen)
        assert errors1 == []
        assert len(events1) == 1

        # Second pass with no changes produces no duplicate events.
        events2, errors2 = scan_once(drop_dir, seen)
        assert errors2 == []
        assert events2 == []

        # Dropping a new phishing email triggers a fresh event.
        (drop_dir / "second.eml").write_text(PHISHING_SAMPLE, encoding="utf-8")
        events3, errors3 = scan_once(drop_dir, seen)
        assert errors3 == []
        assert len(events3) == 1
        assert events3[0].messages[0].report.verdict.level == LIKELY_PHISHING


def test_inspect_scan_dir_and_watch_make_zero_network_connections():
    def refuse(*args, **kwargs):
        raise AssertionError("Offline mode attempted a network connection")

    saved = (socket.socket.connect, socket.create_connection, socket.getaddrinfo)
    socket.socket.connect, socket.create_connection, socket.getaddrinfo = refuse, refuse, refuse
    try:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mail.eml"
            p.write_text(make_multipart_eml(), encoding="utf-8")
            assert run_cli(["inspect", str(p)])[0] == 0
            assert run_cli(["scan-dir", tmp])[0] == 0
            assert run_cli(["watch", tmp, "--once"])[0] == 0
    finally:
        socket.socket.connect, socket.create_connection, socket.getaddrinfo = saved


# --- opt-in read-only IMAP checker (mocked) -----------------------------------

class FakeIMAP:
    def __init__(self, messages_by_id: dict[bytes, bytes]):
        self.messages_by_id = messages_by_id
        self.calls: list[tuple] = []
        self.logged_out = False

    def login(self, user, password):
        self.calls.append(("login", user, bool(password)))
        return ("OK", [b"Logged in"])

    def select(self, mailbox, readonly=False):
        self.calls.append(("select", mailbox, readonly))
        return ("OK", [str(len(self.messages_by_id)).encode()])

    def search(self, charset, criterion):
        self.calls.append(("search", criterion))
        ids = b" ".join(sorted(self.messages_by_id.keys(), key=lambda x: int(x)))
        return ("OK", [ids])

    def fetch(self, msg_id, spec):
        self.calls.append(("fetch", msg_id, spec))
        raw = self.messages_by_id[msg_id]
        return ("OK", [(b"1 (BODY[] {100})", raw), b")"])

    def logout(self):
        self.calls.append(("logout",))
        self.logged_out = True
        return ("BYE", [b"Logged out"])


def test_imap_uses_readonly_examine_and_body_peek_and_disconnects_before_analysis():
    fake = FakeIMAP({
        b"1": LEGITIMATE_SAMPLE.encode("utf-8"),
        b"2": PHISHING_SAMPLE.encode("utf-8"),
        b"3": make_multipart_eml().encode("utf-8"),
    })

    messages, errors = imap_client.fetch_and_analyze_imap(
        host="imap.example.org",
        user="alex@example.org",
        password="app-password",
        mailbox="INBOX",
        limit=2,
        unread_only=True,
        imap_factory=lambda host, port: fake,
    )
    assert errors == []
    assert fake.logged_out is True
    assert ("select", "INBOX", True) in fake.calls
    assert ("search", "UNSEEN") in fake.calls
    fetch_calls = [c for c in fake.calls if c[0] == "fetch"]
    assert len(fetch_calls) == 2
    assert all(c[2] == "(BODY.PEEK[])" for c in fetch_calls)
    assert [m.report.verdict.level for m in messages] == [LIKELY_PHISHING, LIKELY_PHISHING]


def test_imap_cli_subcommand_with_mocked_factory_and_env_password(monkeypatch):
    fake = FakeIMAP({
        b"10": LEGITIMATE_SAMPLE.encode("utf-8"),
        b"11": PHISHING_SAMPLE.encode("utf-8"),
    })
    monkeypatch.setenv("PHISHLENS_TEST_IMAP_PW", "secret-token")
    monkeypatch.setattr(imap_client, "_default_imap_factory", lambda host, port: fake)

    code, out, err = run_cli([
        "imap",
        "--host", "imap.example.org",
        "--user", "alex@example.org",
        "--password-env", "PHISHLENS_TEST_IMAP_PW",
        "--limit", "5",
        "--json",
    ])
    assert code == 0, err
    assert not LIVE_LINK.search(out)
    payload = json.loads(out)
    assert payload["count"] == 2
    assert [m["verdict"]["level"] for m in payload["messages"]] == [LIKELY_PHISHING, LOOKS_SAFE]
    assert ("select", "INBOX", True) in fake.calls


def test_imap_cli_requires_password_when_non_interactive(monkeypatch):
    monkeypatch.delenv("PHISHLENS_MISSING_PW", raising=False)
    code, out, err = run_cli([
        "imap",
        "--host", "imap.example.org",
        "--user", "alex@example.org",
        "--password-env", "PHISHLENS_MISSING_PW",
    ])
    assert code == 2
    assert "PHISHLENS_MISSING_PW" in err


def test_watch_write_sidecars_in_place_does_not_retrigger_on_sidecar():
    with tempfile.TemporaryDirectory() as tmp:
        drop_dir = Path(tmp)
        eml = drop_dir / "alert.eml"
        eml.write_text(PHISHING_SAMPLE, encoding="utf-8")
        seen = {}

        events1, errors1 = scan_once(drop_dir, seen, write_sidecars=True, sidecar_format="json")
        assert errors1 == []
        assert len(events1) == 1
        assert events1[0].sidecar == drop_dir / "alert.eml.phishlens.json"
        assert events1[0].sidecar.exists()

        # Re-scanning the same directory must ignore the generated .phishlens.json sidecar.
        events2, errors2 = scan_once(drop_dir, seen, write_sidecars=True, sidecar_format="json")
        assert errors2 == []
        assert events2 == []


def test_quoted_printable_eml_body_links_extracted():
    qp_eml = (
        "Received: from mail.contoso.com (mail.contoso.com [203.0.113.5]) by mx.example.org; "
        "Mon, 2 Nov 2026 10:00:00 +0000\n"
        "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=a@contoso.com; "
        "dkim=pass header.d=contoso.com; dmarc=pass header.from=contoso.com\n"
        "Return-Path: <a@contoso.com>\n"
        "From: Alex <alex@contoso.com>\n"
        "Subject: Invoice\n"
        "Message-ID: <qp1@contoso.com>\n"
        "MIME-Version: 1.0\n"
        'Content-Type: text/html; charset="utf-8"\n'
        "Content-Transfer-Encoding: quoted-printable\n"
        "\n"
        '<p>Sign in at <a href=3D"http://paypa1.com/login">https://www.paypal.com</a></p>\n'
    )
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "qp.eml"
        path.write_text(qp_eml, encoding="utf-8")
        results = inspect_file(path)
        assert len(results) == 1
        assert results[0].report.verdict.level == LIKELY_PHISHING
        assert results[0].report.links[0].url == "http://paypa1.com/login"
