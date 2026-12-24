"""Lens demo copies, HTML report, and engine-gap cases."""

from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path

from phishlens.cli import main
from phishlens.headers import analyze_headers
from phishlens.html_report import render_html_report
from phishlens.samples import PHISHING_SAMPLE
from phishlens.verdict import LIKELY_PHISHING, LOOKS_SAFE

ROOT = Path(__file__).resolve().parent.parent


def test_demo_engine_copy_matches_shared_engine():
    shared = (ROOT / "extensions" / "shared" / "engine.js").read_bytes()
    copied = (ROOT / "demo" / "engine.js").read_bytes()
    assert hashlib.sha256(shared).hexdigest() == hashlib.sha256(copied).hexdigest()


def test_bench_textures_exist():
    demo = ROOT / "demo"
    for name in ("laid-letter.jpg", "laid-envelope.jpg", "blotter.png", "wax-ok.png", "wax-broken.png", "wax-missing.png", "postmark.png"):
        path = demo / name
        assert path.is_file()
        assert path.stat().st_size > 1000


def test_demo_slowly_copy_matches_kit():
    # The shared kit is published at https://battlettt.github.io/kit/slowly.js.
    # Update this hash when the vendored copy is refreshed.
    text = (ROOT / "demo" / "slowly.js").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(text).hexdigest() == "eb94b69c8931257147b096bb71f94f5d235236aec1938b29a405efbf03194d0a"


def test_html_report_is_self_contained_and_offline():
    html = render_html_report(PHISHING_SAMPLE, source="sample.eml")
    assert "connect-src 'none'" in html
    assert "PHISHLENS_REPORT" in html
    assert "PhishLens.analyzeHeaders" in html or "analyzeHeaders" in html
    assert 'src="engine.js"' not in html
    assert 'href="lens.css"' not in html
    assert "connect-src 'none'" in html
    assert "data:image/png;base64," in html
    assert "url(laid-letter.jpg)" not in html
    assert "url(laid-envelope.jpg)" not in html
    assert "url(blotter.png)" not in html
    assert "data:image/jpeg;base64," in html
    assert "url(wax-ok.png)" not in html
    assert "url(wax-broken.png)" not in html
    assert "url(wax-missing.png)" not in html
    assert "url(postmark.png)" not in html


def test_report_command_writes_html(tmp_path=None):
    with tempfile.TemporaryDirectory() as tmp:
        eml = Path(tmp) / "note.eml"
        out = Path(tmp) / "note.html"
        eml.write_text(PHISHING_SAMPLE, encoding="utf-8")
        import io
        stdout = io.StringIO()
        code = main(["report", str(eml), "--html", "-o", str(out)], stdout=stdout)
        assert code == 0
        text = out.read_text(encoding="utf-8")
        assert "connect-src 'none'" in text
        assert "window.PHISHLENS_REPORT" in text


def test_compromised_authenticated_mail_looks_safe_to_the_engine():
    raw = """\
Received: from o7.sgmail.github.com (o7.sgmail.github.com [203.0.113.45])
        by mx.example.org; Fri, 6 Nov 2026 10:00:00 +0000
Authentication-Results: mx.example.org;
       dkim=pass header.d=github.com;
       spf=pass smtp.mailfrom=bounces@sgmail.github.com;
       dmarc=pass (p=REJECT) header.from=github.com
Return-Path: <bounces@sgmail.github.com>
From: GitHub <noreply@github.com>
To: jordan.lee@example.org
Subject: Action required: confirm your password
Message-ID: <gh-confirm-9@github.com>

We need you to confirm your password to keep the account open.
Type it at https://github.com/login if you still use this account.
"""
    report = analyze_headers(raw)
    assert report.verdict.level == LOOKS_SAFE


def test_hidden_css_case_is_phishing():
    raw = """\
Received: from mail.northwind.test (mail.northwind.test [203.0.113.61])
        by mx.example.org; Wed, 4 Nov 2026 14:22:00 +0000
Authentication-Results: mx.example.org;
       spf=pass smtp.mailfrom=hr@northwind.test;
       dkim=pass header.d=northwind.test;
       dmarc=pass header.from=northwind.test
Return-Path: <hr@northwind.test>
From: Northwind HR <hr@northwind.test>
Subject: Updated handbook
Message-ID: <hr-12@northwind.test>
Content-Type: text/html

<p>Please read the updated handbook on the staff site.</p>
<div style="display:none">
Confirm your payroll password at
<a href="https://payroll-northwind.test/login">https://northwind.test/hr</a>
</div>
"""
    report = analyze_headers(raw)
    assert report.verdict.level == LIKELY_PHISHING
