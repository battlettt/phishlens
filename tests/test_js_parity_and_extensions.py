"""Automated Python <-> JS parity tests plus extension manifest & security checks."""

from __future__ import annotations

import base64
import json
import re
import subprocess
from pathlib import Path

from phishlens import domains
from phishlens.headers import analyze_headers
from phishlens.samples import LEGITIMATE_SAMPLE, PHISHING_SAMPLE
from phishlens.urls import analyze_url

ROOT = Path(__file__).resolve().parent.parent
SHARED_ENGINE = ROOT / "extensions" / "shared" / "engine.js"
LIVE_LINK = re.compile(
    r"(?i)\b(?:https?|ftp)://|\bwww\.[a-z]|[a-z0-9-]\.(?:com|net|org|top|ly|example)\b"
)

GOOD_AUTH = (
    "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=bounce@{d}; "
    "dkim=pass header.d={d}; dmarc=pass header.from={d}"
)


def make_msg(
    from_="Alex Wu <alex@contoso.com>",
    auth=GOOD_AUTH.format(d="contoso.com"),
    return_path="<bounce@contoso.com>",
    received="from mail.contoso.com (mail.contoso.com [203.0.113.5]) by mx.example.org; "
             "Mon, 2 Nov 2026 10:00:00 +0000",
    extra="",
    body="",
):
    lines = []
    if received:
        lines.append(f"Received: {received}")
    if auth:
        lines.append(auth)
    if return_path:
        lines.append(f"Return-Path: {return_path}")
    if from_:
        lines.append(f"From: {from_}")
    lines += ["To: jordan@example.org", "Subject: Hello", "Message-ID: <abc123@contoso.com>"]
    if extra:
        lines.append(extra)
    text = "\n".join(lines) + "\n"
    return text + ("\n" + body if body else "")


def run_node(script: str, payload: dict | list | str | None = None) -> dict:
    proc = subprocess.run(
        ["node", "-e", script],
        input=json.dumps(payload) if payload is not None else "",
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=ROOT,
        timeout=30,
    )
    assert proc.returncode == 0, f"Node failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
    return json.loads(proc.stdout)


# --- Python <-> JS Parity Tests (URLs) ----------------------------------------

URL_FIXTURES = [
    ("https://github.com/battlettt/phishlens", None),
    ("https://www.amazon.co.uk/orders", None),
    ("https://login.microsoftonline.com/common/oauth2", None),
    ("https://www.paypal.com@evil.example/login", None),
    ("http://accounts.google.com:secure@198.51.100.5/", None),
    (f"https://{domains.to_ascii('pаypal.com')}/signin", None),
    ("https://аpple.com/", None),
    ("https://198.51.100.23/account", None),
    ("http://[2001:db8::1]/", None),
    ("http://3325256727/", None),
    ("http://0xC6336417/", None),
    ("http://0306.0063.0144.0027/", None),
    ("https://bit.ly/3abcXYZ", None),
    ("tinyurl.com/y7x8z9", None),
    ("http://secure-update.example/x", "https://www.chase.com/login"),
    ("https://www.chase.com/login", "chase.com"),
    ("https://contoso.us4.list-manage.com/track/click?u=1", "www.contoso.com/sale"),
    ("https://www.paypal.com.account.verify.session-id.example/", None),
    ("https://best-deals.xyz/", None),
    ("https://paypa1.com/", None),
    ("https://rnicrosoft.com/", None),
    ("https://netfliix.com/", None),
    ("https://paypal-secure-login.com/", None),
    ("https://a-b-c-d-login.example/", None),
    ("http://example-bank.com/secure/login.php", None),
    ("https://example.com:8443/", None),
    ("javascript:alert(document.cookie)", None),
    ("data:text/html;base64,PHNjcmlwdD4=", None),
    ("https://www.google.com/url?q=https%3A%2F%2Fevil.example%2Flogin", None),
    ("https://%70%61%79%70%61%6c.evil.example/", None),
    ("https://evil.example\\@paypal.com/", None),
    ("hxxps://paypa1[.]com/login", None),
    ("https://pay\u200bpal.example/login", None),
]


def test_python_js_url_parity():
    js_results = run_node(
        """
        const fs = require("fs");
        const pl = require("./extensions/shared/engine.js");
        const cases = JSON.parse(fs.readFileSync(0, "utf8"));
        const out = cases.map(([url, label]) => pl.analyzeUrl(url, label));
        console.log(JSON.stringify(out));
        """,
        [[u, l] for u, l in URL_FIXTURES],
    )
    assert len(js_results) == len(URL_FIXTURES)

    for (url, label), js in zip(URL_FIXTURES, js_results):
        py = analyze_url(url, label)
        assert py.defanged == js["defanged"], (url, py.defanged, js["defanged"])
        assert py.host == js["host"], (url, py.host, js["host"])
        assert py.verdict.level == js["verdict"]["level"], (url, py.verdict.level, js["verdict"]["level"])
        assert py.verdict.points == js["verdict"]["points"], (url, py.verdict.points, js["verdict"]["points"])
        py_reasons = [(f.severity, f.title, f.detail) for f in py.verdict.reasons]
        js_reasons = [(f["severity"], f["title"], f["detail"]) for f in js["verdict"]["reasons"]]
        assert py_reasons == js_reasons, f"URL mismatch for {url!r}:\nPY: {py_reasons}\nJS: {js_reasons}"


# --- Python <-> JS Parity Tests (Headers & Emails) ----------------------------

def _build_header_fixtures() -> list[tuple[str, str]]:
    idn_fake = domains.to_ascii("аpple.com")
    b64_html = base64.b64encode(
        b'<a href="http://paypal.com.check-account.top/login">https://www.paypal.com</a>'
    ).decode("ascii")
    multipart_eml = (
        make_msg(
            extra='MIME-Version: 1.0\nContent-Type: multipart/alternative; boundary="b1"',
            body=(
                "--b1\n"
                'Content-Type: text/plain; charset="utf-8"\n\n'
                "Please visit https://bit.ly/abc123\n"
                "--b1\n"
                'Content-Type: text/html; charset="utf-8"\n'
                "Content-Transfer-Encoding: base64\n\n"
                f"{b64_html}\n"
                "--b1--\n"
            ),
        )
    )
    return [
        ("phishing_sample", PHISHING_SAMPLE),
        ("legitimate_sample", LEGITIMATE_SAMPLE),
        ("clean_authenticated", make_msg()),
        ("from_return_path_mismatch_no_auth", make_msg(auth="", return_path="<x@bulk-sender.biz>")),
        (
            "esp_return_path_dmarc_pass",
            make_msg(
                auth="Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=b@esp-mail.net; "
                     "dkim=pass header.d=contoso.com; dmarc=pass header.from=contoso.com",
                return_path="<b@esp-mail.net>",
            ),
        ),
        ("reply_to_free_mail", make_msg(extra="Reply-To: payments.desk@gmail.com")),
        (
            "brand_display_spoof",
            make_msg(
                from_='"PayPal Service" <alerts@account-notice.net>',
                auth="",
                return_path="<alerts@account-notice.net>",
            ),
        ),
        (
            "brand_from_gmail",
            make_msg(
                from_="Google Accounts <google.accounts.team@gmail.com>",
                auth=GOOD_AUTH.format(d="gmail.com"),
                return_path="<google.accounts.team@gmail.com>",
            ),
        ),
        (
            "display_address_spoof",
            make_msg(from_='"security@microsoft.com" <ms-alert@notify-center.ru>'),
        ),
        (
            "encoded_display_name",
            make_msg(from_="=?utf-8?B?UGF5UGFs?= <help@random-host.io>"),
        ),
        (
            "role_word_free_mail",
            make_msg(
                from_="IT Support Desk <it.support.desk@outlook.com>",
                auth=GOOD_AUTH.format(d="outlook.com"),
                return_path="<it.support.desk@outlook.com>",
            ),
        ),
        (
            "lookalike_from_digit",
            make_msg(
                from_="Billing <billing@paypa1.com>",
                auth=GOOD_AUTH.format(d="paypa1.com"),
                return_path="<b@paypa1.com>",
            ),
        ),
        (
            "idn_homograph_from",
            make_msg(
                from_=f"Apple <id@{idn_fake}>",
                auth=GOOD_AUTH.format(d=idn_fake),
                return_path=f"<b@{idn_fake}>",
            ),
        ),
        (
            "first_hop_helo_lie",
            make_msg(
                auth="",
                received="from mail.contoso.com (host-77.botnet.example [198.51.100.77]) "
                         "by mx.example.org; Mon, 2 Nov 2026 10:00:00 +0000",
            ),
        ),
        (
            "private_hop_skipped",
            "Received: from mx.example.org (mx.example.org [203.0.113.1]) by mail.example.org; "
            "Mon, 2 Nov 2026 10:00:05 +0000\n"
            "Received: from mail.contoso.com (mail.contoso.com [203.0.113.5]) by mx.example.org; "
            "Mon, 2 Nov 2026 10:00:03 +0000\n"
            "Received: from laptop (unknown [192.168.1.20]) by mail.contoso.com; "
            "Mon, 2 Nov 2026 10:00:01 +0000\n"
            + make_msg(received=""),
        ),
        (
            "out_of_order_timestamps",
            "Received: from mx.example.org (mx.example.org [203.0.113.1]) by mail.example.org; "
            "Mon, 2 Nov 2026 08:00:00 +0000\n"
            + make_msg(
                received="from mail.contoso.com (mail.contoso.com [203.0.113.5]) "
                         "by mx.example.org; Mon, 2 Nov 2026 10:00:00 +0000"
            ),
        ),
        (
            "all_auth_failing",
            make_msg(
                auth="Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=contoso.com; "
                     "dkim=fail header.d=contoso.com; dmarc=fail (p=REJECT) header.from=contoso.com"
            ),
        ),
        (
            "dmarc_pass_wrong_domain",
            make_msg(
                auth="Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=evil.example; "
                     "dkim=pass header.d=evil.example; dmarc=pass header.from=evil.example"
            ),
        ),
        (
            "fake_lower_auth_header",
            make_msg(
                auth="Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=contoso.com; "
                     "dkim=none; dmarc=fail header.from=contoso.com\n"
                     "Authentication-Results: contoso.com; spf=pass; dkim=pass; dmarc=pass"
            ),
        ),
        (
            "authenticated_newsletter_tracking_link",
            make_msg(
                extra="Content-Type: text/html",
                body='<a href="https://contoso.us4.list-manage.com/track/click?u=1">www.contoso.com/sale</a>',
            ),
        ),
        (
            "quoted_printable_html",
            make_msg(
                extra='MIME-Version: 1.0\nContent-Type: text/html; charset="utf-8"\nContent-Transfer-Encoding: quoted-printable',
                body='<p>Check <a href=3D"http://paypa1.com/login">https://www.paypal.com</a></p>',
            ),
        ),
        ("multipart_mime_base64_html", multipart_eml),
        (
            "css_hidden_html",
            make_msg(
                extra="Content-Type: text/html",
                body='<p>Hello</p><div style="display:none">'
                     '<a href="https://evil.example/login">https://www.paypal.com</a></div>',
            ),
        ),
        (
            "invisible_subject",
            make_msg().replace("Subject: Hello", "Subject: Pay\u200bPal receipt"),
        ),
    ]


def test_python_js_header_parity():
    fixtures = _build_header_fixtures()
    js_results = run_node(
        """
        const fs = require("fs");
        const pl = require("./extensions/shared/engine.js");
        const cases = JSON.parse(fs.readFileSync(0, "utf8"));
        const out = cases.map(([name, raw]) => ({ name, report: pl.analyzeHeaders(raw) }));
        console.log(JSON.stringify(out));
        """,
        [[name, raw] for name, raw in fixtures],
    )

    for (name, raw), item in zip(fixtures, js_results):
        py = analyze_headers(raw)
        js = item["report"]
        assert py.verdict.level == js["verdict"]["level"], f"{name}: verdict mismatch"
        assert py.verdict.points == js["verdict"]["points"], f"{name}: points mismatch"

        py_auth = {k: (v.status, v.explanation) for k, v in py.auth.items()}
        js_auth = {k: (v["status"], v["explanation"]) for k, v in js["auth"].items()}
        assert py_auth == js_auth, f"{name}: auth mismatch:\nPY: {py_auth}\nJS: {js_auth}"

        py_reasons = [(f.severity, f.title, f.detail) for f in py.verdict.reasons]
        js_reasons = [(f["severity"], f["title"], f["detail"]) for f in js["verdict"]["reasons"]]
        assert py_reasons == js_reasons, f"{name}: reasons mismatch:\nPY: {py_reasons}\nJS: {js_reasons}"

        py_notes = [(f.severity, f.title) for f in py.verdict.notes]
        js_notes = [(f["severity"], f["title"]) for f in js["verdict"]["notes"]]
        assert py_notes == js_notes, f"{name}: notes mismatch:\nPY: {py_notes}\nJS: {js_notes}"

        py_links = [(l.defanged, l.verdict.level) for l in py.links]
        js_links = [(l["defanged"], l["verdict"]["level"]) for l in js["links"]]
        assert py_links == js_links, f"{name}: links mismatch:\nPY: {py_links}\nJS: {js_links}"


# --- Extension runtime behavior tests -----------------------------------------

def test_thunderbird_analyze_message_matches_python():
    full_msg = {
        "headers": {
            "received": [
                "from mail.paypal.com (unknown [198.51.100.77]) by mx.example.org (Postfix); "
                "Mon, 2 Nov 2026 16:14:07 +0000 (UTC)"
            ],
            "authentication-results": [
                "mx.example.org; spf=fail smtp.mailfrom=bounce@mailer-notify.top; "
                "dkim=none; dmarc=none header.from=paypa1-secure.com",
                "paypal.com; spf=pass smtp.mailfrom=paypal.com; dkim=pass header.d=paypal.com; "
                "dmarc=pass header.from=paypal.com",
            ],
            "return-path": ["<bounce@mailer-notify.top>"],
            "from": ['"PayPal Security" <service@paypa1-secure.com>'],
            "reply-to": ["paypal.resolution.team@gmail.com"],
            "subject": ["Your account has been limited - action required"],
            "message-id": ["<20261102161402.7731@mailer-notify.top>"],
        },
        "parts": [
            {
                "contentType": "text/html",
                "body": (
                    '<html><body><a href="http://198.51.100.23:8080/paypal.com/webscr/login.php">'
                    "https://www.paypal.com/signin</a>"
                    '<a href="https://bit.ly/3xPpL2k">Restore access</a></body></html>'
                ),
            }
        ],
    }
    js_report = run_node(
        """
        const fs = require("fs");
        const pl = require("./extensions/thunderbird/engine.js");
        const msg = JSON.parse(fs.readFileSync(0, "utf8"));
        console.log(JSON.stringify(pl.analyzeThunderbirdMessage(msg)));
        """,
        full_msg,
    )
    py_report = analyze_headers(PHISHING_SAMPLE)
    assert js_report["verdict"]["level"] == py_report.verdict.level
    assert js_report["verdict"]["points"] == py_report.verdict.points
    assert len(js_report["links"]) == len(py_report.links) == 2


def test_gmail_addon_code_gs_renders_defanged_cards():
    out = run_node(
        """
        const fs = require("fs");
        globalThis.PhishLens = require("./extensions/gmail-addon/Engine.gs");
        const samples = JSON.parse(fs.readFileSync(0, "utf8"));
        let tokenSet = null;
        globalThis.GmailApp = {
          setCurrentMessageAccessToken(t) { tokenSet = t; },
          getMessageById(id) {
            return { getRawContent() { return samples[id]; } };
          }
        };
        function mockBuilder() {
          const card = { header: null, sections: [] };
          return {
            setHeader(h) { card.header = h; return this; },
            addSection(s) { card.sections.push(s); return this; },
            build() { return card; }
          };
        }
        globalThis.CardService = {
          newCardBuilder: mockBuilder,
          newCardHeader() {
            return {
              setTitle(v) { this.title = v; return this; },
              setSubtitle(v) { this.subtitle = v; return this; }
            };
          },
          newCardSection() {
            return {
              header: "",
              widgets: [],
              setHeader(v) { this.header = v; return this; },
              addWidget(w) { this.widgets.push(w); return this; }
            };
          },
          newTextParagraph() {
            return {
              type: "paragraph",
              setText(v) { this.text = v; return this; }
            };
          },
          newDecoratedText() {
            return {
              type: "decorated",
              setTopLabel(v) { this.topLabel = v; return this; },
              setText(v) { this.text = v; return this; },
              setBottomLabel(v) { this.bottomLabel = v; return this; },
              setWrapText(v) { this.wrap = v; return this; }
            };
          }
        };
        const addon = require("./extensions/gmail-addon/Code.gs");
        const phishCard = addon.onGmailMessageOpen({ gmail: { messageId: "phish", accessToken: "tok-123" } });
        const legitCard = addon.onGmailMessageOpen({ gmail: { messageId: "legit", accessToken: "tok-456" } });
        const errCard = addon.onGmailMessageOpen({});
        console.log(JSON.stringify({ tokenSet, phishCard, legitCard, errCard }));
        """,
        {"phish": PHISHING_SAMPLE, "legit": LEGITIMATE_SAMPLE},
    )
    assert out["tokenSet"] == "tok-456"
    assert "LIKELY PHISHING" in out["phishCard"]["header"]["title"]
    assert "LOOKS SAFE" in out["legitCard"]["header"]["title"]
    assert "Could not inspect" in out["errCard"]["header"]["subtitle"]
    serialized = json.dumps(out)
    assert not LIVE_LINK.search(serialized), LIVE_LINK.search(serialized).group(0)


def test_browser_link_guard_scores_and_defangs_links_locally():
    out = run_node(
        """
        globalThis.PhishLens = require("./extensions/browser-link-guard/engine.js");
        const bg = require("./extensions/browser-link-guard/background.js");
        const results = {
          phish: bg.inspectLinkLocally("http://paypal.com@198.51.100.5:8080/login", "https://www.paypal.com"),
          shortener: bg.inspectLinkLocally("https://bit.ly/3abc", null),
          safe: bg.inspectLinkLocally("https://github.com/battlettt/phishlens", null),
          badges: {
            phish: bg.badgeForVerdict(PhishLens.LIKELY_PHISHING),
            warn: bg.badgeForVerdict(PhishLens.SUSPICIOUS),
            safe: bg.badgeForVerdict(PhishLens.LOOKS_SAFE)
          }
        };
        console.log(JSON.stringify(results));
        """
    )
    assert out["phish"]["verdict"]["level"] == "LIKELY PHISHING"
    assert out["shortener"]["verdict"]["level"] == "SUSPICIOUS"
    assert out["safe"]["verdict"]["level"] == "LOOKS SAFE"
    assert out["badges"]["phish"]["text"] == "PHISH"
    assert out["badges"]["warn"]["text"] == "WARN"
    assert out["badges"]["safe"]["text"] == "SAFE"
    serialized = json.dumps(out)
    assert not LIVE_LINK.search(serialized), LIVE_LINK.search(serialized).group(0)


# --- Manifest, syntax, sync, and security hygiene checks ----------------------

def test_extension_manifests_and_icons_are_valid():
    tb_manifest = json.loads((ROOT / "extensions" / "thunderbird" / "manifest.json").read_text("utf-8"))
    assert tb_manifest["manifest_version"] == 2
    assert "messagesRead" in tb_manifest["permissions"]
    assert "message_display_action" in tb_manifest
    assert "connect-src 'none'" in tb_manifest["content_security_policy"]
    assert (ROOT / "extensions" / "thunderbird" / "icon.svg").is_file()

    gm_manifest = json.loads((ROOT / "extensions" / "gmail-addon" / "appsscript.json").read_text("utf-8"))
    assert gm_manifest["runtimeVersion"] == "V8"
    assert "https://www.googleapis.com/auth/gmail.addons.current.message.readonly" in gm_manifest["oauthScopes"]
    triggers = gm_manifest["addOns"]["gmail"]["contextualTriggers"]
    assert any(t.get("onTriggerFunction") == "onGmailMessageOpen" for t in triggers)

    bg_manifest = json.loads((ROOT / "extensions" / "browser-link-guard" / "manifest.json").read_text("utf-8"))
    assert bg_manifest["manifest_version"] == 3
    assert "contextMenus" in bg_manifest["permissions"]
    assert "host_permissions" not in bg_manifest
    assert "connect-src 'none'" in bg_manifest["content_security_policy"]["extension_pages"]
    for size in ("16", "48", "128"):
        icon_path = ROOT / "extensions" / "browser-link-guard" / bg_manifest["icons"][size]
        assert icon_path.is_file()
        assert icon_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_all_bundled_engine_copies_match_shared_engine():
    shared = SHARED_ENGINE.read_text("utf-8")
    for copy_path in (
        ROOT / "extensions" / "thunderbird" / "engine.js",
        ROOT / "extensions" / "gmail-addon" / "Engine.gs",
        ROOT / "extensions" / "browser-link-guard" / "engine.js",
    ):
        assert copy_path.read_text("utf-8") == shared, f"{copy_path} drifted from shared engine.js"


def test_all_extension_js_and_gs_pass_node_syntax_check_and_have_no_network_or_innerhtml():
    banned = re.compile(r"\b(?:fetch|XMLHttpRequest|UrlFetchApp|WebSocket|sendBeacon|innerHTML|outerHTML)\b")
    files = list((ROOT / "extensions").rglob("*.js")) + list((ROOT / "extensions").rglob("*.gs"))
    assert len(files) >= 8
    for path in files:
        if path.suffix == ".js":
            proc = subprocess.run(["node", "--check", str(path)], capture_output=True, text=True)
        else:
            proc = subprocess.run(
                ["node", "-e", "const fs=require('fs'), vm=require('vm'); new vm.Script(fs.readFileSync(process.argv[1],'utf8'), {filename: process.argv[1]});", str(path)],
                capture_output=True, text=True,
            )
        assert proc.returncode == 0, f"Syntax error in {path}: {proc.stderr}"
        content = path.read_text("utf-8")
        # Ignore comment lines mentioning UrlFetchApp in documentation headers.
        code_lines = "\n".join(
            line for line in content.splitlines()
            if not line.lstrip().startswith(("//", "/*", "*"))
        )
        match = banned.search(code_lines)
        assert not match, f"{path} uses banned API {match.group(0)!r}"
