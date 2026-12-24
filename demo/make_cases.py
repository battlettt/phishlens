"""Write demo/cases.js from the repo samples plus made-up reserved-domain letters."""

from __future__ import annotations

import json
from pathlib import Path

from phishlens.samples import LEGITIMATE_SAMPLE, PHISHING_SAMPLE

ROOT = Path(__file__).resolve().parent

IT_GMAIL = """\
Delivered-To: jordan.lee@example.org
Received: from mail-sor.example (mail-sor.example [203.0.113.20])
        by mx.example.org; Tue, 3 Nov 2026 11:04:00 +0000
Authentication-Results: mx.example.org;
       spf=pass smtp.mailfrom=it.support.desk@gmail.com;
       dkim=pass header.d=gmail.com;
       dmarc=pass header.from=gmail.com
Return-Path: <it.support.desk@gmail.com>
From: IT Support Desk <it.support.desk@gmail.com>
To: jordan.lee@example.org
Subject: Password expires today
Date: Tue, 3 Nov 2026 11:03:50 +0000
Message-ID: <itdesk-441@gmail.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Your mailbox password expires today. Sign in here to keep access:
https://login.example.test/mail
"""

IDN_APPLE = """\
Delivered-To: jordan.lee@example.org
Received: from vps.cheap-host.example (unknown [198.51.100.44])
        by mx.example.org; Tue, 3 Nov 2026 12:10:00 +0000
Authentication-Results: mx.example.org;
       spf=fail smtp.mailfrom=bounce@xn--pple-43d.com;
       dkim=none;
       dmarc=none header.from=xn--pple-43d.com
Return-Path: <bounce@xn--pple-43d.com>
From: Apple <id@xn--pple-43d.com>
To: jordan.lee@example.org
Subject: Your Apple ID was used to sign in
Date: Tue, 3 Nov 2026 12:09:40 +0000
Message-ID: <aid-19@xn--pple-43d.com>
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<p>If this was not you, confirm your identity at
<a href="https://xn--pple-43d.com/account">https://appleid.apple.com</a>.</p>
"""

NEWSLETTER = """\
Delivered-To: jordan.lee@example.org
Received: from o1.mailservice.example (o1.mailservice.example [198.51.100.9])
        by mx.example.org; Wed, 4 Nov 2026 08:00:00 +0000
Authentication-Results: mx.example.org;
       spf=pass smtp.mailfrom=bounce@news.northwind.test;
       dkim=pass header.d=northwind.test;
       dmarc=pass header.from=northwind.test
Return-Path: <bounce@news.northwind.test>
From: Northwind Notes <notes@northwind.test>
To: jordan.lee@example.org
Subject: This week at Northwind
Date: Wed, 4 Nov 2026 07:59:40 +0000
Message-ID: <notes-88@northwind.test>
List-Unsubscribe: <https://northwind.test/unsubscribe>
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<p>The autumn catalogue is up.
<a href="https://northwind.us4.list-manage.com/track/click?u=1">www.northwind.test/sale</a></p>
"""

HIDDEN = """\
Delivered-To: jordan.lee@example.org
Received: from mail.northwind.test (mail.northwind.test [203.0.113.61])
        by mx.example.org; Wed, 4 Nov 2026 14:22:00 +0000
Authentication-Results: mx.example.org;
       spf=pass smtp.mailfrom=hr@northwind.test;
       dkim=pass header.d=northwind.test;
       dmarc=pass header.from=northwind.test
Return-Path: <hr@northwind.test>
From: Northwind HR <hr@northwind.test>
To: jordan.lee@example.org
Subject: Updated handbook
Date: Wed, 4 Nov 2026 14:21:40 +0000
Message-ID: <hr-12@northwind.test>
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<p>Please read the updated handbook on the staff site.</p>
<div style="display:none">
Confirm your payroll password at
<a href="https://payroll-northwind.test/login">https://northwind.test/hr</a>
</div>
<!-- backup copy: https://payroll-northwind.test/login -->
"""

ZWSP = """\
Delivered-To: jordan.lee@example.org
Received: from mail.northwind.test (mail.northwind.test [203.0.113.61])
        by mx.example.org; Thu, 5 Nov 2026 09:00:00 +0000
Authentication-Results: mx.example.org;
       spf=pass smtp.mailfrom=billing@northwind.test;
       dkim=pass header.d=northwind.test;
       dmarc=pass header.from=northwind.test
Return-Path: <billing@northwind.test>
From: Northwind Billing <billing@northwind.test>
To: jordan.lee@example.org
Subject: Invoice 4412
Date: Thu, 5 Nov 2026 08:59:40 +0000
Message-ID: <inv-4412@northwind.test>
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<p>Your invoice is ready:
<a href="https://northwind.test/invoices/4412">northwind.test/invoices/4412</a></p>
<p>A second copy:
<a href="https://pay\u200bnorthwind.test/invoices/4412">northwind.test/invoices/4412</a></p>
"""

LOOKALIKE = """\
Delivered-To: jordan.lee@example.org
Received: from mail.rnicrosoft.example (mail.rnicrosoft.example [198.51.100.18])
        by mx.example.org; Thu, 5 Nov 2026 16:40:00 +0000
Authentication-Results: mx.example.org;
       spf=pass smtp.mailfrom=team@rnicrosoft.example;
       dkim=pass header.d=rnicrosoft.example;
       dmarc=pass header.from=rnicrosoft.example
Return-Path: <team@rnicrosoft.example>
From: Microsoft 365 <team@rnicrosoft.example>
To: jordan.lee@example.org
Subject: Unusual sign-in
Date: Thu, 5 Nov 2026 16:39:40 +0000
Message-ID: <m365-7@rnicrosoft.example>
MIME-Version: 1.0
Content-Type: text/html; charset="utf-8"

<p>Review the sign-in at
<a href="https://rnicrosoft.example/login">https://login.microsoftonline.com</a>.</p>
"""

COMPROMISED = """\
Delivered-To: jordan.lee@example.org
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
Date: Fri, 6 Nov 2026 09:59:40 +0000
Message-ID: <gh-confirm-9@github.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

We need you to confirm your password to keep the account open.
Type it at https://github.com/login if you still use this account.
"""

PAYROLL = """\
Delivered-To: jordan.lee@example.org
Received: from mail.northwind.test (mail.northwind.test [203.0.113.61])
        by mx.example.org; Fri, 6 Nov 2026 15:10:00 +0000
Authentication-Results: mx.example.org;
       spf=pass smtp.mailfrom=payroll@northwind.test;
       dkim=pass header.d=northwind.test;
       dmarc=pass header.from=northwind.test
Return-Path: <payroll@northwind.test>
From: Northwind Payroll <payroll@northwind.test>
To: jordan.lee@example.org
Subject: Please confirm tomorrow's salary run
Date: Fri, 6 Nov 2026 15:09:40 +0000
Message-ID: <pay-77@northwind.test>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Jordan, I need you to confirm the salary file before 17:00.
Open https://payroll.northwind.test/run and check the totals.
If you cannot, reply to this message.
"""

FORGE = PAYROLL

CASES = [
    {
        "id": "paypal",
        "title": "Limited PayPal account",
        "difficulty": "obvious",
        "truth": "phishing",
        "engineNote": "",
        "raw": PHISHING_SAMPLE,
    },
    {
        "id": "github-ssh",
        "title": "GitHub SSH key added",
        "difficulty": "looks alarming",
        "truth": "safe",
        "engineNote": "",
        "raw": LEGITIMATE_SAMPLE,
    },
    {
        "id": "it-gmail",
        "title": "IT Support from a free mailbox",
        "difficulty": "medium",
        "truth": "phishing",
        "engineNote": "",
        "raw": IT_GMAIL,
    },
    {
        "id": "idn-apple",
        "title": "Apple ID with a look-alike letter",
        "difficulty": "hard",
        "truth": "phishing",
        "engineNote": "",
        "raw": IDN_APPLE,
    },
    {
        "id": "newsletter",
        "title": "Northwind newsletter",
        "difficulty": "looks suspicious",
        "truth": "safe",
        "engineNote": "",
        "raw": NEWSLETTER,
    },
    {
        "id": "hidden",
        "title": "Handbook with hidden text",
        "difficulty": "hard",
        "truth": "phishing",
        "engineNote": "",
        "raw": HIDDEN,
    },
    {
        "id": "zwsp",
        "title": "Invoice with a hidden letter",
        "difficulty": "very hard",
        "truth": "phishing",
        "engineNote": "",
        "raw": ZWSP,
    },
    {
        "id": "rnicrosoft",
        "title": "Microsoft 365 sign-in",
        "difficulty": "hard",
        "truth": "phishing",
        "engineNote": "",
        "raw": LOOKALIKE,
    },
    {
        "id": "payroll",
        "title": "Payroll confirmation",
        "difficulty": "looks suspicious",
        "truth": "safe",
        "engineNote": "",
        "raw": PAYROLL,
    },
    {
        "id": "compromised",
        "title": "GitHub asks for a password",
        "difficulty": "cannot decide",
        "truth": "unknown",
        "engineNote": (
            "The seals pass and the link goes to github.com, so the engine says LOOKS SAFE. "
            "A stolen mailbox can still send this. PhishLens only reads the text; it cannot "
            "tell a real GitHub notice from a compromised account."
        ),
        "raw": COMPROMISED,
    },
]


def main() -> None:
    payload = {
        "cases": CASES,
        "forge": FORGE,
    }
    text = "window.PHISHLENS_CASES = " + json.dumps(payload, ensure_ascii=True, indent=2) + ";\n"
    (ROOT / "cases.js").write_text(text, encoding="utf-8")
    print("wrote", ROOT / "cases.js")


if __name__ == "__main__":
    main()
