window.PHISHLENS_CASES = {
  "cases": [
    {
      "id": "paypal",
      "title": "Limited PayPal account",
      "difficulty": "obvious",
      "truth": "phishing",
      "engineNote": "",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: by 2002:a05:6a10:8f0a:b0:4d1:1c2a with SMTP id k10csp912345pxb;\n        Mon, 2 Nov 2026 08:14:09 -0800 (PST)\nReceived: from mail.paypal.com (unknown [198.51.100.77])\n        by mx.example.org (Postfix) with ESMTP id 4F2A81C0042\n        for <jordan.lee@example.org>; Mon, 2 Nov 2026 16:14:07 +0000 (UTC)\nAuthentication-Results: mx.example.org;\n       spf=fail (mx.example.org: domain of bounce@mailer-notify.top does not designate\n        198.51.100.77 as permitted sender) smtp.mailfrom=bounce@mailer-notify.top;\n       dkim=none;\n       dmarc=none header.from=paypa1-secure.com\nAuthentication-Results: paypal.com; spf=pass smtp.mailfrom=paypal.com;\n       dkim=pass header.d=paypal.com; dmarc=pass header.from=paypal.com\nReturn-Path: <bounce@mailer-notify.top>\nFrom: \"PayPal Security\" <service@paypa1-secure.com>\nReply-To: paypal.resolution.team@gmail.com\nTo: jordan.lee@example.org\nSubject: Your account has been limited - action required\nDate: Mon, 2 Nov 2026 16:14:02 +0000\nMessage-ID: <20261102161402.7731@mailer-notify.top>\nMIME-Version: 1.0\nContent-Type: text/html; charset=\"utf-8\"\n\n<html><body>\n<p>We noticed unusual activity on your account. Confirm your details at\n<a href=\"http://198.51.100.23:8080/paypal.com/webscr/login.php\">https://www.paypal.com/signin</a>\nwithin 24 hours or your account will be closed.</p>\n<p>Or use this short link: <a href=\"https://bit.ly/3xPpL2k\">Restore access</a></p>\n</body></html>\n"
    },
    {
      "id": "github-ssh",
      "title": "GitHub SSH key added",
      "difficulty": "looks alarming",
      "truth": "safe",
      "engineNote": "",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: from mx.example.org (mx.example.org [203.0.113.10])\n        by mail.example.org with LMTP id 8ZqvEe0vRmd; Mon, 2 Nov 2026 09:02:13 +0000\nReceived: from o7.sgmail.github.com (o7.sgmail.github.com [203.0.113.45])\n        by mx.example.org (Postfix) with ESMTPS id 1B2C3D4E5F\n        for <jordan.lee@example.org>; Mon, 2 Nov 2026 09:02:12 +0000 (UTC)\nAuthentication-Results: mx.example.org;\n       dkim=pass header.i=@github.com header.s=pf2023 header.b=Qm9vb2;\n       spf=pass (mx.example.org: domain of bounces+1234567@sgmail.github.com designates\n        203.0.113.45 as permitted sender) smtp.mailfrom=bounces+1234567@sgmail.github.com;\n       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=github.com\nReturn-Path: <bounces+1234567@sgmail.github.com>\nDKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=github.com; s=pf2023;\n        h=from:to:subject:date; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=Qm9vb2\nFrom: GitHub <noreply@github.com>\nTo: jordan.lee@example.org\nSubject: [GitHub] A new SSH key was added to your account\nDate: Mon, 2 Nov 2026 09:02:10 +0000\nMessage-ID: <6745f1a2b3c4d_5e6f7a8b9@github.com>\nMIME-Version: 1.0\nContent-Type: text/plain; charset=\"utf-8\"\n\nHey jordan-lee!\n\nA new public key was added to your account. If you did not add it, remove it here:\nhttps://github.com/settings/keys\n"
    },
    {
      "id": "it-gmail",
      "title": "IT Support from a free mailbox",
      "difficulty": "medium",
      "truth": "phishing",
      "engineNote": "",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: from mail-sor.example (mail-sor.example [203.0.113.20])\n        by mx.example.org; Tue, 3 Nov 2026 11:04:00 +0000\nAuthentication-Results: mx.example.org;\n       spf=pass smtp.mailfrom=it.support.desk@gmail.com;\n       dkim=pass header.d=gmail.com;\n       dmarc=pass header.from=gmail.com\nReturn-Path: <it.support.desk@gmail.com>\nFrom: IT Support Desk <it.support.desk@gmail.com>\nTo: jordan.lee@example.org\nSubject: Password expires today\nDate: Tue, 3 Nov 2026 11:03:50 +0000\nMessage-ID: <itdesk-441@gmail.com>\nMIME-Version: 1.0\nContent-Type: text/plain; charset=\"utf-8\"\n\nYour mailbox password expires today. Sign in here to keep access:\nhttps://login.example.test/mail\n"
    },
    {
      "id": "idn-apple",
      "title": "Apple ID with a look-alike letter",
      "difficulty": "hard",
      "truth": "phishing",
      "engineNote": "",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: from vps.cheap-host.example (unknown [198.51.100.44])\n        by mx.example.org; Tue, 3 Nov 2026 12:10:00 +0000\nAuthentication-Results: mx.example.org;\n       spf=fail smtp.mailfrom=bounce@xn--pple-43d.com;\n       dkim=none;\n       dmarc=none header.from=xn--pple-43d.com\nReturn-Path: <bounce@xn--pple-43d.com>\nFrom: Apple <id@xn--pple-43d.com>\nTo: jordan.lee@example.org\nSubject: Your Apple ID was used to sign in\nDate: Tue, 3 Nov 2026 12:09:40 +0000\nMessage-ID: <aid-19@xn--pple-43d.com>\nMIME-Version: 1.0\nContent-Type: text/html; charset=\"utf-8\"\n\n<p>If this was not you, confirm your identity at\n<a href=\"https://xn--pple-43d.com/account\">https://appleid.apple.com</a>.</p>\n"
    },
    {
      "id": "newsletter",
      "title": "Northwind newsletter",
      "difficulty": "looks suspicious",
      "truth": "safe",
      "engineNote": "",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: from o1.mailservice.example (o1.mailservice.example [198.51.100.9])\n        by mx.example.org; Wed, 4 Nov 2026 08:00:00 +0000\nAuthentication-Results: mx.example.org;\n       spf=pass smtp.mailfrom=bounce@news.northwind.test;\n       dkim=pass header.d=northwind.test;\n       dmarc=pass header.from=northwind.test\nReturn-Path: <bounce@news.northwind.test>\nFrom: Northwind Notes <notes@northwind.test>\nTo: jordan.lee@example.org\nSubject: This week at Northwind\nDate: Wed, 4 Nov 2026 07:59:40 +0000\nMessage-ID: <notes-88@northwind.test>\nList-Unsubscribe: <https://northwind.test/unsubscribe>\nMIME-Version: 1.0\nContent-Type: text/html; charset=\"utf-8\"\n\n<p>The autumn catalogue is up.\n<a href=\"https://northwind.us4.list-manage.com/track/click?u=1\">www.northwind.test/sale</a></p>\n"
    },
    {
      "id": "hidden",
      "title": "Handbook with hidden text",
      "difficulty": "hard",
      "truth": "phishing",
      "engineNote": "",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: from mail.northwind.test (mail.northwind.test [203.0.113.61])\n        by mx.example.org; Wed, 4 Nov 2026 14:22:00 +0000\nAuthentication-Results: mx.example.org;\n       spf=pass smtp.mailfrom=hr@northwind.test;\n       dkim=pass header.d=northwind.test;\n       dmarc=pass header.from=northwind.test\nReturn-Path: <hr@northwind.test>\nFrom: Northwind HR <hr@northwind.test>\nTo: jordan.lee@example.org\nSubject: Updated handbook\nDate: Wed, 4 Nov 2026 14:21:40 +0000\nMessage-ID: <hr-12@northwind.test>\nMIME-Version: 1.0\nContent-Type: text/html; charset=\"utf-8\"\n\n<p>Please read the updated handbook on the staff site.</p>\n<div style=\"display:none\">\nConfirm your payroll password at\n<a href=\"https://payroll-northwind.test/login\">https://northwind.test/hr</a>\n</div>\n<!-- backup copy: https://payroll-northwind.test/login -->\n"
    },
    {
      "id": "zwsp",
      "title": "Invoice with a hidden letter",
      "difficulty": "very hard",
      "truth": "phishing",
      "engineNote": "",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: from mail.northwind.test (mail.northwind.test [203.0.113.61])\n        by mx.example.org; Thu, 5 Nov 2026 09:00:00 +0000\nAuthentication-Results: mx.example.org;\n       spf=pass smtp.mailfrom=billing@northwind.test;\n       dkim=pass header.d=northwind.test;\n       dmarc=pass header.from=northwind.test\nReturn-Path: <billing@northwind.test>\nFrom: Northwind Billing <billing@northwind.test>\nTo: jordan.lee@example.org\nSubject: Invoice 4412\nDate: Thu, 5 Nov 2026 08:59:40 +0000\nMessage-ID: <inv-4412@northwind.test>\nMIME-Version: 1.0\nContent-Type: text/html; charset=\"utf-8\"\n\n<p>Your invoice is ready:\n<a href=\"https://northwind.test/invoices/4412\">northwind.test/invoices/4412</a></p>\n<p>A second copy:\n<a href=\"https://pay\u200bnorthwind.test/invoices/4412\">northwind.test/invoices/4412</a></p>\n"
    },
    {
      "id": "rnicrosoft",
      "title": "Microsoft 365 sign-in",
      "difficulty": "hard",
      "truth": "phishing",
      "engineNote": "",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: from mail.rnicrosoft.example (mail.rnicrosoft.example [198.51.100.18])\n        by mx.example.org; Thu, 5 Nov 2026 16:40:00 +0000\nAuthentication-Results: mx.example.org;\n       spf=pass smtp.mailfrom=team@rnicrosoft.example;\n       dkim=pass header.d=rnicrosoft.example;\n       dmarc=pass header.from=rnicrosoft.example\nReturn-Path: <team@rnicrosoft.example>\nFrom: Microsoft 365 <team@rnicrosoft.example>\nTo: jordan.lee@example.org\nSubject: Unusual sign-in\nDate: Thu, 5 Nov 2026 16:39:40 +0000\nMessage-ID: <m365-7@rnicrosoft.example>\nMIME-Version: 1.0\nContent-Type: text/html; charset=\"utf-8\"\n\n<p>Review the sign-in at\n<a href=\"https://rnicrosoft.example/login\">https://login.microsoftonline.com</a>.</p>\n"
    },
    {
      "id": "payroll",
      "title": "Payroll confirmation",
      "difficulty": "looks suspicious",
      "truth": "safe",
      "engineNote": "",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: from mail.northwind.test (mail.northwind.test [203.0.113.61])\n        by mx.example.org; Fri, 6 Nov 2026 15:10:00 +0000\nAuthentication-Results: mx.example.org;\n       spf=pass smtp.mailfrom=payroll@northwind.test;\n       dkim=pass header.d=northwind.test;\n       dmarc=pass header.from=northwind.test\nReturn-Path: <payroll@northwind.test>\nFrom: Northwind Payroll <payroll@northwind.test>\nTo: jordan.lee@example.org\nSubject: Please confirm tomorrow's salary run\nDate: Fri, 6 Nov 2026 15:09:40 +0000\nMessage-ID: <pay-77@northwind.test>\nMIME-Version: 1.0\nContent-Type: text/plain; charset=\"utf-8\"\n\nJordan, I need you to confirm the salary file before 17:00.\nOpen https://payroll.northwind.test/run and check the totals.\nIf you cannot, reply to this message.\n"
    },
    {
      "id": "compromised",
      "title": "GitHub asks for a password",
      "difficulty": "cannot decide",
      "truth": "unknown",
      "engineNote": "The seals pass and the link goes to github.com, so the engine says LOOKS SAFE. A stolen mailbox can still send this. PhishLens only reads the text; it cannot tell a real GitHub notice from a compromised account.",
      "raw": "Delivered-To: jordan.lee@example.org\nReceived: from o7.sgmail.github.com (o7.sgmail.github.com [203.0.113.45])\n        by mx.example.org; Fri, 6 Nov 2026 10:00:00 +0000\nAuthentication-Results: mx.example.org;\n       dkim=pass header.d=github.com;\n       spf=pass smtp.mailfrom=bounces@sgmail.github.com;\n       dmarc=pass (p=REJECT) header.from=github.com\nReturn-Path: <bounces@sgmail.github.com>\nFrom: GitHub <noreply@github.com>\nTo: jordan.lee@example.org\nSubject: Action required: confirm your password\nDate: Fri, 6 Nov 2026 09:59:40 +0000\nMessage-ID: <gh-confirm-9@github.com>\nMIME-Version: 1.0\nContent-Type: text/plain; charset=\"utf-8\"\n\nWe need you to confirm your password to keep the account open.\nType it at https://github.com/login if you still use this account.\n"
    }
  ],
  "forge": "Delivered-To: jordan.lee@example.org\nReceived: from mail.northwind.test (mail.northwind.test [203.0.113.61])\n        by mx.example.org; Fri, 6 Nov 2026 15:10:00 +0000\nAuthentication-Results: mx.example.org;\n       spf=pass smtp.mailfrom=payroll@northwind.test;\n       dkim=pass header.d=northwind.test;\n       dmarc=pass header.from=northwind.test\nReturn-Path: <payroll@northwind.test>\nFrom: Northwind Payroll <payroll@northwind.test>\nTo: jordan.lee@example.org\nSubject: Please confirm tomorrow's salary run\nDate: Fri, 6 Nov 2026 15:09:40 +0000\nMessage-ID: <pay-77@northwind.test>\nMIME-Version: 1.0\nContent-Type: text/plain; charset=\"utf-8\"\n\nJordan, I need you to confirm the salary file before 17:00.\nOpen https://payroll.northwind.test/run and check the totals.\nIf you cannot, reply to this message.\n"
};
