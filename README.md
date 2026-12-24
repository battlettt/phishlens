# PhishLens

Inspect suspicious emails and links right where you read them, without manually
opening "Show original" headers and pasting them into a website or terminal.
PhishLens runs offline lexical forensics and gives a plain-English verdict:
**LOOKS SAFE**, **SUSPICIOUS**, or **LIKELY PHISHING**, with prioritized reasons
and concrete next steps.

## What it solves

Phishing emails often look convincing in the inbox. The real giveaways live in
the envelope sender (`Return-Path`), the receiving server's
`Authentication-Results` (SPF, DKIM, DMARC alignment), the earliest `Received`
hop, display-name tricks, and links whose visible text promises one domain while
the actual `href` goes somewhere else.

PhishLens runs the same zero-dependency forensics engine across four surfaces so
you never have to copy and paste raw headers by hand:

1. **Thunderbird MailExtension (`extensions/thunderbird/`)**: clicks directly on
   the open email via `browser.messages.getFull()` and renders the verdict popup
   inline.
2. **Gmail Workspace Add-on (`extensions/gmail-addon/`)**: Google Apps Script
   CardService sidebar that reads `GmailApp.getMessageById(id).getRawContent()`
   for the open message and renders the verdict inside Gmail.
3. **Chrome / Edge Right-Click Link Guard (`extensions/browser-link-guard/`)**:
   Manifest V3 extension that adds **Inspect link with PhishLens** to the right-click
   menu on any link in any webmail or webpage, scoring it locally without ever
   visiting or fetching it.
4. **Python CLI (`phishlens/`)**: direct `.eml` and `.mbox` inspection, Maildir
   and folder scanning, local folder watching with optional defanged sidecars,
   an opt-in read-only IMAP checker, plus the original pasted-header, URL, and
   `--demo` modes.

## The lens

Open [`demo/index.html`](demo/index.html) (or serve the `demo/` folder). A letter
lies on a bench. Drag the magnifier: under the glass the display name becomes
the real address, link text becomes the real destination, and hidden text
appears. Wax seals for SPF, DKIM, and DMARC follow the live engine. Drop your
own `.eml` or paste source. The page sets `connect-src 'none'` and makes no
network requests.

The old static walkthrough is still at [`demo/showcase.html`](demo/showcase.html).

Tool improvement: `python -m phishlens report file.eml --html` writes the same
lens view as one offline HTML file. See [`docs/instrument.md`](docs/instrument.md).

## Safety guarantees

- **Zero network during analysis.** Core analysis in both Python (`phishlens/*.py`)
  and JavaScript (`extensions/shared/engine.js`) never fetches a URL, makes no
  DNS lookups, and runs strictly on local text.
- **No external dependencies.** The Python engine uses only the standard library
  (Python 3.11+). The shared JavaScript engine has zero runtime dependencies and
  no DOM requirement.
- **Opt-in connectors are isolated.** Local sidecar writing (`watch --write-sidecars`
  / `--sidecar-dir`) and read-only IMAP fetching (`phishlens imap`, using
  `select(..., readonly=True)` and `BODY.PEEK[]`) live in `phishlens/integrations/`
  and are only imported when explicitly invoked. Even in `imap` mode, the
  connection logs out before offline analysis begins.
- **Defanged output everywhere.** Every URL, domain, and IP in plain text, JSON,
  sidecar files, and extension popups is written as `hxxps://example[.]com` so
  nothing in any report is clickable.

The test suite enforces these guarantees: it blocks sockets during offline
analysis, audits `phishlens/*.py` for banned network or storage imports, verifies
that no output contains live links, and runs automated Python <-> JavaScript
parity tests across real header and URL fixtures.

## In-client extensions (`extensions/`)

All three extensions run the shared zero-dependency engine
(`extensions/shared/engine.js`), verified by automated Python <-> JS parity
tests via Node.js.

### 1. Thunderbird MailExtension (`extensions/thunderbird/`)

Reads the currently open email's full headers and MIME parts via
`browser.messages.getFull()` using only the `messagesRead` permission and a
`connect-src 'none'` Content Security Policy.

- Open Thunderbird -> **Add-ons and Themes** -> gear icon -> **Debug Add-ons**
  -> **Load Temporary Add-on...** -> select `extensions/thunderbird/manifest.json`
  (or zip the folder into an `.xpi`).
- Open any email and click **Inspect with PhishLens** in the message header bar
  to view the verdict, SPF/DKIM/DMARC table, findings, defanged links, and a
  one-click **Copy defanged report** button.

### 2. Gmail Workspace Add-on (`extensions/gmail-addon/`)

A contextual Google Workspace Add-on (`appsscript.json`, `Code.gs`, `Engine.gs`)
scoped strictly to `gmail.addons.execute` and
`gmail.addons.current.message.readonly`. It makes zero external `UrlFetchApp`
requests.

- Create a Google Apps Script project (or use `clasp`), upload
  `extensions/gmail-addon/appsscript.json`, `Code.gs`, and `Engine.gs`.
- Deploy as a test deployment (**Deploy -> Test deployments -> Install**) and
  open any message in Gmail.
- Open the **PhishLens** icon in Gmail's right sidebar to see the full verdict
  card for the currently open email.

### 3. Chrome / Edge Right-Click Link Guard (`extensions/browser-link-guard/`)

A Manifest V3 extension with minimal permissions (`contextMenus`, `storage`, no
`host_permissions`, and `connect-src 'none'`).

- Open `chrome://extensions` or `edge://extensions`, enable **Developer mode**,
  click **Load unpacked**, and select `extensions/browser-link-guard/`.
- Right-click any link on any webmail client or webpage and click
  **Inspect link with PhishLens**. PhishLens scores the link locally in RAM
  (using `chrome.storage.session`), updates the toolbar badge (`SAFE`, `WARN`,
  or `PHISH`), and opens the plain-English verdict card without ever visiting or
  prefetching the URL.
- You can also click the toolbar icon at any time to paste a URL or HTML
  `<a href="...">` tag for offline inspection.

## Python CLI modes

Needs Python 3.11 or newer. Core analysis uses only the standard library.

### Direct `.eml`, `.mbox`, and Maildir inspection

```sh
# Inspect one or more .eml, .mbox, or raw RFC 5322 files directly
python -m phishlens inspect path/to/mail.eml
python -m phishlens inspect path/to/archive.mbox --json

# Scan a Maildir (new/ and cur/) or a folder of .eml/.mbox files offline
python -m phishlens scan-dir path/to/maildir
python -m phishlens scan-dir path/to/eml-folder --json --no-recursive
```

Each message automatically extracts headers and embedded body links (both plain
text and HTML, including multipart base64 and quoted-printable MIME parts) and
combines header and URL signals into one verdict.

### Local folder watcher (`watch`)

Watch a local folder or Maildir for newly dropped `.eml` files and print alerts
or write defanged JSON/text sidecar files:

```sh
# One-shot scan of newly dropped files, writing defanged JSON sidecars
python -m phishlens watch path/to/drop-folder --once --sidecar-dir path/to/verdicts --json

# Filter to suspicious/phishing messages and emit plain-text sidecars
python -m phishlens watch path/to/maildir --once --min-verdict suspicious --write-sidecars --sidecar-format text

# Continuous polling watcher (every 5 seconds)
python -m phishlens watch path/to/drop-folder --interval 5 --min-verdict suspicious
```

### Opt-in read-only IMAP checker (`imap`)

Optional local IMAP checker using Python stdlib `imaplib` over TLS. It opens the
mailbox in read-only `EXAMINE` mode (`readonly=True`), fetches raw messages with
`BODY.PEEK[]` so read flags are never modified, disconnects, and then runs the
offline analyzer in memory:

```sh
export PHISHLENS_IMAP_PASSWORD="your-app-password"
python -m phishlens imap --host imap.example.com --user you@example.com --limit 10 --unread-only --json
```

### Original pasted-text, URL, and demo modes

All v1 flags remain 100% supported:

```sh
python -m phishlens --headers headers.txt        # headers saved to a file
python -m phishlens --headers < headers.txt      # or piped on stdin
pbpaste | python -m phishlens --headers          # macOS clipboard
python -m phishlens --url "https://bit.ly/3abc"  # one or more links
python -m phishlens --url '<a href="https://evil.example/">paypal.com</a>'
python -m phishlens --demo                       # built-in phishing + legitimate samples
python -m phishlens report mail.eml --html       # offline lens report for a colleague
```

## Testing and parity verification

```sh
pip install pytest   # only needed for running tests
python -m pytest
```

The test suite covers:

- Header spoofing, SPF/DKIM/DMARC alignment, Received chain anomalies, and URL
  tricks (`tests/test_headers.py`, `tests/test_urls.py`).
- CLI safety guarantees: socket blocking, zero disk writes in core modes, static
  source audit, defanged output, and static demo invariants (`tests/test_cli.py`).
- Multipart `.eml`, `.mbox`, Maildir `scan-dir`, `watch --once` with defanged
  sidecars, and mocked read-only `imap` (`tests/test_inbox_and_modes.py`).
- Automated **Python <-> JavaScript parity** via Node.js across 20+ email header
  fixtures and 30+ URL fixtures, plus Thunderbird, Gmail `Code.gs`, and Chrome
  `background.js` tests and manifest/CSP/syntax checks
  (`tests/test_js_parity_and_extensions.py`).

## How analysis works

### Headers (`phishlens/headers.py` and `extensions/shared/engine.js`)

PhishLens parses `From`, `Reply-To`, `Return-Path`, the `Received` chain,
`Authentication-Results` (plus `Received-SPF` and `DKIM-Signature`),
`Message-ID`, and `List-Unsubscribe`, checking for:

| Check | Example |
|---|---|
| From vs Return-Path mismatch | From `paypal-alerts.com`, bounces to `mailer-notify.top` |
| Reply-To differs from From | replies go to a free Gmail address |
| Display-name spoofing | `"PayPal Security" <x@random.net>`, an address inside the name, or "IT Support" from a free mailbox |
| Look-alike and IDN domains | `paypa1.com`, `rnicrosoft.com`, Cyrillic `аpple.com` (`xn--pple-43d.com`) |
| Received chain anomalies | first server does not match sender, HELO claims sender domain with different rDNS, or timestamps run backwards |
| Missing or failing authentication | no results, SPF fail or softfail, DKIM fail, DMARC fail |
| Authentication contradictions | forged lower "pass" header, DMARC pass for a different domain, DMARC pass without aligned SPF/DKIM, or Received-SPF disagreeing with Authentication-Results |

SPF, DKIM, and DMARC are reported separately with relaxed organizational-domain
alignment. Normal patterns in legitimate mail (email service providers, click
trackers when DMARC passes) are recorded as informational notes rather than
warning signs.

### URLs (`phishlens/urls.py` and `extensions/shared/engine.js`)

Lexical checks with no fetching and no DNS: punycode and IDN homographs, `@` in
the authority, IPv4/IPv6 literals and obfuscated decimal/hex/octal IPs, known
URL shorteners, link text naming a different site than `href`, excessive
subdomains, brand decoy subdomains, suspicious TLDs, look-alike brand domains,
plain `http` on login-style paths, unusual ports, `javascript:` / `data:` /
`vbscript:` schemes, percent-encoded hosts, and nested redirect parameters.

### Verdicts (`phishlens/verdict.py`)

Findings carry severities (`low=1`, `medium=2`, `high=4`, `info=0`). Any `HIGH`
finding or 6+ total points gives **LIKELY PHISHING**; 2+ points gives
**SUSPICIOUS**; otherwise **LOOKS SAFE**.

## Limitations

- PhishLens judges only the message and link text. A fully authenticated email
  sent from a compromised account or an attacker-owned domain can still be a scam.
- Organizational domains use a compact built-in multi-label suffix list rather
  than downloading the full Public Suffix List.
- Shortened links are flagged rather than expanded because PhishLens never
  fetches URLs.

## Project layout

```text
phishlens/
  __main__.py          entry point for python -m phishlens
  cli.py               CLI flags and subcommands (inspect, scan-dir, watch, imap)
  headers.py           RFC 5322 header parsing, SPF/DKIM/DMARC, spoofing checks
  inbox.py             read-only .eml, .mbox, and Maildir discovery/inspection
  urls.py              lexical URL checks and HTML/text link extraction
  domains.py           registrable domains, punycode, brand look-alikes
  verdict.py           findings -> verdict and plain-English advice
  report.py            plain-text and JSON rendering (always defanged)
  defang.py            hxxp / [.] defanging
  samples.py           built-in demo emails
  integrations/
    watcher.py         local folder / Maildir watcher and optional defanged sidecars
    imap_client.py     opt-in read-only IMAP fetcher (stdlib imaplib + BODY.PEEK[])
extensions/
  shared/engine.js     zero-dependency JS forensics engine (Python parity)
  thunderbird/         Thunderbird MailExtension (messagesRead + popup)
  gmail-addon/         Gmail Google Workspace Add-on (appsscript.json + Code.gs)
  browser-link-guard/  Chrome / Edge MV3 right-click link inspector
tests/                 header, URL, CLI/safety, inbox/watch/IMAP, and JS parity tests
examples/              sample header files
demo/                  live lens bench (engine copied by demo/build.py)
demo/showcase.html     old static walkthrough with precomputed verdicts
docs/instrument.md     how the lens maps to the engine
```
