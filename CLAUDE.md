# PhishLens

Offline email and link forensics engine with plain-English verdicts: LOOKS SAFE,
SUSPICIOUS, or LIKELY PHISHING. Runs as a Python CLI (pasted headers/URLs, direct
`.eml`/`.mbox`/Maildir inspection, local folder watcher, and opt-in read-only
IMAP) and as three in-client extensions powered by a shared zero-dependency JS
engine with automated Python <-> JS parity tests.

## Run
- `python -m phishlens inspect path/to/mail.eml` (or `.mbox`, add `--json`)
- `python -m phishlens scan-dir path/to/maildir` (Maildir or `.eml` folder, add `--json`)
- `python -m phishlens watch path/to/folder --once [--sidecar-dir DIR]`
- `python -m phishlens imap --host imap.example.com --user me@example.com` (opt-in read-only)
- `python -m phishlens --headers headers.txt` (or `--headers` / `--headers -` for stdin)
- `python -m phishlens --url <url> [<url> ...]` (also accepts a pasted `<a href>` link)
- `python -m phishlens --demo` (built-in phishing and legitimate samples)

## Test
- `python -m pytest` (pytest is the only non-stdlib Python tool; Node.js runs JS parity and extension checks)

## Hard rules (tests enforce these)
- Core engine (`phishlens/*.py`) has zero network imports, zero mail-server code,
  and zero file-write code. Optional connectors live strictly in
  `phishlens/integrations/` and are lazily imported only when invoked.
- No network during analysis: no fetching, no DNS. URL checks are lexical.
- Every URL and domain in output (plain text, JSON, sidecars, extensions) is
  defanged (`hxxp`, `[.]`).
- SPF, DKIM, and DMARC (with alignment) are reported separately from
  Authentication-Results and From/Return-Path domains.
- Verdicts explain reasons in plain English, not just a score.
- Keep `extensions/shared/engine.js` in sync with `phishlens/` and synced to
  `extensions/thunderbird/engine.js`, `extensions/gmail-addon/Engine.gs`, and
  `extensions/browser-link-guard/engine.js`.

## Layout
- `phishlens/headers.py`: header parsing, auth checks, spoofing and Received checks
- `phishlens/inbox.py`: read-only `.eml`, `.mbox`, and Maildir inspection
- `phishlens/urls.py`: lexical URL checks; link extraction from text and HTML
- `phishlens/domains.py`: registrable domains, punycode, brand look-alikes
- `phishlens/verdict.py`: `Finding` (severity, title, detail) to `Verdict`
- `phishlens/report.py`: defanged plain-text and JSON rendering
- `phishlens/cli.py`: argparse entry for legacy flags and new subcommands
- `phishlens/integrations/`: opt-in `watcher.py` and read-only `imap_client.py`
- `extensions/shared/engine.js`: shared zero-dependency JS forensics engine
- `extensions/thunderbird/`: Thunderbird MailExtension (`messagesRead` popup)
- `extensions/gmail-addon/`: Gmail Workspace Add-on (`appsscript.json` + `Code.gs`)
- `extensions/browser-link-guard/`: Chrome/Edge MV3 right-click link inspector
- `demo/index.html`: static showcase with precomputed verdicts (not a live tool)
- `tests/`: header, URL, CLI/safety, inbox/watch/IMAP, and Python <-> JS parity tests

## Conventions
- Python 3.11+, standard library only.
- Scoring: any HIGH finding, or 6+ points, gives LIKELY PHISHING; 2+ points
  gives SUSPICIOUS (low=1, medium=2, high=4). INFO findings do not count.
- Keep normal patterns in legitimate mail (email services, click trackers) as
  INFO when DMARC passes, so real newsletters still LOOK SAFE.
- If you change `samples.py`, regenerate `examples/` and `demo/index.html`.
- No em-dashes in docs or copy.
